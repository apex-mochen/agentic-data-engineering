"""Look up declared data-selection candidate records by identity."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


def _artifact_path(experiment_root: Path, artifact: dict[str, Any]) -> Path:
    name = artifact.get("path")
    if not isinstance(name, str) or "\\" in name or ":" in name:
        raise ValueError("Analyzer candidate artifact path is invalid")
    relative = PurePosixPath(name)
    if relative.parts[:2] != ("experiment", "artifacts") or ".." in relative.parts:
        raise ValueError("Analyzer candidate artifact path is invalid")
    target = experiment_root.joinpath(*relative.parts[1:]).resolve()
    if not target.is_relative_to(experiment_root) or not target.is_file():
        raise ValueError("Analyzer candidate artifact is unavailable")
    return target


def _indexed_records(
    pool: BinaryIO, binding: dict[str, Any], index: bytes, ids: set[str]
) -> dict[str, dict[str, Any]]:
    parsed = json.loads(index)
    if not isinstance(parsed, dict) or parsed.get("schema_version") != "ade.sft_candidate_index.v1":
        raise ValueError("Analyzer candidate index schema is invalid")
    expected = {key: binding.get(key) for key in ("sha256", "size_bytes", "record_count")}
    entries = parsed.get("records")
    if not isinstance(entries, dict) or parsed.get("candidate_pool") != expected or len(entries) != expected["record_count"]:
        raise ValueError("Analyzer candidate index binding differs from the pool")
    found = {}
    for record_id in ids:
        entry = entries.get(record_id)
        if entry is None:
            continue
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid candidate index entry: {record_id}")
        offset, size = entry.get("offset"), entry.get("size_bytes")
        if (
            type(offset) is not int or type(size) is not int
            or offset < 0 or size <= 0 or offset + size > expected["size_bytes"]
        ):
            raise ValueError(f"Invalid candidate byte range: {record_id}")
        pool.seek(offset)
        raw = pool.read(size)
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != entry.get("sha256"):
            raise ValueError(f"Candidate record digest mismatch: {record_id}")
        row = json.loads(raw)
        if not isinstance(row, dict) or row.get("record_id") != record_id:
            raise ValueError(f"Candidate record identity mismatch: {record_id}")
        found[record_id] = row
    return found


def _scan_records(
    pool: BinaryIO, binding: dict[str, Any], ids: set[str]
) -> dict[str, dict[str, Any]]:
    digest = hashlib.sha256()
    found = {}
    count = 0
    for raw in pool:
        digest.update(raw)
        if not raw.strip():
            continue
        row = json.loads(raw)
        if not isinstance(row, dict) or not isinstance(row.get("record_id"), str):
            raise ValueError("Analyzer candidate pool row is invalid")
        count += 1
        if row["record_id"] in ids:
            if row["record_id"] in found:
                raise ValueError(f"Duplicate candidate record: {row['record_id']}")
            found[row["record_id"]] = row
    if digest.hexdigest() != binding.get("sha256") or count != binding.get("record_count"):
        raise ValueError("Analyzer candidate pool digest or record count differs from its binding")
    return found


def lookup_candidates(experiment_root: Path, record_ids: list[str]) -> list[dict[str, Any]]:
    """Read candidate records in request order from an Analyzer experiment package."""
    if not record_ids or any(not isinstance(item, str) or not item for item in record_ids):
        raise ValueError("Candidate record IDs must be non-empty strings")
    root = experiment_root.resolve()
    manifest = json.loads((root / "manifest.json").read_bytes())
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), list):
        raise ValueError("Analyzer candidate artifact manifest is invalid")
    artifacts = [item for item in manifest["artifacts"] if isinstance(item, dict)]
    pools = [item for item in artifacts if item.get("kind") == "candidate_pool"]
    indexes = [item for item in artifacts if item.get("kind") == "candidate_pool_index"]
    if len(pools) != 1 or len(indexes) > 1:
        raise ValueError("Analyzer requires one candidate pool and at most one index")
    pool = pools[0]
    source = _artifact_path(root, pool)
    if source.stat().st_size != pool.get("size_bytes"):
        raise ValueError("Analyzer candidate pool size differs from its binding")
    ids = set(record_ids)
    with source.open("rb") as stream:
        if indexes:
            index = indexes[0]
            content = _artifact_path(root, index).read_bytes()
            if len(content) != index.get("size_bytes") or hashlib.sha256(content).hexdigest() != index.get("sha256"):
                raise ValueError("Analyzer candidate index bytes differ from its binding")
            found = _indexed_records(stream, pool, content, ids)
        else:
            found = _scan_records(stream, pool, ids)
    missing = sorted(ids - found.keys())
    if missing:
        raise ValueError(f"Unknown candidate record IDs: {missing}")
    return [found[item] for item in record_ids]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, required=True)
    parser.add_argument("--record-id", action="append", required=True)
    args = parser.parse_args()
    try:
        rows = lookup_candidates(args.experiment, args.record_id)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(rows, sort_keys=True))


if __name__ == "__main__":
    main()
