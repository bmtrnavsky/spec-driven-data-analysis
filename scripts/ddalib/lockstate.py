"""Lock state: spec.lock, the per-workdir lock-state cache, and fast validity checks
(spec §4.2, §6.1, §6.9).

The hot path (`quick_status`) never hashes a file whose mtime and size match
the cache. `dda lock` writes the cache; hooks refresh entries whose stat
changed. The cache lives in dda home (guarded by evidenceguard).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import lockhash
from .layout import DdaError, Workdir, dda_home, read_text_lf

LOCK_FILE_FORMAT = "dda-spec-lock-v1"

# Label ranking: higher is worse. Effective label = worst of spec.lock and later relabels.
LABELS = ("pre-data", "pre-data (prior exposure)", "post-data", "post-data (unbound access)")


def worst_label(*labels: str | None) -> str | None:
    """Returns the worst known label among `labels`, or None."""
    known_labels = [label for label in labels if label in LABELS]
    return max(known_labels, key=LABELS.index) if known_labels else None


def cache_path(workdir: Workdir) -> Path:
    """Returns the path of the per-workdir lock-state cache file."""
    milestone_suffix = f"--{workdir.milestone}" if workdir.milestone else ""
    return dda_home() / "state" / f"{workdir.id}{milestone_suffix}.json"


def read_lock(workdir: Workdir) -> dict | None:
    """Reads and validates spec.lock, or returns None when it is missing."""
    try:
        raw_bytes = workdir.lock_path.read_bytes()
    except FileNotFoundError:
        return None
    try:
        spec_lock_record = json.loads(raw_bytes)
    except ValueError:
        raise DdaError(f"{workdir.lock_path} is not valid JSON (edited?); run `dda verify-chain`") from None
    if not isinstance(spec_lock_record, dict) or spec_lock_record.get("format") != LOCK_FILE_FORMAT:
        raise DdaError(f"{workdir.lock_path} has an unknown format")
    spec_lock_record["_file_sha"] = hashlib.sha256(raw_bytes).hexdigest()
    return spec_lock_record


def _stat(path: Path):
    try:
        stat_result = path.stat()
        return [stat_result.st_mtime_ns, stat_result.st_size]
    except FileNotFoundError:
        return None


def _spec_hash(spec_path: Path) -> str:
    return lockhash.sha256_hex(lockhash.normalized_spec(read_text_lf(spec_path)))


def _config_hash(config_path: Path) -> str:
    return lockhash.sha256_hex(read_text_lf(config_path))


def tracked_files(workdir: Workdir, spec_lock_record: dict) -> dict[str, tuple[Path, str, object]]:
    """{key: (path, expected_hash, hash_fn)} for every file the lock depends on."""
    files = {
        "spec": (workdir.spec_path, spec_lock_record["spec_hash"], _spec_hash),
        "config": (workdir.config_path, spec_lock_record["config_hash"], _config_hash),
    }
    for pin in spec_lock_record.get("pins", []):
        definition_name, version_and_hash = pin.split("@", 1)
        expected_hash = version_and_hash.split("#", 1)[1]
        files[f"def:{definition_name}"] = (workdir.definitions / f"{definition_name}.md",
                                           expected_hash, lambda _path, def_name=definition_name: lockhash.load_definition(workdir, def_name).content_hash)
    return files


def write_cache(workdir: Workdir, spec_lock_record: dict) -> None:
    """Writes the lock-state cache with the current stat and hash of each locked file."""
    from .chain import _write_json_atomic
    cached_files = {}
    for file_key, (path, _expected_hash, hash_fn) in tracked_files(workdir, spec_lock_record).items():
        file_stat = _stat(path)
        cached_files[file_key] = {"stat": file_stat, "hash": hash_fn(path) if file_stat else None}
    _write_json_atomic(cache_path(workdir), {"lock_hash": spec_lock_record["lock_hash"], "lock_file_sha": spec_lock_record["_file_sha"],
                                        "version": spec_lock_record["version"], "files": cached_files})


def quick_status(workdir: Workdir) -> tuple[str, str, dict | None]:
    """Returns (lock_state, lock_detail, spec_lock_record): lock_state is none |
    valid | spec-changed | config-changed | definitions-changed | tampered,
    lock_detail explains the state, and spec_lock_record is the parsed spec.lock
    (or None)."""
    try:
        spec_lock_record = read_lock(workdir)
    except DdaError as exc:
        return "tampered", str(exc), None
    try:
        with open(cache_path(workdir), "r", encoding="utf-8") as cache_file:
            cache = json.load(cache_file)
    except (FileNotFoundError, ValueError):
        cache = None
    if spec_lock_record is None:
        if cache:
            return "tampered", "spec.lock is missing but dda recorded a lock for this workdir", None
        return "none", "no lock yet", None
    if cache is None:
        # Rebuild the cache only from a lock the ledger agrees with.
        from .ledger import last_lock_record
        ledger_lock_record = last_lock_record(workdir)
        if not ledger_lock_record or ledger_lock_record.get("lock_hash") != spec_lock_record.get("lock_hash"):
            return "tampered", "spec.lock does not match the last ledger lock entry", spec_lock_record
        write_cache(workdir, spec_lock_record)
        with open(cache_path(workdir), "r", encoding="utf-8") as cache_file:
            cache = json.load(cache_file)
    if cache.get("lock_file_sha") != spec_lock_record["_file_sha"] or cache.get("lock_hash") != spec_lock_record.get("lock_hash"):
        return "tampered", "spec.lock changed outside `dda lock`", spec_lock_record
    cache_updated = False
    state = "valid"
    detail = f"lock v{spec_lock_record['version']} valid"
    changed_state_by_key = {"spec": "spec-changed", "config": "config-changed"}
    for file_key, (path, expected_hash, hash_fn) in tracked_files(workdir, spec_lock_record).items():
        cached_entry = cache["files"].get(file_key) or {}
        file_stat = _stat(path)
        if file_stat is None:
            current_hash = None
        elif cached_entry.get("stat") == file_stat:
            current_hash = cached_entry.get("hash")
        else:
            try:
                current_hash = hash_fn(path)
            except DdaError:
                current_hash = "unparseable"
            cache["files"][file_key] = {"stat": file_stat, "hash": current_hash}
            cache_updated = True
        if current_hash != expected_hash and state == "valid":
            state = changed_state_by_key.get(file_key, "definitions-changed")
            detail = f"{path.name} differs from lock v{spec_lock_record['version']}"
    if cache_updated:
        try:
            from .chain import _write_json_atomic
            _write_json_atomic(cache_path(workdir), cache)
        except Exception:
            pass
    return state, detail, spec_lock_record


__all__ = ["read_lock", "quick_status", "write_cache", "cache_path", "LABELS", "worst_label", "LOCK_FILE_FORMAT"]
