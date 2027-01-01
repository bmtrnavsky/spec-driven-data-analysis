"""Session binding and the active-workdir registry (spec §6.0).

State lives under dda_home():
  sessions/<session-id>.json   {"session_id", "workdir", "workdir_id", "milestone", "bound_at"}
  active.json                  {"workdirs": {<workdir-id>: {"path", "aliases", "roots", "registered_at"}}}

Both are written atomically (temp file + os.replace). A rebind is logged
to both workdirs' ledgers through the chain appender (phase 2).
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path

from .layout import DdaError, Workdir, dda_home, load_config, workdir_matches

SESSION_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_fd, temp_path = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8", newline="\n") as temp_file:
            json.dump(data, temp_file, indent=2, sort_keys=True)
            temp_file.write("\n")
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def _read_json(path: Path, default):
    try:
        with open(path, "r", encoding="utf-8") as json_file:
            return json.load(json_file)
    except FileNotFoundError:
        return default


def sessions_dir() -> Path:
    return dda_home() / "sessions"


def session_file(session_id: str) -> Path:
    if not SESSION_RE.match(session_id or ""):
        raise DdaError(f"invalid session id {session_id!r}")
    sessions_root = sessions_dir().resolve()
    session_path = (sessions_root / f"{session_id}.json").resolve()
    try:
        session_path.relative_to(sessions_root)
    except ValueError as exc:
        raise DdaError(f"invalid session id {session_id!r}: escapes sessions dir") from exc
    if session_path == sessions_root:
        raise DdaError(f"invalid session id {session_id!r}: escapes sessions dir")
    return session_path


def registry_path() -> Path:
    return dda_home() / "active.json"


def read_registry() -> dict:
    registry = _read_json(registry_path(), {"workdirs": {}})
    if not isinstance(registry, dict) or not isinstance(registry.get("workdirs"), dict):
        raise DdaError(f"{registry_path()} is corrupt")
    if not isinstance(registry.get("released"), dict):
        registry["released"] = {}
    return registry


def get_binding(session_id: str) -> dict | None:
    return _read_json(session_file(session_id), None)


def _roots_from_config(config: dict) -> dict:
    roots = {}
    for alias, root_config in config["data_roots"].items():
        roots[alias] = {k: list(root_config.get(k) or []) for k in ("paths", "hosts", "url_prefixes", "tool_patterns")}
    return roots


def start(workdir: Workdir, session_id: str, rebind: bool = False) -> dict:
    workdir.require_initialized()
    config = load_config(workdir)
    session_path = session_file(session_id)
    existing_binding = _read_json(session_path, None)
    same_workdir = bool(existing_binding) and workdir_matches(workdir, record=existing_binding)
    if existing_binding and not same_workdir and not rebind:
        raise DdaError(
            f"session {session_id} is already bound to {existing_binding.get('workdir')}; "
            "use `dda start --rebind` (logged) or `dda release` that workdir first"
        )
    if existing_binding and same_workdir and existing_binding.get("milestone") != workdir.milestone and not rebind:
        raise DdaError(f"session {session_id} is bound to milestone {existing_binding.get('milestone')!r}; use --rebind")
    binding = {
        "session_id": session_id,
        "workdir": str(workdir.root),
        "workdir_id": workdir.id,
        "milestone": workdir.milestone,
        "bound_at": _now(),
    }
    if existing_binding and rebind:
        binding["rebound_from"] = {k: existing_binding.get(k) for k in ("workdir", "milestone", "bound_at")}
    if existing_binding and rebind and (not same_workdir or existing_binding.get("milestone") != workdir.milestone):
        from . import chain, ledger
        rebind_record = {"type": "rebind", "session": session_id,
                         "from": {"workdir": existing_binding.get("workdir"), "milestone": existing_binding.get("milestone")},
                         "to": {"workdir": str(workdir.root), "milestone": workdir.milestone}}
        previous_workdir = Workdir.at(existing_binding["workdir"], existing_binding.get("milestone")) if existing_binding.get("workdir") else None
        if previous_workdir is not None and previous_workdir.analysis.is_dir():
            chain.append(ledger.ledger_path(previous_workdir), rebind_record)
        chain.append(ledger.ledger_path(workdir), rebind_record)
    registry = read_registry()
    prior_entry = registry["workdirs"].get(workdir.id)
    for registered_id in list(registry["workdirs"]):
        registered_entry = registry["workdirs"][registered_id]
        if registered_id != workdir.id and workdir_matches(workdir, registered_id, registered_entry.get("path") if isinstance(registered_entry, dict) else None):
            if prior_entry is None:
                prior_entry = registered_entry
            registry["workdirs"].pop(registered_id, None)
    if isinstance(registry.get("released"), dict):
        for released_id in list(registry["released"]):
            released_entry = registry["released"][released_id]
            if workdir_matches(workdir, released_id, released_entry.get("path") if isinstance(released_entry, dict) else None):
                registry["released"].pop(released_id, None)
    registry["workdirs"][workdir.id] = {
        "path": str(workdir.root),
        "aliases": sorted(config["data_roots"]),
        "roots": _roots_from_config(config),
        "registered_at": (prior_entry or {}).get("registered_at") or _now(),
    }
    write_json_atomic(registry_path(), registry)
    write_json_atomic(session_path, binding)
    return binding


def refresh_registry(workdir: Workdir) -> None:
    """Re-read config roots into the registry entry if the workdir is active (after a lock or amendment)."""
    registry = read_registry()
    stale_workdir_ids = [registered_id for registered_id, registered_entry in registry["workdirs"].items()
                         if registered_id != workdir.id and isinstance(registered_entry, dict) and workdir_matches(workdir, registered_id, registered_entry.get("path"))]
    workdir_entry = registry["workdirs"].get(workdir.id)
    if workdir_entry is None:
        for stale_id in stale_workdir_ids:
            workdir_entry = registry["workdirs"][stale_id]
            break
    if workdir_entry is None:
        return
    config = load_config(workdir)
    workdir_entry["aliases"] = sorted(config["data_roots"])
    workdir_entry["roots"] = _roots_from_config(config)
    for stale_id in stale_workdir_ids:
        registry["workdirs"].pop(stale_id, None)
    registry["workdirs"][workdir.id] = workdir_entry
    write_json_atomic(registry_path(), registry)


def release(workdir: Workdir, cause: str = "release", reason: str | None = None) -> list[str]:
    """Unbind every session bound to `workdir`, drop it from the active registry,
    and ledger the release (spec §6.0).

    Without the ledger line a release launders later reads: the roots leave
    the active set, so a re-lock afterwards looks clean. `cause` is
    "release" (G9) or "abandon" (dropped work). Only a human runs these;
    every blocking hook refuses them from agent tool calls.

    The workdir is remembered under `released` (path + roots snapshot), so
    exposure/G4 keep scanning its runs.log: a finished analysis still counts
    as prior exposure for later workdirs. Hooks never match released roots
    (only `read_registry()["workdirs"]` is hook-visible).
    """
    released_sessions = []
    sessions_root = sessions_dir()
    if sessions_root.is_dir():
        for session_path in sorted(sessions_root.glob("*.json")):
            session_binding = _read_json(session_path, None)
            if isinstance(session_binding, dict) and workdir_matches(workdir, record=session_binding):
                session_path.unlink()
                released_sessions.append(session_binding.get("session_id", session_path.stem))
    registry = read_registry()
    matching_entries = []
    for registered_id in list(registry["workdirs"]):
        registered_entry = registry["workdirs"][registered_id]
        if workdir_matches(workdir, registered_id, registered_entry.get("path") if isinstance(registered_entry, dict) else None):
            matching_entries.append((registered_id, registered_entry))
    entry = next((registered_entry for registered_id, registered_entry in matching_entries if registered_id == workdir.id and isinstance(registered_entry, dict)), None)
    if entry is None:
        entry = next((registered_entry for _registered_id, registered_entry in matching_entries if isinstance(registered_entry, dict)), None)
    for registered_id, _registered_entry in matching_entries:
        registry["workdirs"].pop(registered_id, None)
    if isinstance(registry.get("released"), dict):
        for released_id in list(registry["released"]):
            released_entry = registry["released"][released_id]
            if workdir_matches(workdir, released_id, released_entry.get("path") if isinstance(released_entry, dict) else None):
                registry["released"].pop(released_id, None)
    if entry is not None or released_sessions:
        released_record = dict(entry) if isinstance(entry, dict) else {}
        released_record.update({"path": str(workdir.root), "released_at": _now(),
                                "cause": cause, "sessions": sorted(released_sessions)})
        if reason:
            released_record["reason"] = reason
        registry.setdefault("released", {})[workdir.id] = released_record
        write_json_atomic(registry_path(), registry)
    if cause not in ("release", "abandon"):
        raise DdaError(f"unknown release cause {cause!r}")
    from . import chain, ledger
    chain.append(ledger.ledger_path(workdir), {"type": cause, "sessions": sorted(released_sessions),
                                               **({"reason": reason} if reason else {})})
    return released_sessions


def status() -> dict:
    registry = read_registry()
    sessions = []
    sessions_root = sessions_dir()
    if sessions_root.is_dir():
        for session_path in sorted(sessions_root.glob("*.json")):
            session_binding = _read_json(session_path, None)
            if isinstance(session_binding, dict):
                sessions.append(session_binding)
    status_info = {"dda_home": str(dda_home()), "active": registry["workdirs"], "sessions": sessions}
    session_id = os.environ.get("HERMES_SESSION_ID") or ""
    if session_id:
        from . import ledger
        try:
            current_binding = get_binding(session_id)
        except DdaError:
            current_binding = None
        status_info["this_session"] = {"id": session_id, "workdir": (current_binding or {}).get("workdir"),
                                       "hooks_seen": ledger.heartbeat_log(session_id).is_file() if current_binding else None}
    return status_info
