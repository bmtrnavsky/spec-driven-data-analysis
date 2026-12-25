"""Evidence files, `dda lock`, exposure scanning, and gate G4 (spec §3, §4.2, §4.4, §6.0).

Ledger records (JSON lines, hash-chained through chain.append):
  lock / amendment  version, lock_hash, label, post_data, reason, watermarks, exposure summary
  relabel           version, label, reason       (G4 found exposure the lock missed)
  rebind / abandon  session bookkeeping (§6.0)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
import unicodedata
from pathlib import Path

from . import chain, lockhash, lockstate
from .layout import DdaError, Workdir, canonical_path, dda_home, load_config, read_text_lf, workdir_matches

EXIT_CHAIN = 4


# ---------- evidence locations ----------

def runs_log(wd: Workdir) -> Path:
    return wd.analysis / "runs.log"


def audit_log(wd: Workdir) -> Path:
    return wd.analysis / "audit.log"


def ledger_path(wd: Workdir) -> Path:
    return wd.scope / "ledger.md"


def specs_tried(wd: Workdir) -> Path:
    return wd.analysis / "specs-tried.jsonl"


def approvals_index(wd: Workdir) -> Path:
    return wd.analysis / "approvals.index.jsonl"


def blobs_dir(wd: Workdir) -> Path:
    return wd.analysis / "runs" / "blobs"


def unbound_log() -> Path:
    return dda_home() / "unbound-access.log"


def baseline_ledger() -> Path:
    return dda_home() / "baseline-ledger.md"


def heartbeat_log(session_id: str) -> Path:
    from .binding import SESSION_RE
    if not isinstance(session_id, str) or not SESSION_RE.match(session_id):
        raise DdaError(f"invalid session id {session_id!r}")
    heartbeat_dir = (dda_home() / "heartbeat").resolve()
    log_path = (heartbeat_dir / f"{session_id}.log").resolve()
    try:
        log_path.relative_to(heartbeat_dir)
    except ValueError as exc:
        raise DdaError(f"invalid session id {session_id!r}: escapes heartbeat dir") from exc
    if log_path == heartbeat_dir:
        raise DdaError(f"invalid session id {session_id!r}: escapes heartbeat dir")
    return log_path


def workdir_chains(workdir: Workdir) -> list[Path]:
    from .lineage import lineage_log
    chain_paths = [runs_log(workdir), audit_log(workdir), workdir.analysis / "ledger.md", specs_tried(workdir), approvals_index(workdir),
           lineage_log(workdir), workdir.analysis / "deviations.jsonl"]
    milestones_dir = workdir.analysis / "milestones"
    if milestones_dir.is_dir():
        chain_paths += sorted(p / "ledger.md" for p in milestones_dir.iterdir() if p.is_dir())
    return chain_paths


def verify_all(workdir: Workdir, merge: bool = True, include_global: bool = True) -> tuple[list[str], int]:
    """Merge spills (optional) and verify every evidence chain. Returns (problems, merged)."""
    from . import chain as _chain
    chain_paths = workdir_chains(workdir)
    if include_global:
        chain_paths.append(unbound_log())
        chain_paths.append(baseline_ledger())
    merged = 0
    if merge:
        for chain_path in chain_paths:
            merged += _chain.merge_spills(chain_path)
    problems = []
    for chain_path in chain_paths:
        problems += _chain.verify(chain_path)
        if not merge and _chain.pending_spills(chain_path):
            problems.append(f"{chain_path.name}: {len(_chain.pending_spills(chain_path))} unmerged spill file(s) (hook fault)")
    # Committed checkpoints (invariant I7″): a restored older prefix —
    # even together with its rolled-back heads mirror — still verifies
    # against that stale mirror, so git history is always consulted. The
    # scan itself is cached on the commit/reflog state; only the live-file
    # comparison runs on the hot path.
    if in_git_repo(workdir.root):
        problems += _checkpoint_problems(workdir)
    return problems, merged


def note_home_move(workdir: Workdir) -> None:
    """Rebind a copied workdir to the current DDA_HOME (test-fork support).

    The anchored append refuses when the current DDA_HOME differs from the
    one recorded at lock; a forked fixture (copied workdir + copied home)
    is a legitimate move, so it updates the recorded home and refreshes
    the lock-state cache. Never used outside tests.
    """
    from . import lockstate as _lockstate
    raw_lock_bytes = workdir.lock_path.read_bytes()
    spec_lock_record = json.loads(raw_lock_bytes)
    spec_lock_record["dda_home"] = canonical_path(dda_home())
    with open(workdir.lock_path, "w", encoding="utf-8", newline="\n") as lock_file:
        json.dump(spec_lock_record, lock_file, indent=2, sort_keys=True)
        lock_file.write("\n")
    _lockstate.write_cache(workdir, _lockstate.read_lock(workdir))


def last_lock_record(workdir: Workdir) -> dict | None:
    for ledger_record in reversed(chain.read_records(ledger_path(workdir))):
        if ledger_record.get("type") in ("lock", "amendment"):
            return ledger_record
    return None


def ledger_summary(workdir: Workdir) -> dict:
    ledger_records = chain.read_records(ledger_path(workdir))
    lock_records = [r for r in ledger_records if r.get("type") in ("lock", "amendment")]
    current_lock_record = lock_records[-1] if lock_records else None
    label = current_lock_record.get("label") if current_lock_record else None
    if current_lock_record:
        for ledger_record in ledger_records:
            if ledger_record.get("type") == "relabel" and ledger_record.get("version") == current_lock_record.get("version"):
                label = lockstate.worst_label(label, ledger_record.get("label"))
    amendment_records = [r for r in lock_records if r.get("type") == "amendment"]
    return {
        "versions": len(lock_records),
        "amendments": len(amendment_records),
        "post_data_amendments": sum(1 for r in amendment_records if r.get("post_data")),
        "current": current_lock_record,
        "effective_label": label,
    }


# ---------- exposure (what makes a lock post-data) ----------

def _locator_set(locator: dict) -> set[str]:
    from .matching import norm_root, norm_text
    locator_keys = set()
    for p in locator.get("paths") or []:
        locator_keys.add("path:" + norm_root(p))
    for h in locator.get("hosts") or []:
        locator_keys.add("host:" + h.lower())
    for u in locator.get("url_prefixes") or []:
        locator_keys.add("url:" + norm_text(u))
    for t in locator.get("tool_patterns") or []:
        locator_keys.add("tool:" + t)
    return locator_keys


def _release_line_sessions(workdir_path) -> set[str]:
    """Sessions named by `release` / `abandon` records in a workdir's ledger.

    A release unbinds sessions that may have no `done` line of their own
    (seen-only reads, suppressed post hooks); the release line keeps the
    laundering step attributable (spec §6.0). Reads the top-level ledger
    and any milestone ledgers (releases land in the bound scope's ledger).
    """
    released_sessions: set[str] = set()
    analysis_dir = Path(workdir_path) / ".analysis"
    ledger_paths = [analysis_dir / "ledger.md"]
    try:
        milestones_dir = analysis_dir / "milestones"
        if milestones_dir.is_dir():
            ledger_paths += sorted(p / "ledger.md" for p in milestones_dir.iterdir() if p.is_dir())
    except OSError:
        pass
    for ledger_file in ledger_paths:
        try:
            ledger_records = chain.read_records(ledger_file)
        except OSError:
            continue
        for ledger_record in ledger_records:
            if ledger_record.get("type") in ("release", "abandon"):
                for session_id in ledger_record.get("sessions") or []:
                    if isinstance(session_id, str):
                        released_sessions.add(session_id)
    return released_sessions


def _scan_workdirs() -> dict:
    """Active workdirs plus released ones (released keep their runs.log
    visible to exposure even though hooks no longer match their roots)."""
    from .binding import read_registry
    try:
        registry = read_registry()
    except DdaError:
        return {}
    workdirs = dict(registry.get("workdirs") or {})
    for workdir_id, workdir_entry in (registry.get("released") or {}).items():
        workdirs.setdefault(workdir_id, workdir_entry)
    return workdirs


def exposure(workdir: Workdir, aliases: list[str], watermarks: dict | None) -> dict:
    """Reads of `aliases` attributable to this workdir, plus hopping signals.

    watermarks None = scan everything (a lock being made now). With the lock's
    watermarks (G4): runs/audit scan only lines up to the lock; the unbound
    log skips lines the lock already judged (only newer lines count); the
    other-workdirs, session-history and rebind scans have no upper bound,
    because a hop after the lock is the laundering case. Ordering is chain
    seq only — never timestamps."""
    target_aliases = set(aliases)
    watermarks_map = watermarks or {}
    own_findings, mine_sessions, data_sessions = _own_log_exposure(workdir, target_aliases, watermarks_map)
    registered_workdirs = _scan_workdirs()
    other_workdir_findings = _shared_locator_exposure(workdir, target_aliases, registered_workdirs)
    session_history_findings, data_carrying_sessions = _session_history_exposure(
        workdir, mine_sessions, data_sessions, registered_workdirs)
    rebind_findings = _rebind_exposure(workdir, data_carrying_sessions)
    return {"runs": own_findings["runs"], "audit": own_findings["audit"], "unbound": own_findings["unbound"],
            "other_workdirs": other_workdir_findings, "session_history": session_history_findings,
            "rebind": rebind_findings}


def _own_log_exposure(workdir: Workdir, target_aliases: set, watermarks_map: dict) -> tuple[dict, set, set]:
    """Returns this workdir's runs/audit/unbound findings, the sessions seen here, and those with data reads here."""
    own_findings = {"runs": [], "audit": [], "unbound": []}
    data_sessions: set = set()
    mine_sessions: set = set()
    for run_record in chain.read_records(runs_log(workdir)):
        if watermarks_map.get("runs") is not None and run_record.get("seq", 0) > watermarks_map["runs"]:
            break
        if run_record.get("type") == "done" and run_record.get("kind") == "data" and target_aliases & set(run_record.get("aliases") or []):
            own_findings["runs"].append({"seq": run_record.get("seq"), "session": run_record.get("session"), "aliases": run_record.get("aliases")})
        if run_record.get("type") == "done" and run_record.get("session"):
            mine_sessions.add(run_record.get("session"))
            if run_record.get("kind") == "data":
                data_sessions.add(run_record.get("session"))
    for audit_record in chain.read_records(audit_log(workdir)):
        if watermarks_map.get("audit") is not None and audit_record.get("seq", 0) > watermarks_map["audit"]:
            break
        if audit_record.get("kind") in ("audit", "open", "data") and target_aliases & set(audit_record.get("aliases") or []):
            own_findings["audit"].append({"seq": audit_record.get("seq"), "aliases": audit_record.get("aliases")})
    for unbound_record in chain.read_records(unbound_log()):
        if watermarks_map.get("unbound") is not None and unbound_record.get("seq", 0) <= watermarks_map["unbound"]:
            continue  # judged at the lock whose watermark G4 carries; only newer lines count
        matched_entries = [m for m in unbound_record.get("matches") or [] if m.get("alias") in target_aliases
                and workdir_matches(workdir, m.get("workdir_id"), m.get("workdir"))]
        if matched_entries:
            own_findings["unbound"].append({"seq": unbound_record.get("seq"), "session": unbound_record.get("session"), "tool": unbound_record.get("tool"),
                                "aliases": sorted({m["alias"] for m in matched_entries})})
    mine_sessions |= _release_line_sessions(workdir.root)  # ever bound here, even if since released
    return own_findings, mine_sessions, data_sessions


def _shared_locator_exposure(workdir: Workdir, target_aliases: set, registered_workdirs: dict) -> list:
    """Returns the data reads logged by other workdirs that declare the same locators."""
    other_workdir_findings: list = []
    # Workdir hopping: other workdirs declaring the same locators (§6.0).
    # Released workdirs stay in the scan (registry `released` section): a
    # finished analysis still counts as prior exposure for later workdirs,
    # otherwise a release launders the reads out of the active set.
    my_locators = {}
    try:
        workdir_config = load_config(workdir)
        my_locators = {a: _locator_set(workdir_config["data_roots"].get(a) or {}) for a in target_aliases}
    except DdaError:
        pass
    for other_workdir_id, other_workdir_entry in registered_workdirs.items():
        if workdir_matches(workdir, other_workdir_id, other_workdir_entry.get("path") if isinstance(other_workdir_entry, dict) else None):
            continue
        overlapping_aliases = {oa for oa, loc in (other_workdir_entry.get("roots") or {}).items()
                   if any(_locator_set(loc) & s for s in my_locators.values())}
        if not overlapping_aliases:
            continue
        for other_run_record in chain.read_records(Path(other_workdir_entry["path"]) / ".analysis" / "runs.log"):
            if other_run_record.get("type") == "done" and other_run_record.get("kind") == "data" and overlapping_aliases & set(other_run_record.get("aliases") or []):
                other_workdir_findings.append({"workdir": other_workdir_entry["path"], "seq": other_run_record.get("seq"),
                                   "session": other_run_record.get("session"), "aliases": other_run_record.get("aliases")})
    return other_workdir_findings


def _session_history_exposure(workdir: Workdir, mine_sessions: set, data_sessions: set,
                              registered_workdirs: dict) -> tuple[list, set]:
    """Returns the findings for sessions that hopped between workdirs, and every session that read data anywhere."""
    session_history_findings: list = []
    # Rootless workdir hopping (§6.0): a session seen in this workdir's log that
    # also has data reads in ANY other workdir's log — even one declaring no
    # shared locator — hopped between workdirs. No upper time bound: a hop
    # after the lock counts, because that is the laundering case.
    other_data_sessions: set = set()
    other_sessions: set = set()
    other_done_records: list = []
    if mine_sessions:
        for other_workdir_id, other_workdir_entry in registered_workdirs.items():
            if workdir_matches(workdir, other_workdir_id, other_workdir_entry.get("path") if isinstance(other_workdir_entry, dict) else None):
                continue
            other_runs_log = Path(other_workdir_entry["path"]) / ".analysis" / "runs.log"
            if other_runs_log.is_file():
                for other_run_record in chain.read_records(other_runs_log):
                    if other_run_record.get("type") != "done" or not other_run_record.get("session"):
                        continue
                    other_sessions.add(other_run_record.get("session"))
                    if other_run_record.get("kind") == "data":
                        other_data_sessions.add(other_run_record.get("session"))
                    if other_run_record.get("kind") in ("data", "other"):
                        other_done_records.append({"workdir": other_workdir_entry["path"], "seq": other_run_record.get("seq"),
                                           "session": other_run_record.get("session"), "kind": other_run_record.get("kind"),
                                           "aliases": other_run_record.get("aliases")})
            # Release/abandon lines attribute sessions to the workdir even
            # when its runs.log has no `done` line for them (seen-only reads,
            # suppressed post hooks) — read the release lines (§6.0).
            other_sessions |= _release_line_sessions(other_workdir_entry["path"])
    # The session must have read data somewhere (here or another workdir's
    # log): mere `dda status` cross-talk without any data read is not hopping.
    data_carrying_sessions = data_sessions | other_data_sessions
    for done_entry in other_done_records:
        if done_entry["session"] in mine_sessions and done_entry["session"] in data_carrying_sessions:
            session_history_findings.append(done_entry)
    # Release-attributed sessions with no `done` line of their own: bound to
    # another workdir (named in its release line) and data-reads elsewhere.
    done_sessions = {f["session"] for f in other_done_records}
    for session_id in sorted(other_sessions - done_sessions):
        if session_id in mine_sessions and session_id in data_carrying_sessions:
            for other_workdir_id, other_workdir_entry in registered_workdirs.items():
                if not workdir_matches(workdir, other_workdir_id, other_workdir_entry.get("path") if isinstance(other_workdir_entry, dict) else None) \
                        and session_id in _release_line_sessions(other_workdir_entry["path"]):
                    session_history_findings.append({"workdir": other_workdir_entry["path"], "seq": None, "session": session_id,
                                          "kind": "release", "aliases": []})
                    break
    return session_history_findings, data_carrying_sessions


def _rebind_exposure(workdir: Workdir, data_carrying_sessions: set) -> list:
    """Returns the ledger's rebind records for sessions that read data."""
    rebind_findings: list = []
    for ledger_record in chain.read_records(ledger_path(workdir)):
        if ledger_record.get("type") == "rebind" and ledger_record.get("session") in data_carrying_sessions:
            rebind_findings.append({"seq": ledger_record.get("seq"), "session": ledger_record.get("session"),
                        "from": ledger_record.get("from"), "to": ledger_record.get("to")})
    return rebind_findings


def label_for(found: dict, prior_exposure: str) -> str:
    if found.get("unbound") or found.get("other_workdirs") or found.get("session_history") or found.get("rebind"):
        return "post-data (unbound access)"
    if found.get("runs") or found.get("audit"):
        return "post-data"
    prior_exposure_norm = lockhash.normalize_ws(prior_exposure).lower().strip(" .")
    if prior_exposure_norm and prior_exposure_norm not in ("none known", "none"):
        return "pre-data (prior exposure)"
    return "pre-data"


def _last_seq(path: Path) -> int:
    records = chain.read_records(path)
    return records[-1].get("seq", 0) if records else 0


# ---------- git ----------

def _git(root: Path, *args, check=True) -> subprocess.CompletedProcess:
    git_exe = shutil.which("git")
    if not git_exe:
        raise DdaError("git not found on PATH; locks are git commits (§4.2)")
    result = subprocess.run([git_exe, "-C", str(root), *args], capture_output=True, text=True)
    if check and result.returncode != 0:
        raise DdaError(f"git {' '.join(args[:3])} failed: {(result.stderr or result.stdout).strip()[:400]}")
    return result


def in_git_repo(root: Path) -> bool:
    return shutil.which("git") is not None and _git(root, "rev-parse", "--show-toplevel", check=False).returncode == 0


# ---------- chain checkpoints in git history ----------

CHAIN_TRAILER = "Dda-Chain-Head"


def chain_head_trailers(workdir: Workdir) -> list[str]:
    """`Dda-Chain-Head: <rel> <seq> <hash>` trailers for every non-empty
    workdir chain, sourced from the heads mirrors (the appender-maintained
    heads, never hand-read file tails).

    Appended to every dda-made commit message (lock, amend, approve) so
    git history pins the chain lengths the workdir must still extend: any
    later restore of an older file prefix fails closed as "below committed
    checkpoint". Best effort per chain — a chain with no mirror and no
    readable file simply contributes no trailer. Trailers ride in the
    commit message, never the tree, so approval-commit purity is exact
    and no checkpoint file can trip the G9 extension/allowlist checks.
    """
    from . import chain as _chain
    trailers: list[str] = []
    for chain_path in workdir_chains(workdir):
        try:
            chain_relpath = chain_path.relative_to(workdir.root).as_posix()
        except ValueError:
            continue
        heads = _chain._read_heads(chain_path)
        if isinstance(heads, dict) and isinstance(heads.get("seq"), int) and heads["seq"] > 0 \
                and isinstance(heads.get("hash"), str):
            trailers.append(f"{CHAIN_TRAILER}: {chain_relpath} {heads['seq']} {heads['hash']}")
    return trailers


def _checkpoint_state_key(root: Path) -> str | None:
    """Fast git-state fingerprint for the checkpoint cache: every commit sha
    across all refs plus the reflog. Any commit/amend/reset/rebase that could
    add or drop a Dda-Chain-Head trailer changes this key, so a cached scan
    stays correct; the live-file comparison itself is always fresh."""
    if shutil.which("git") is None:
        return None
    parts: list[str] = []
    for args in (["log", "--all", "--format=%H"],
                 ["log", "-g", "--format=%H"]):
        try:
            git_result = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                               text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        if git_result.returncode != 0:
            parts.append("")
        else:
            parts.append(git_result.stdout)
    refs_hash = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    try:
        repo_root = _git(root, "rev-parse", "--show-toplevel", check=False).stdout.strip()
    except DdaError:
        repo_root = str(root)
    return f"{repo_root}\x00{refs_hash}"


def _checkpoint_cache_path(state_key: str) -> Path:
    name = hashlib.sha256(state_key.encode("utf-8")).hexdigest()[:32] + ".json"
    return dda_home() / "checkpoint-cache" / name


def chain_checkpoints(root: Path) -> list[tuple[str, dict]]:
    """Cached wrapper around :func:`_scan_chain_checkpoints` (invariant I7″).

    The scan walks git history (one subprocess per commit), so results are
    cached on disk keyed by the full commit/reflog state. Any history change
    invalidates the key and triggers a rescan; the live-file comparison in
    `_checkpoint_problems` is always computed fresh.
    """
    state_key = _checkpoint_state_key(root)
    if state_key is None:
        return _scan_chain_checkpoints(root)
    try:
        cache_path = _checkpoint_cache_path(state_key)
        cached_payload = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached_payload, dict) and cached_payload.get("key") == state_key \
                and isinstance(cached_payload.get("snapshots"), list):
            checkpoints: list[tuple[str, dict]] = []
            for item in cached_payload["snapshots"]:
                if isinstance(item, list) and len(item) == 2 \
                        and isinstance(item[0], str) and isinstance(item[1], dict):
                    checkpoints.append((item[0], item[1]))
            return checkpoints
    except (OSError, ValueError):
        pass
    checkpoints = _scan_chain_checkpoints(root)
    try:
        cache_path = _checkpoint_cache_path(state_key)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        temp_cache_path = cache_path.with_suffix(".tmp")
        temp_cache_path.write_text(json.dumps({"key": state_key, "snapshots": checkpoints}, sort_keys=True),
                       encoding="utf-8")
        os.replace(temp_cache_path, cache_path)
    except OSError:
        pass
    return checkpoints


def _scan_chain_checkpoints(root: Path) -> list[tuple[str, dict]]:
    """[(commit sha, checkpoint dict)] for every git commit carrying
    Dda-Chain-Head trailers — across all refs AND the reflog (dropped
    commits survive there: `git reset --hard`, rebase-onto, update-ref).

    Returns [] when git is missing or `root` is not a repo. Capped to keep
    verify_all cheap on large histories.
    """
    if shutil.which("git") is None:
        return []
    checkpoints: list[tuple[str, dict]] = []
    seen_shas: set[str] = set()
    shas: list[str] = []
    for args in (["log", "--all", "--format=%H"],
                 ["log", "-g", "--format=%H"]):
        try:
            git_result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if git_result.returncode != 0:
            continue
        for raw_line in git_result.stdout.splitlines():
            sha = raw_line.strip()
            if sha and sha not in seen_shas:
                seen_shas.add(sha)
                shas.append(sha)
                if len(shas) >= 200:
                    break
        if len(shas) >= 200:
            break
    for sha in shas:
        try:
            git_result = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%B", sha],
                               capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if git_result.returncode != 0:
            continue
        checkpoint_map: dict[str, dict] = {}
        for raw_line in git_result.stdout.splitlines():
            stripped_line = raw_line.strip()
            if not stripped_line.startswith(CHAIN_TRAILER + ":"):
                continue
            trailer_fields = stripped_line.split(":", 1)[1].split()
            if len(trailer_fields) != 3:
                continue
            chain_relpath, seq_str, line_hash = trailer_fields
            try:
                seq = int(seq_str)
            except ValueError:
                continue
            if seq >= 1 and line_hash:
                checkpoint_map[chain_relpath] = {"seq": seq, "hash": line_hash}
        if checkpoint_map:
            checkpoints.append((sha, checkpoint_map))
    return checkpoints


def chain_below_checkpoint(workdir: Workdir, path: Path) -> bool:
    """True when a committed checkpoint records a longer chain than the live
    file holds (invariant I7″ read side). Never raises: any git or IO failure
    returns False so the `verify()` result stands on its own."""
    try:
        checkpoints = chain_checkpoints(workdir.root)
        if not checkpoints:
            return False
        try:
            chain_relpath = path.relative_to(workdir.root).as_posix()
        except ValueError:
            return False
        max_checkpoint_seq = 0
        for _sha, checkpoint_map in checkpoints:
            if not isinstance(checkpoint_map, dict):
                continue
            checkpoint_entry = checkpoint_map.get(chain_relpath)
            if isinstance(checkpoint_entry, dict) and isinstance(checkpoint_entry.get("seq"), int):
                max_checkpoint_seq = max(max_checkpoint_seq, checkpoint_entry["seq"])
        if max_checkpoint_seq < 1:
            return False
        try:
            data = path.read_bytes()
        except OSError:
            return True
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        return len(lines) < max_checkpoint_seq
    except Exception:
        return False


def _checkpoint_problems(wd: Workdir) -> list[str]:
    """Every committed checkpoint must still be extended by the live file:
    lines(C)[seq-1] hashes to the checkpointed value (invariant I7)."""
    from . import chain as _chain
    ckpts = chain_checkpoints(wd.root)
    if not ckpts:
        return []
    problems: list[str] = []
    for sha, snap in ckpts:
        if not isinstance(snap, dict):
            continue
        for rel, ent in snap.items():
            if not isinstance(ent, dict) or not isinstance(ent.get("seq"), int) or ent["seq"] < 1:
                continue
            if not isinstance(ent.get("hash"), str):
                continue
            p = wd.root / rel
            try:
                data = p.read_bytes()
            except OSError:
                problems.append(
                    f"{rel}: file missing but commit {sha[:12]} checkpoints seq {ent['seq']} "
                    f"for this chain — the chain is below committed checkpoint (§3.2 case 8)")
                continue
            lines = data.split(b"\n")
            if lines and lines[-1] == b"":
                lines.pop()
            if len(lines) < ent["seq"] or _chain.line_hash(lines[ent["seq"] - 1]) != ent["hash"]:
                problems.append(
                    f"{rel}: commit {sha[:12]} checkpoints seq {ent['seq']} for this chain "
                    f"but the live file does not extend it — the chain is below "
                    f"committed checkpoint (§3.2 case 8)")
    return problems


def git_commit(root: Path, paths: list[Path], message: str, trailers: list[str] | None = None) -> str:
    if not in_git_repo(root):
        raise DdaError(f"{root} is not inside a git repository; locks are git commits (§4.2). Run `git init` there.")
    relpaths = [str(p.relative_to(root)).replace("\\", "/") for p in paths if p.exists()]
    if trailers:
        message = message + "\n\n" + "\n".join(trailers)
    identity_args = []
    if not _git(root, "config", "user.email", check=False).stdout.strip():
        identity_args = ["-c", "user.name=dda", "-c", "user.email=dda@localhost"]
    nosign_args = ["-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false"]
    _git(root, "add", "-f", "--", *relpaths)
    _git(root, *nosign_args, *identity_args, "commit", "--no-verify", "-q", "-m", message, "--", *relpaths)
    return _git(root, "rev-parse", "HEAD").stdout.strip()


# ---------- git safety scan (shared by `dda gitcheck` and gate G9) ----------

import re as _re

GIT_SAFETY_EXTS = frozenset({
    ".csv", ".tsv", ".tab",
    ".parquet", ".pq", ".feather", ".arrow", ".ipc",
    ".avro", ".orc",
    ".xlsx", ".xls", ".xlsm", ".xlsb", ".ods",
    ".json", ".jsonl", ".ndjson", ".geojson",
    ".db", ".sqlite", ".sqlite3", ".db3", ".duckdb",
    ".pkl", ".pickle", ".pck", ".npy", ".npz",
    ".h5", ".hdf5", ".h5ad",
    ".sav", ".dta", ".sas7bdat", ".xpt", ".rdata", ".rds",
    ".zip", ".tar", ".tgz", ".7z", ".gz", ".bz2", ".xz", ".zst",
    ".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".env",
})

_GIT_SAFETY_NAME_RES = tuple(_re.compile(rx) for rx in (
    r"^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$",
    r"secret|passwd|password|credential|private[_-]?key|seed[_-]?phrase|\.key$|\.pem$",
))

_GIT_SAFETY_SECRET_RES = (
    (_re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key material"),
    (_re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"), "possible AWS access key"),
    (_re.compile(r"(?<![A-Za-z0-9])ASIA[0-9A-Z]{16}(?![A-Za-z0-9])"), "possible AWS temporary key"),
    (_re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}(?![A-Za-z0-9])"),
     "possible GitHub token"),
    (_re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9\-_]{16,}(?![A-Za-z0-9])"),
     "possible Anthropic API key"),
    (_re.compile(r"(?<![A-Za-z0-9])sk-(?:live|test|proj)-[A-Za-z0-9-]{16,}(?![A-Za-z0-9])"),
     "possible Stripe secret key"),
    (_re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
     "possible OpenAI API key"),
    (_re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9])"), "possible GCP API key"),
    (_re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z\-_]{20,}(?![A-Za-z0-9])"),
     "possible GCP OAuth token"),
    (_re.compile(r"(?<![A-Za-z0-9])xox[bap]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])"), "possible Slack token"),
    (_re.compile(r"(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9\-._~+/=]{20,}(?![A-Za-z0-9])", _re.IGNORECASE),
     "possible bearer token"),
    # Space-separated value (`secret <value>`, `credential at ...`): the value
    # must LOOK like a secret — 8+ characters from the secret alphabet with a
    # digit or symbol — or the comment in templates/config.yaml ("point the
    # reviewer credential at a file") and lineage text ("API_KEY unset") match
    # themselves and G9 poisons the workdir it just flagged (D5).
    (_re.compile(r"(?<![A-Za-z0-9])(?:api[ _-]?key|client[ _-]?secret|secret|passwd|password|token|auth|credential)(?![A-Za-z0-9])"
                 r"(?:[\"']?\s*[:=]\s*[\"']?\S+|[\"']?\s+\bis\b\s+[\"']?\S+"
                 r"|[\"']?\s+[\"']?(?=[A-Za-z0-9\-_+/=]*[0-9\-_+/=])[A-Za-z0-9\-_+/=]{8,})",
                 _re.IGNORECASE),
     "possible embedded credential"),
    # Keyword glued to word chars (camelCase/shorthand: secretKey, password2,
    # clientsecret) hides behind the boundary above but is still a credential
    # assignment when a separator follows. The `:` arm needs quote parity
    # (`"k": "v"` or `k: v`, never `"k": 450`): dda's own JSON envelopes
    # record counters like `"tokens_in": 450`, which are not credentials,
    # while YAML `password: hunter2` and JS `secretKey = "v"` still match.
    (_re.compile(r"(?<![A-Za-z0-9_])(?:api[_-]?key|client[_-]?secret|secret|passwd|password|token|auth)[A-Za-z0-9_]+"
                 r"[\"']?(?:\s*=\s*[\"']?|[\"']\s*:\s*[\"']|(?<![\"'])\s*:\s*[\"']?)\S+",
                 _re.IGNORECASE),
     "possible embedded credential"),
    # Glued key names with NO [: =/is] between name and value
    # (`secretKey <value>`, `myToken <value>`). The value must look like a
    # token (8+ secret-alphabet chars) so prose like "tokens expire soon"
    # does not match; the [: =/is] forms above already catch short values.
    # The glued suffix must contain an uppercase letter, digit, or underscore:
    # "authoritative per-page" is auth + "orative" + the token "per-page", and
    # an all-lowercase suffix is English prose, not a key name. `(?-i:[A-Z])` is
    # case-sensitive even though the arm is compiled with IGNORECASE.
    (_re.compile(r"(?<![A-Za-z0-9_])(?:api[_-]?key|client[_-]?secret|secret|passwd|password|token|auth)"
                 r"[A-Za-z0-9_]*(?:(?-i:[A-Z])|[0-9_])[A-Za-z0-9_]*"
                 r"\s+[\"']?[A-Za-z0-9\-_+/=]{8,}[\"']?",
                 _re.IGNORECASE),
     "possible embedded credential"),
    (_re.compile(r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]*(?:api[_-]?key|client[_-]?secret|secret|passwd|password|token|auth)s?[A-Za-z0-9_]*"
                 r"\s+[\"']?[A-Za-z0-9\-_+/=]{8,}[\"']?",
                 _re.IGNORECASE),
     "possible embedded credential"),
    (_re.compile(r"(?<![A-Za-z0-9_/+])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"),
     "possible JWT"),
)

_GIT_SAFETY_SAMPLE_HEAD = 65_536
_GIT_SAFETY_SAMPLE_MID = 65_536
_GIT_SAFETY_SAMPLE_TAIL = 65_536
# Blobs larger than this are sampled in windows rather than read whole
# (streamed straight from the git object store).
_GIT_SAFETY_STREAM_CAP = 8 * 1024 * 1024


def _git_safety_sample(data: bytes) -> bytes:
    """Bound a blob for regex scanning: small blobs scan whole; large blobs
    keep head+middle+tail windows so a secret anywhere can still be caught."""
    sample_cap = _GIT_SAFETY_SAMPLE_HEAD + _GIT_SAFETY_SAMPLE_MID + _GIT_SAFETY_SAMPLE_TAIL
    if len(data) <= max(sample_cap, _GIT_SAFETY_STREAM_CAP):
        return data
    midpoint = len(data) // 2
    half_mid = _GIT_SAFETY_SAMPLE_MID // 2
    return (data[:_GIT_SAFETY_SAMPLE_HEAD] + b"\n"
            + data[midpoint - half_mid:midpoint + half_mid] + b"\n"
            + data[-_GIT_SAFETY_SAMPLE_TAIL:])


def _git_safety_known(workdir: Workdir) -> tuple:
    """Known dda governance files under evidence dirs: exempt from extension
    and filename checks, but still content-scanned for secrets (SPEC §11:
    dda's own committed records, not analysis data). This includes the
    review/packet JSONs: committing goldfish calls and packet manifests is
    the documented flow, so without this exemption G9 could never pass
    once reviews exist."""
    specs_rel = workdir.specs_dir.relative_to(workdir.root).as_posix()
    runs_rel = (workdir.analysis / "runs").relative_to(workdir.root).as_posix()
    approvals_rel = (workdir.analysis / "approvals").relative_to(workdir.root).as_posix()
    reviews_rel = (workdir.analysis / "reviews").relative_to(workdir.root).as_posix()
    packets_rel = (workdir.analysis / "packets").relative_to(workdir.root).as_posix()
    return (
        _re.compile(_re.escape(specs_rel) + r"/v\d+\.md\Z"),
        _re.compile(_re.escape(runs_rel) + r"/kernels/[^/]+\.json\Z"),
        _re.compile(_re.escape(runs_rel) + r"/blobs/[0-9a-f]{64}\Z"),
        _re.compile(_re.escape(approvals_rel) + r"/[^/]+\.json\Z"),
        _re.compile(_re.escape(reviews_rel) + r"/goldfish/[^/]+\.json\Z"),
        _re.compile(_re.escape(reviews_rel) + r"/goldfish/[^/]+\.md\Z"),
        _re.compile(_re.escape(packets_rel) + r"/[^/]+/manifest\.json\Z"),
        _re.compile(_re.escape(packets_rel) + r"/[^/]+/.+\Z"),
    )


def _git_safety_evidence(workdir: Workdir, spec_lock_record: dict | None) -> set[str]:
    """Lock/governance evidence paths exempt from the safety scan (SPEC §11:
    these are dda's own committed records, not analysis data). Sub-directories
    that hold evidence (specs/, runs/, approvals/) are NOT blanket-exempt:
    only known governance filenames under them skip the extension/name
    checks, and everything there is still content-scanned for secrets."""
    exempt_paths: set[str] = set()

    def add(p: Path) -> None:
        try:
            exempt_paths.add(p.relative_to(workdir.root).as_posix())
        except ValueError:
            pass

    add(workdir.spec_path)
    add(workdir.lock_path)
    add(ledger_path(workdir))
    add(workdir.config_path)
    add(workdir.wayfinder_path)
    add(workdir.root / ".gitignore")
    add(runs_log(workdir))
    add(audit_log(workdir))
    add(specs_tried(workdir))
    add(approvals_index(workdir))
    # Stage 5/7 evidence: dda's own committed records (like runs.log and
    # specs-tried.jsonl above), so G9 stays satisfiable once a profile or
    # verify run exists. Still content-scanned for secrets like the rest.
    # The lineage chain is the same kind of record: its .jsonl suffix
    # would otherwise trip the data-format check.
    from .lineage import lineage_log
    add(lineage_log(workdir))
    add(workdir.analysis / "profile.json")
    add(workdir.analysis / "verify.json")
    for chained in workdir_chains(workdir):
        add(chained)
    for pin in (spec_lock_record.get("pins") if spec_lock_record else []) or []:
        add(workdir.definitions / f"{pin.split('@', 1)[0]}.md")
    return exempt_paths


def _git_safety_stream_git_blob(workdir: Workdir, relpath: str) -> bytes | None:
    """Stream a git object with bounded memory, keeping head+middle+tail."""
    git_exe = shutil.which("git")
    if not git_exe:
        return None
    try:
        proc = subprocess.Popen([git_exe, "-C", str(workdir.root), "show", ":./" + relpath],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return None
    chunks: list[bytes] = []
    total_bytes = 0
    try:
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65_536)
            if not chunk:
                break
            chunks.append(chunk)
            total_bytes += len(chunk)
            if total_bytes > _GIT_SAFETY_STREAM_CAP:
                break
        data = b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
    if proc.returncode != 0 or not data:
        return None
    return _git_safety_sample(data)


def _git_safety_blob(workdir: Workdir, relpath: str) -> bytes | None:
    """Best-effort content for a git-listed path: the whole workdir file up
    to a cap (else head+middle+tail windows), else the index blob streamed
    with bounded memory."""
    file_path = workdir.root / relpath
    try:
        if file_path.is_file():
            size = file_path.stat().st_size
            if size <= _GIT_SAFETY_STREAM_CAP:
                return file_path.read_bytes()
            with open(file_path, "rb") as blob_file:
                head = blob_file.read(_GIT_SAFETY_SAMPLE_HEAD)
                blob_file.seek(size // 2 - _GIT_SAFETY_SAMPLE_MID // 2)
                middle = blob_file.read(_GIT_SAFETY_SAMPLE_MID)
                blob_file.seek(-_GIT_SAFETY_SAMPLE_TAIL, 2)
                tail = blob_file.read(_GIT_SAFETY_SAMPLE_TAIL)
            return head + b"\n" + middle + b"\n" + tail
    except OSError:
        pass
    streamed = _git_safety_stream_git_blob(workdir, relpath)
    if streamed is not None:
        return streamed
    try:
        git_result = _git(workdir.root, "show", ":./" + relpath, check=False)
        if git_result.returncode == 0:
            return _git_safety_sample(git_result.stdout.encode("utf-8", "ignore"))
    except Exception:
        pass
    return None


_TABULAR_NUM_RE = _re.compile(r"^-?\d[\d.,%]*$")


def _looks_like_tabular(text: str) -> bool:
    """Delimited-rows sniff for extensionless files: several non-empty lines
    share one delimiter with identical field counts and a third of the cells
    look numeric — or the file is a run of single numeric tokens. Plain prose
    (ragged delimiters, no numbers) does not match."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 4:
        return False
    for delim in (",", "\t", "|", ";"):
        counts = [ln.count(delim) for ln in lines]
        if counts[0] >= 1 and len(set(counts)) == 1:
            cells = [c.strip() for ln in lines for c in ln.split(delim)]
            cells = [c for c in cells if c]
            if cells and sum(1 for c in cells if _TABULAR_NUM_RE.match(c)) / len(cells) >= 1 / 3:
                return True
    if len(lines) >= 5:
        tokens = [ln.strip() for ln in lines]
        if sum(1 for t in tokens if _TABULAR_NUM_RE.match(t)) / len(tokens) >= 0.8:
            return True
    return False


def _classify_git_path(clean: str, base: str, blob: bytes | None, *,
                       ignored: bool, in_exact: bool, known: bool) -> str | None:
    """Reason a path must not go to git, or None. `clean` is the NFKC'd,
    lowercased, trailing-dot/space-stripped rel; `base` its final component.

    Classification (SPEC §11):
    - exact/known governance paths skip extension/name checks but are always
      content-scanned for secrets.
    - gitignored paths cannot reach git, so extension/format checks are
      meaningless there (force-adding lands them back in the status set,
      where the full scan applies) — but secrets anywhere in the workdir
      are a spill risk, so ignored files still get the name and
      content-secret checks. Files under dda-managed build-output dirs
      (`derived/`, `outputs/`) are skipped: they are gitignored binary
      aggregates by construction.
    """
    if base in ("derived", "outputs") or clean.startswith(("derived/", "outputs/")):
        if ignored:
            return None
        # SPEC §11: nothing under derived/ or outputs/ is ever committed, so a
        # force-added `outputs/orders.txt` must fail whatever its extension.
        if not known and not in_exact:
            return "file under a data-output dir (derived/ and outputs/ are never committed)"
    if not known and not in_exact:
        if not ignored:
            if base == ".env" or base.startswith(".env."):
                return "secret file"
            if any(s in GIT_SAFETY_EXTS for s in Path(clean).suffixes):
                return "data/secret format"
            if not Path(clean).suffix and blob is not None and b"\0" not in blob:
                try:
                    text = blob.decode("utf-8", "ignore")
                except Exception:
                    text = ""
                if _looks_like_tabular(text):
                    return "possible data file without an extension (delimited rows)"
        if any(rx.search(base) for rx in _GIT_SAFETY_NAME_RES):
            return "suspicious secret-like name"
    if blob:
        if b"\0" in blob:
            # NUL bytes mean binary: a data/key file hiding behind a
            # missing or text-looking extension. Exempt governance
            # files are dda-written text and never trip this, and
            # gitignored paths skip it (aggregates live there).
            if not known and not in_exact and not ignored:
                return "binary content (possible data file without a text extension)"
        else:
            try:
                sample = blob.decode("utf-8", "ignore")
            except Exception:
                sample = ""
            for rx, label in _GIT_SAFETY_SECRET_RES:
                if rx.search(sample):
                    return label
    return None


def _scan_reason(workdir: Workdir | None, relpath: str, blob: bytes | None, *,
                 ignored: bool = False) -> str | None:
    """Classify one workdir-relative path (unit-testable entry point used by
    `git_safety_scan`). `rel` may be a bare filename in tests."""
    stripped_relpath = relpath.strip()
    # NFKC before the suffix/name checks: Unicode homoglyphs (fullwidth
    # stops, letter-like punctuation) fold to their ASCII counterparts,
    # so "backup．csv" (U+FF0E) cannot dodge the format list.
    normalized_relpath = unicodedata.normalize("NFKC", stripped_relpath).lower()
    # Windows strips trailing dots/spaces from names, so `orders.csv.`
    # and `secret. ` are `orders.csv` and `secret` on disk: strip them
    # before the checks or the scan sees a different file than the OS does.
    clean = normalized_relpath.rstrip(". ") or normalized_relpath
    base = clean.rsplit("/", 1)[-1]
    exempt_paths: set[str] = set()
    known_patterns: tuple = ()
    if workdir is not None:
        try:
            spec_lock_record = lockstate.read_lock(workdir)
        except DdaError:
            spec_lock_record = None
        exempt_paths = _git_safety_evidence(workdir, spec_lock_record)
        known_patterns = _git_safety_known(workdir)
    in_exact = clean in exempt_paths
    known = any(rx.match(clean) for rx in known_patterns)
    return _classify_git_path(clean, base, blob, ignored=ignored,
                              in_exact=in_exact, known=known)


def git_safety_scan(workdir: Workdir) -> list[str]:
    """Paths that must not go to git: data formats, key material, secret names.

    Scans everything git sees (tracked files = committed + staged, plus
    untracked-but-not-ignored files from `git status`), plus gitignored
    files (which cannot reach git but can hide spills — `.analysis/*.spill/`
    is ignored by the template yet must still be scanned). Dda's own
    lock/governance evidence skips the extension/name checks but is still
    content-scanned for key material. Content-scans textish files for key
    material so secrets in `.txt` or extensionless files are caught too.
    """
    workdir.require_initialized()
    spec_lock_record = None
    try:
        spec_lock_record = lockstate.read_lock(workdir)
    except DdaError:
        spec_lock_record = None
    exempt_paths = _git_safety_evidence(workdir, spec_lock_record)
    known_patterns = _git_safety_known(workdir)
    tracked = [t for t in _git(workdir.root, "ls-files", "-z").stdout.split("\0") if t]
    # `ls-files` paths are relative to `-C workdir.root` (the workdir), but
    # porcelain `status` paths are always repo-ROOT-relative and cover the
    # whole repo. For a workdir nested in a bigger repo, scope status to the
    # workdir (`-- .`) and strip the repo prefix so both lists are
    # workdir-relative (`:./<rel>` index reads below rely on that too).
    prefix_result = _git(workdir.root, "rev-parse", "--show-prefix", check=False)
    prefix = prefix_result.stdout.strip().replace("\\", "/") if prefix_result.returncode == 0 else ""
    status_output = _git(workdir.root, "status", "--porcelain=v1", "--untracked-files=all", "-z", "--", ".").stdout
    status_tokens = status_output.split("\0")
    idx = 0
    status_paths: list[str] = []
    while idx < len(status_tokens):
        status_entry = status_tokens[idx]
        idx += 1
        if len(status_entry) < 4:
            continue
        status_code, path = status_entry[:2], status_entry[3:]
        if status_code[0] in ("R", "C"):
            if idx < len(status_tokens) and status_tokens[idx]:
                idx += 1  # skip the rename/copy source; scan the destination
            if not path:
                continue
        if path and prefix:
            path = path[len(prefix):] if path.startswith(prefix) else ""
        if path:
            status_paths.append(path)
    ignored_result = _git(workdir.root, "ls-files", "--others", "--ignored",
               "--exclude-standard", "-z", check=False)
    ignored_paths = [t for t in ignored_result.stdout.split("\0") if t] if ignored_result.returncode == 0 else []
    active_paths = set(tracked) | set(status_paths)
    problems: list[str] = []
    for relpath in sorted(active_paths):
        stripped_relpath = relpath.strip()
        if not stripped_relpath or stripped_relpath.startswith(".git/") or stripped_relpath == ".git":
            continue
        reason = _scan_reason(workdir, stripped_relpath, _git_safety_blob(workdir, stripped_relpath), ignored=False)
        if reason:
            problems.append(f"{stripped_relpath} ({reason})")
    # Gitignored files cannot reach git — but a spill or a key hidden behind
    # a gitignore entry is still a leak in the workdir, and the template
    # itself ignores `.analysis/*.spill/`. Classify them with ignored=True:
    # name + secret-content checks, no format/binary checks (force-adding
    # such a file lands it in the status set, where the full scan applies).
    for relpath in sorted(set(ignored_paths) - active_paths):
        stripped_relpath = relpath.strip()
        if not stripped_relpath or stripped_relpath.startswith(".git/") or stripped_relpath == ".git":
            continue
        reason = _scan_reason(workdir, stripped_relpath, _git_safety_blob(workdir, stripped_relpath), ignored=True)
        if reason:
            problems.append(f"{stripped_relpath} ({reason})")
    return problems


# ---------- dda lock ----------

def _note_amendment_deviation(workdir: Workdir, reason: str | None, sections: dict, version: int) -> None:
    """Log an amendment after a plan yes as a deviation, naming the changed sections (§5).

    Only when a plan approval exists: an old workdir with no plan yes has
    nothing to deviate from, and its footer does not carry the field.
    """
    from . import approvals as _approvals, deviations as _deviations
    try:
        if not _approvals.list_approvals(workdir, "plan"):
            return
    except (DdaError, OSError):
        return
    previous_sections: dict = {}
    try:
        previous_sections = lockhash.parse_sections(read_text_lf(workdir.specs_dir / f"v{version - 1}.md"))
    except (DdaError, OSError):
        pass
    changed_sections = sorted(name for name in set(previous_sections) | set(sections)
                     if name != lockhash.PREAMBLE
                     and lockhash.normalize_ws(previous_sections.get(name, "")) != lockhash.normalize_ws(sections.get(name, "")))
    bound_sections = [c for c in changed_sections if c not in _approvals.FREE_SECTIONS]
    deviation_summary = ("amended the spec after the plan yes: changed " + (", ".join(changed_sections) or "no section text")
            + (f" (bound sections moved: {', '.join(bound_sections)} — the plan digest changed)" if bound_sections else ""))
    try:
        _deviations.append(workdir, "call", deviation_summary, reason or "no reason given for the amendment")
    except (DdaError, OSError):
        pass


def do_lock(workdir: Workdir, amend: str | None = None) -> dict:
    workdir.require_initialized()
    problems, merged = verify_all(workdir)
    if problems:
        raise DdaError("evidence chain failed to verify — stop and ask (§3.2 case 8):\n  - " + "\n  - ".join(problems),
                       EXIT_CHAIN)
    spec_text = read_text_lf(workdir.spec_path)
    lock_components = lockhash.compute(workdir, spec_text)
    sections = lockhash.parse_sections(spec_text)
    prior_exposure = sections.get("Prior exposure", "")
    if not lockhash.normalize_ws(prior_exposure):
        raise DdaError("spec: '## Prior exposure' is required (§4.1); write 'none known' or list each exposure")

    existing_lock_record = lockstate.read_lock(workdir)
    last_ledger_lock = last_lock_record(workdir)
    if existing_lock_record:
        state, detail, _ = lockstate.quick_status(workdir)
        if state == "tampered":
            raise DdaError(f"lock state tampered: {detail} — stop and ask (§3.2 case 8)", EXIT_CHAIN)
        if existing_lock_record["lock_hash"] == lock_components.lock_hash and not amend:
            return {"noop": True, **{k: v for k, v in existing_lock_record.items() if not k.startswith("_")}}
        if not amend:
            raise DdaError(f"spec, config, or definitions changed since lock v{existing_lock_record['version']}; "
                           "re-lock as an amendment: `dda lock --amend \"<reason>\"` (§3.1)")
    elif last_ledger_lock:
        raise DdaError("ledger records a lock but spec.lock is missing — stop and ask (§3.2 case 8)", EXIT_CHAIN)
    elif amend:
        raise DdaError("nothing to amend: no lock yet; run `dda lock`")

    version = (last_ledger_lock.get("version", 0) if last_ledger_lock else 0) + 1
    exposure_findings = exposure(workdir, lock_components.aliases, None)
    label = label_for(exposure_findings, prior_exposure)
    locked_ts = time.time()
    watermarks = {"runs": _last_seq(runs_log(workdir)), "audit": _last_seq(audit_log(workdir)), "unbound": _last_seq(unbound_log())}

    versioned_spec_path = workdir.specs_dir / f"v{version}.md"
    if versioned_spec_path.exists():
        raise DdaError(f"{versioned_spec_path} already exists but the ledger has no v{version} lock — stop and ask (§3.2 case 8)",
                       EXIT_CHAIN)
    workdir.specs_dir.mkdir(parents=True, exist_ok=True)
    with open(versioned_spec_path, "w", encoding="utf-8", newline="\n") as spec_file:
        spec_file.write(spec_text)

    spec_lock_record = {
        "format": lockstate.LOCK_FILE_FORMAT,
        "version": version,
        "lock_hash": lock_components.lock_hash,
        "spec_hash": lock_components.spec_hash,
        "config_hash": lock_components.config_hash,
        "pins": lock_components.pins,
        "aliases": lock_components.aliases,
        "tier": lock_components.tier,
        "rung": lock_components.rung,
        "label": label,
        "locked_at": chain.now_iso(),
        "locked_ts": round(locked_ts, 3),
        "watermarks": watermarks,
        "amend_reason": amend,
        "prev_lock_hash": existing_lock_record["lock_hash"] if existing_lock_record else None,
        "milestone": workdir.milestone,
        "dda_home": canonical_path(dda_home()),
    }
    exposure_summary = {k: len(v) for k, v in exposure_findings.items() if v}
    chain.append(ledger_path(workdir), {
        "type": "amendment" if existing_lock_record else "lock", "version": version, "lock_hash": lock_components.lock_hash,
        "label": label, "post_data": label.startswith("post-data"), "reason": amend, "watermarks": watermarks,
        "exposure": exposure_summary, "spec_file": f"specs/v{version}.md", "tier": lock_components.tier, "rung": lock_components.rung,
    })
    from . import lineage as _lineage
    _lineage.stage_event(workdir, "amendment" if existing_lock_record else "lock",
                         lock_hash=lock_components.lock_hash, version=version, label=label,
                         reason=amend, tier=lock_components.tier, rung=lock_components.rung)
    if existing_lock_record:
        _note_amendment_deviation(workdir, amend, sections, version)
    with open(workdir.lock_path, "w", encoding="utf-8", newline="\n") as lock_file:
        json.dump(spec_lock_record, lock_file, indent=2, sort_keys=True)
        lock_file.write("\n")
    lockstate.write_cache(workdir, lockstate.read_lock(workdir))

    from . import binding
    binding.refresh_registry(workdir)

    commit_paths = [workdir.spec_path, versioned_spec_path, workdir.lock_path, ledger_path(workdir), workdir.config_path, workdir.root / ".gitignore",
             runs_log(workdir), audit_log(workdir), specs_tried(workdir)]
    commit_paths += [workdir.definitions / f"{p.split('@', 1)[0]}.md" for p in lock_components.pins]
    if blobs_dir(workdir).is_dir() and any(blobs_dir(workdir).iterdir()):
        commit_paths.append(blobs_dir(workdir))
    # Pin chain lengths in the commit message so a later restore of an
    # older prefix fails closed against git history.
    commit_sha = git_commit(workdir.root, commit_paths, f"dda lock v{version} {lock_components.lock_hash[:12]} ({label})"
                     + (f"\n\nAmendment: {amend}" if amend else ""),
                     trailers=chain_head_trailers(workdir))
    spec_lock_record["commit"] = commit_sha
    spec_lock_record["exposure"] = exposure_findings
    spec_lock_record["merged_spills"] = merged
    return spec_lock_record


# ---------- gate G4 ----------

def write_wayfinder(workdir: Workdir, gate: str, passed: bool, reason: str) -> None:
    line = f"{gate}: {'pass' if passed else 'fail'} — {reason}"
    with open(workdir.wayfinder_path, "a", encoding="utf-8", newline="\n") as wayfinder_file:
        wayfinder_file.write(line + "\n")


def hook_faults(workdir: Workdir) -> list[str]:
    """Hook faults the evidence logs can prove (§6.8), shared by G6 and the footer.

    A session with runs.log lines but no verifiable heartbeat log, a `seen`
    call with no `done`, and a kernel data-open with no matching run are all
    faults. One exception: this session's own newest `seen`, when it is that
    session's last record. `dda gate` writes its pre-hook `seen` before the
    gate runs, so G6 would otherwise always find its own call in flight
    (D1b) — no other `seen` is skipped, and a dangling `seen` mid-log, a
    `seen` from another session, or no session id all still fail.
    """
    problems: list[str] = []
    run_records = chain.read_records(runs_log(workdir))
    sessions = {str(r.get("session") or "") for r in run_records} - {""}
    for logged_session_id in sorted(sessions):
        heartbeat_path = heartbeat_log(logged_session_id)
        if not heartbeat_path.is_file():
            problems.append(f"session {logged_session_id}: runs.log lines but no heartbeat log (hook fault, §6.8)")
        else:
            problems += [f"heartbeat {logged_session_id}: {p}" for p in chain.verify(heartbeat_path)[:2]]
    seen = [(str(r.get("session")), str(r.get("call"))) for r in run_records
            if r.get("type") == "seen" and r.get("call")]
    done_call_keys = {(str(r.get("session")), str(r.get("call"))) for r in run_records
                if r.get("type") == "done" and r.get("call")}
    dangling_calls = [k for k in seen if k not in done_call_keys]
    session_id = os.environ.get("HERMES_SESSION_ID") or ""
    if session_id and dangling_calls:
        own_session_records = [r for r in run_records if str(r.get("session")) == session_id]
        last_own_record = own_session_records[-1] if own_session_records else None
        own_call_key = (session_id, str((last_own_record or {}).get("call")))
        if last_own_record is not None and last_own_record.get("type") == "seen" and own_call_key in dangling_calls:
            dangling_calls = [k for k in dangling_calls if k != own_call_key]
    if dangling_calls:
        problems.append("runs.log seen without done (hook fault): "
                        + ", ".join(f"{s}/{c}" for s, c in dangling_calls[:5]))
    run_ids = {str(r.get("call")) for r in run_records
               if r.get("type") == "done" and r.get("kind") == "data" and r.get("call")}
    unmatched_run_ids = set()
    for audit_record in chain.read_records(audit_log(workdir)):
        if audit_record.get("type") == "audit" and audit_record.get("event") in ("open", "duckdb-read", "polars-read", "pyarrow-read"):
            if audit_record.get("aliases") and str(audit_record.get("run_id") or "") not in run_ids:
                unmatched_run_ids.add(str(audit_record.get("run_id") or "<none>"))
    if unmatched_run_ids:
        problems.append(f"audit log shows data opens with no matching run ({', '.join(sorted(unmatched_run_ids))}): "
                        "hook fault or evasion (§6.8)")
    return problems


def repaired_runslog_calls(workdir: Workdir) -> list[dict]:
    """`done` records appended by the sanctioned runs.log repair (§6.8)."""
    return [r for r in chain.read_records(runs_log(workdir))
            if r.get("type") == "done" and r.get("repaired")]


def repair_runslog(workdir: Workdir, call: str, reason: str, session: str | None = None) -> dict:
    """Close a dangling `seen` a lost worker left open (§6.8).

    A managed worker that dies mid-tool-call never delivers `post_tool_call`,
    so the runs.log `seen` has no `done` and no agent act can close it. This
    appends the missing `done` through the locked appender, marked `repaired`
    with the human's reason, and forces a deviation entry so the footer
    discloses it. Fails closed: no reason, no repair; a call that is not a
    currently dangling `seen` is refused (no invented evidence).
    """
    workdir.require_initialized()
    reason = " ".join(str(reason or "").split())
    if not reason:
        raise DdaError("repair-runslog needs a human-recorded reason (--why); refusing closed")
    run_records = chain.read_records(runs_log(workdir))
    matching_seen_records = [r for r in run_records if r.get("type") == "seen" and str(r.get("call")) == call
             and (session is None or str(r.get("session")) == session)]
    if not matching_seen_records:
        raise DdaError(f"repair-runslog: no `seen` record for call {call!r}"
                       + (f" in session {session}" if session else "") + " — refusing to invent a done")
    done_call_keys = {(str(r.get("session")), str(r.get("call"))) for r in run_records
                if r.get("type") == "done" and r.get("call")}
    dangling_records = [r for r in matching_seen_records if (str(r.get("session")), str(r.get("call"))) not in done_call_keys]
    if not dangling_records:
        raise DdaError(f"repair-runslog: call {call!r} already has a done record — nothing to repair")
    dangling_keys = {(str(r.get("session")), str(r.get("call"))) for r in dangling_records}
    if len(dangling_keys) > 1:
        raise DdaError(f"repair-runslog: call {call!r} dangles in more than one session; pass --session")
    dangling_seen = dangling_records[-1]
    repair_record = {"type": "done", "session": dangling_seen.get("session"), "tool": dangling_seen.get("tool") or "",
           "call": call, "aliases": dangling_seen.get("aliases") or [], "kind": "other", "variant": None,
           "repaired": {"why": reason[:500], "by": os.environ.get("HERMES_SESSION_ID") or "",
                        "t": chain.now_iso()}}
    chain.append(runs_log(workdir), repair_record)
    from . import deviations as _deviations
    _deviations.append(workdir, "fix",
                       f"runs.log repair: closed dangling seen {call} (session {dangling_seen.get('session')})",
                       reason, step="G6", commit=False)
    try:
        if in_git_repo(workdir.root):
            git_commit(workdir.root, [runs_log(workdir), _deviations.log_path(workdir)],
                       f"dda repair-runslog {call}: {reason[:60]}"[:120],
                       trailers=chain_head_trailers(workdir))
    except (DdaError, OSError):
        pass  # the records are chained; the commit is best effort (like a deviation)
    return repair_record


def gate_g6(workdir: Workdir) -> tuple[bool, str, dict]:
    """Analyze gate (§3 stage 6): no orphan runs, frozen bodies, ledger reasons, heartbeat complete."""
    from . import kernel as _kernel
    problems: list[str] = []
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return False, "G6 fail: no spec.lock (run `dda lock` first)", {}
    state, detail, _ = lockstate.quick_status(workdir)
    if state != "valid":
        return False, f"G6 fail: lock is not valid ({state}: {detail}); re-lock before Analyze", {
            "major": f"lock state is not valid ({state}: {detail}) — tampered or rolled-back "
                     "evidence stops the run (§3.2 case 8)"}
    lock_components = lockhash.compute(workdir)
    if lock_components.lock_hash != spec_lock_record["lock_hash"]:
        return False, "G6 fail: lock does not match the live spec/config (run `dda lock --amend \"<reason>\"`)", {
            "major": "the spec, config, or a definition changed since the lock; re-lock as an "
                     "amendment and ask whether the plan still holds (§7.1)"}
    last_ledger_lock = last_lock_record(workdir)
    if not last_ledger_lock or last_ledger_lock.get("lock_hash") != spec_lock_record["lock_hash"]:
        return False, "G6 fail: no ledger lock entry for this lock hash", {
            "major": "no ledger entry for this lock hash: the lock state was rewritten (§3.2 case 8)"}
    chain_problems, _ = verify_all(workdir)
    if chain_problems:
        problems.append(f"chains broken: {'; '.join(chain_problems[:3])}")
    registered_variants = _kernel.registrations(workdir)
    frozen_hashes = {r.get("variant"): r.get("frozen_hash")
               for r in chain.read_records(specs_tried(workdir)) if r.get("type") == "freeze"}
    kernel_runs = [r for r in chain.read_records(specs_tried(workdir)) if r.get("type") == "run"]
    locked_variant = _kernel.locked_variant_id(workdir)
    data_done_records = [r for r in chain.read_records(runs_log(workdir)) if r.get("type") == "done" and r.get("kind") == "data"]

    orphans = sorted({str(r.get("variant") or "<none>") for r in data_done_records if r.get("variant") not in registered_variants})
    if orphans:
        problems.append(f"orphan runs: data reads with no registered variant ({', '.join(orphans)})")
    for run_record in kernel_runs:
        variant_id = run_record.get("variant")
        if variant_id not in registered_variants:
            problems.append(f"orphan kernel run {run_record.get('run_id')} under unknown variant {variant_id!r}")
        elif frozen_hashes.get(variant_id) and run_record.get("body_hash") != frozen_hashes.get(variant_id):
            problems.append(f"variant {variant_id!r} ran body {str(run_record.get('body_hash'))[:12]} after freezing "
                            f"{str(frozen_hashes.get(variant_id))[:12]}")
        kernel_record_path = _kernel.kernel_record_path(workdir, run_record)
        if kernel_record_path is None or not kernel_record_path.is_file():
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} has no kernel record")
            continue
        # The `run` entry hash-binds its kernel record: a hand-edited
        # record file no longer matches and fails here.
        if not run_record.get("kernel_hash"):
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record is not hash-bound "
                            "(no kernel_hash on the run entry; re-run with this build)")
            continue
        try:
            actual_kernel_hash = hashlib.sha256(kernel_record_path.read_bytes()).hexdigest()
        except OSError as exc:
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record unreadable ({exc})")
            continue
        if actual_kernel_hash != run_record.get("kernel_hash"):
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record hash mismatch "
                            "(edited or forked?)")
            continue
        # IPC binding (§10.1): the record must come from the locked-subprocess
        # path (`ipc: true`, policy hash matching this run entry) and be
        # bound to the same lock hash. A hand-written record that merely
        # carries a kernel_hash fails here.
        try:
            kernel_record = json.loads(kernel_record_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            kernel_record = {}
        if not kernel_record.get("ipc"):
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record predates the "
                            "locked-subprocess IPC path (no ipc marker; re-run with this build)")
        elif kernel_record.get("lock_hash") != run_record.get("lock_hash"):
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record lock hash "
                             "does not match the run entry")
        elif not run_record.get("policy_hash") or kernel_record.get("policy_hash") != run_record.get("policy_hash"):
            problems.append(f"run {run_record.get('run_id')} of variant {variant_id!r} kernel record policy hash "
                            "does not match the run entry (policy snapshot mismatch?)")
    # Every successful run must pair with a kernel-start in the audit log:
    # a `run` entry plus a kernel JSON with no booted kernel behind them
    # is a fabricated run. kernel-start reaches the log only through the
    # parent's IPC import (§10.1), so the pairing also proves the import
    # ran. (Failed starts never ran user code, so they are exempt from
    # the pairing.)
    started_run_ids = set()
    for audit_record in chain.read_records(audit_log(workdir)):
        if audit_record.get("type") == "audit" and audit_record.get("event") in ("kernel-start", "kernel-launch"):
            audit_run_id = audit_record.get("run_id")
            if audit_run_id:
                started_run_ids.add(str(audit_run_id))
    for run_record in kernel_runs:
        if run_record.get("returncode", 0) == 0 and str(run_record.get("run_id")) not in started_run_ids:
            problems.append(f"run {run_record.get('run_id')} of variant {run_record.get('variant')!r} has no kernel-start "
                            "in the audit log (kernel never started?)")
    registered_ledger_entries = {(ledger_record.get("variant"), (ledger_record.get("why") or "").strip()) for ledger_record in chain.read_records(ledger_path(workdir))
                  if ledger_record.get("type") == "variant-registered"}
    for variant_id in sorted(registered_variants):
        if not any(v == variant_id and w for v, w in registered_ledger_entries):
            problems.append(f"variant {variant_id!r} has no ledger entry with a reason")
    # The kernel audit log is the independent second source (§6.8), and the
    # heartbeat/seen-done checks live in hook_faults so the footer reports
    # exactly what G6 checks (D4).
    problems += hook_faults(workdir)
    info = {"variants": len(registered_variants), "runs": len(kernel_runs), "locked": locked_variant, "orphans": sorted(orphans)}
    if chain_problems:
        info["major"] = ("an evidence chain does not verify (tampered or deleted); stop and ask "
                         "(§3.2 case 8)")
    if problems:
        return False, "G6 fail: " + "; ".join(problems[:6]), info
    total_tried = len(registered_variants) + ledger_summary(workdir)["versions"]
    return True, (f"G6 pass: {len(data_done_records)} data run(s) under {len(registered_variants)} registered variant(s) "
                  f"({total_tried} tried incl. spec versions), locked variant {locked_variant or 'none marked'}, "
                  "heartbeat complete"), info


def gate_g4(workdir: Workdir) -> tuple[bool, str, dict]:
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return False, "no lock; run `dda lock`", {}
    state, detail, _ = lockstate.quick_status(workdir)
    if state != "valid":
        # §7.2: tampered lock state or a lock that no longer recomputes is major.
        return False, f"lock not valid ({state}: {detail})", {
            "major": f"lock state is not valid ({state}: {detail}) — tampered or rolled-back "
                     "evidence stops the run (§3.2 case 8)"}
    lock_components = lockhash.compute(workdir)
    if lock_components.lock_hash != spec_lock_record["lock_hash"]:
        return False, "lock hash does not recompute", {
            "major": "the spec, config, or a definition changed since the lock; the plan yes no "
                     "longer covers this state (§7.1)"}
    last_ledger_lock = last_lock_record(workdir)
    if not last_ledger_lock or last_ledger_lock.get("lock_hash") != spec_lock_record["lock_hash"] or last_ledger_lock.get("version") != spec_lock_record["version"]:
        return False, "spec.lock does not match the last ledger lock entry", {
            "major": "spec.lock does not match the ledger head: the lock state was rewritten or "
                     "rolled back (§3.2 case 8)"}
    problems, merged = verify_all(workdir)
    if problems:
        return False, "evidence chain: " + "; ".join(problems), {
            "major": "an evidence chain does not verify (tampered or deleted); stop and ask "
                     "(§3.2 case 8)"}
    exposure_findings = exposure(workdir, spec_lock_record["aliases"], spec_lock_record.get("watermarks"))
    prior_exposure = lockhash.parse_sections(read_text_lf(workdir.spec_path)).get("Prior exposure", "")
    recomputed_label = label_for(exposure_findings, prior_exposure)
    effective_label = lockstate.worst_label(ledger_summary(workdir)["effective_label"], recomputed_label)
    if effective_label != ledger_summary(workdir)["effective_label"]:
        sessions = sorted({f.get("session") for k in ("unbound", "other_workdirs", "session_history", "rebind")
                           for f in exposure_findings[k] if f.get("session")})
        chain.append(ledger_path(workdir), {"type": "relabel", "version": spec_lock_record["version"], "label": effective_label,
                                       "reason": "G4 exposure scan", "sessions": sessions,
                                       "exposure": {k: len(v) for k, v in exposure_findings.items() if v}})
    tier = spec_lock_record.get("tier")
    notes = [f"lock v{spec_lock_record['version']} {spec_lock_record['lock_hash'][:12]} ({effective_label})"]
    if merged:
        notes.append(f"merged {merged} spill file(s)")
    if exposure_findings["unbound"]:
        notes.append("unbound sessions: " + ", ".join(sorted({f['session'] for f in exposure_findings['unbound'] if f.get('session')})))
    if exposure_findings["session_history"] or exposure_findings["rebind"]:
        notes.append("workdir hopping: " + ", ".join(sorted({f['session'] for f in exposure_findings['session_history'] + exposure_findings['rebind']
                                                             if f.get('session')})))
    # Config approval (§4.5): a recorded config yes for the exact config
    # hash, checked through the one requirements table. There is one
    # human state — RECORDED — and it passes at every tier.
    from . import approvals as _approvals
    from . import requirements as _requirements
    current_config_hash = lockhash.config_hash(workdir)
    requirements_met, requirement_notes, _info = _requirements.require(workdir, "G4")
    config_approval_status = _approvals.config_status(workdir)
    approval_state = config_approval_status.get("state")
    state_enum = _approvals.ApprovalState
    if approval_state in _approvals.HUMAN_STATES:
        notes.append(f"config approval {approval_state} ({config_approval_status.get('detail')})")
    elif approval_state == state_enum.MISSING.value:
        notes.append(f"no config approval for config {current_config_hash[:12]}")
    elif approval_state in (state_enum.UNCOMMITTED.value, state_enum.STALE.value, state_enum.MALFORMED.value):
        notes.append(f"config approval {approval_state} (covers no current config): {config_approval_status.get('detail')}")
        approval_state = state_enum.MISSING.value
    else:
        notes.append(f"config approval unknown: {config_approval_status.get('detail')}")
        approval_state = state_enum.MISSING.value
    # The pass/fail itself comes from the requirements table; the
    # branches below only add the human-readable disclosure notes.
    passed = requirements_met
    if tier == "EXPLORE" and approval_state == state_enum.MISSING.value:
        notes.append("unapproved config disclosed at EXPLORE")
    elif approval_state != state_enum.MISSING.value or not requirements_met:
        if not requirements_met:
            notes.append(f"data reads block at {tier or 'undeclared tier'} until your chat yes is "
                         f"recorded for the new config (`dda approve config --yes \"...\"`, "
                         f"then `dda approved config`)")
    return passed, "; ".join(notes), {"label": effective_label, "exposure": exposure_findings, "config_approval": approval_state}


__all__ = ["do_lock", "gate_g4", "verify_all", "ledger_summary", "last_lock_record", "exposure", "label_for",
           "runs_log", "audit_log", "ledger_path", "specs_tried", "approvals_index", "unbound_log", "baseline_ledger",
           "heartbeat_log", "blobs_dir", "workdir_chains", "write_wayfinder", "in_git_repo", "_git",
           "git_safety_scan", "GIT_SAFETY_EXTS"]
