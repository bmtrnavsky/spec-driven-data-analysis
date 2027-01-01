"""Hash-chained, append-only evidence logs (spec §4.4).

Every writer — hooks, `dda`, later the kernel — appends through `append()`:

  1. exclusive OS lock on `<file>.lock` (msvcrt.locking / fcntl.flock),
     waiting at most LOCK_TIMEOUT_S;
  2. read the last line; `seq = last.seq + 1`, `prev = sha256(last line)`;
  3. one `write` of the new line, flush, fsync;
  4. update the heads mirror (`<dda_home>/heads/<key>.<name>.json`) while
     still holding the lock, then release.

On lock timeout a caller may ask for a spill instead: the record goes to
`<file>.spill/<pid>-<n>.json` and `merge_spills()` folds it into the chain
under the lock later (logged with a `spill-merge` line). An unmerged spill
file at a gate is a hook fault (§6.8).

Lines are canonical JSON (sorted keys, ASCII, no spaces) so the hash of a
line is reproducible from its bytes alone. Stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
import time
from pathlib import Path

from .layout import DdaError, canonical_path, dda_home, legacy_canonical_path, workdir_id

LOCK_TIMEOUT_S = 2.0
GENESIS = "0" * 64

if os.name == "nt":  # pragma: no cover - platform branch
    import msvcrt
else:  # pragma: no cover
    import fcntl


class ChainBusy(Exception):
    """The chain lock could not be taken within the timeout."""


class FileLock:
    """Exclusive lock on a side file. Re-entrant use is not supported."""

    def __init__(self, path: Path, timeout: float = LOCK_TIMEOUT_S):
        self.path = Path(path)
        self.timeout = timeout
        self.fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout
        if os.name == "nt":
            # Windows can refuse this open while another writer unlinks the
            # sidecar; treat it as busy until the shared deadline.
            while True:
                try:
                    lock_file = open(self.path, "a+b")
                    break
                except PermissionError:
                    if time.monotonic() >= deadline:
                        raise ChainBusy(f"evidence log busy: {self.path}") from None
                    time.sleep(0.002 + random.random() * 0.008)
        else:
            lock_file = open(self.path, "a+b")
        reopen_count = 0
        while True:
            try:
                if os.name == "nt":
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                if time.monotonic() >= deadline:
                    lock_file.close()
                    raise ChainBusy(f"evidence log busy: {self.path}") from None
                time.sleep(0.002 + random.random() * 0.008)
                continue
            if os.name != "nt":
                # The previous holder unlinks the sidecar while still holding it,
                # so a waiter can acquire the lock on the unlinked inode. Confirm
                # the opened file is still the file at that path, or open again.
                try:
                    path_stat = os.stat(self.path)
                    held_stat = os.fstat(lock_file.fileno())
                    inode_matches = (path_stat.st_dev, path_stat.st_ino) == (held_stat.st_dev, held_stat.st_ino)
                except OSError:
                    inode_matches = False
                if not inode_matches:
                    try:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                    lock_file.close()
                    # A probe with timeout=0 still gets one reopen: the holder
                    # may have unlinked between our open and flock.
                    if reopen_count >= 1 and time.monotonic() >= deadline:
                        raise ChainBusy(f"evidence log busy: {self.path}") from None
                    reopen_count += 1
                    if time.monotonic() < deadline:
                        time.sleep(0.002 + random.random() * 0.008)
                    lock_file = open(self.path, "a+b")
                    continue
            self.fh = lock_file
            return self

    def __exit__(self, *exc):
        lock_file, self.fh = self.fh, None
        if lock_file is None:
            return False
        # The sidecar is an empty lock marker, not evidence: remove it so
        # dda's own files never trip `gitcheck` (a `<name>.jsonl.lock`
        # sidecar would otherwise match the `.jsonl` data format). On POSIX
        # unlink while the lock is still held; waiters verify the inode after
        # acquiring and reopen the path if it was replaced.
        if os.name == "nt":
            try:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                lock_file.close()
            try:
                os.unlink(self.path)
            except OSError:
                pass
        else:
            try:
                os.unlink(self.path)
            except OSError:
                pass
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                lock_file.close()
        return False


def line_hash(line: bytes) -> str:
    return hashlib.sha256(line.rstrip(b"\n")).hexdigest()


def canonical_line(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def now_iso() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1000):03d}" + time.strftime("%z")


# ---------- heads mirror ----------

def _chain_location(path: Path) -> tuple[str, str | None, str]:
    """(key, workdir root or None, chain name). Splits the spelled path on
    `/.analysis/` (or DDA_HOME) and canonicalizes only the workdir root, so a
    link inside the workdir (for example a symlinked `.analysis/`) cannot move a
    chain to another identity."""
    spelled = legacy_canonical_path(path)
    home_spelled = legacy_canonical_path(dda_home())
    if spelled.startswith(home_spelled + "/"):
        return "global", None, spelled[len(home_spelled) + 1:]
    home_resolved = canonical_path(dda_home())
    resolved_path = canonical_path(path)
    if resolved_path.startswith(home_resolved + "/"):
        return "global", None, resolved_path[len(home_resolved) + 1:]
    marker = "/.analysis/"
    marker_index = spelled.rfind(marker)
    if marker_index < 0:
        raise DdaError(f"{path}: not an evidence chain location (.analysis/ or dda home)")
    workdir_root = canonical_path(spelled[:marker_index])
    return workdir_id(workdir_root), workdir_root, spelled[marker_index + 1:]


def heads_ref(path: Path) -> tuple[str, str]:
    """(key, name) for a chain file: workdir chains are keyed by workdir id and their
    path relative to the workdir; dda-home chains are keyed `global`."""
    key, _root, name = _chain_location(path)
    return key, name


def _current_heads_path(path: Path) -> Path:
    key, name = heads_ref(path)
    return dda_home() / "heads" / f"{key}.{name.replace('/', '__')}.json"


def _legacy_heads_mirrors(path: Path, name: str) -> list[Path]:
    """Mirrors a pre-realpath build wrote under its unresolved-spelling key,
    highest seq first; scanned only when the current-key mirror is absent. A
    stale mirror reached through a retargeted link fails closed at append (the
    mirror seq wins) and points the user at `dda verify-chain`."""
    heads_dir = dda_home() / "heads"
    suffix = "." + name.replace("/", "__") + ".json"
    try:
        candidates = sorted(heads_dir.glob("*.json"))
    except OSError:
        return []
    target_canonical = canonical_path(path)
    matched_mirrors: list[tuple[int, Path]] = []
    for mirror_path in candidates:
        if not mirror_path.name.endswith(suffix):
            continue
        try:
            mirror_meta = json.loads(mirror_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        recorded_file = mirror_meta.get("file") if isinstance(mirror_meta, dict) else None
        if isinstance(recorded_file, str) and canonical_path(recorded_file) == target_canonical:
            seq = mirror_meta.get("seq") if isinstance(mirror_meta.get("seq"), int) else 0
            matched_mirrors.append((seq, mirror_path))
    matched_mirrors.sort(key=lambda item: (-item[0], item[1].name))
    return [mirror_path for _seq, mirror_path in matched_mirrors]


def _legacy_heads_mirror(path: Path, name: str) -> Path | None:
    matches = _legacy_heads_mirrors(path, name)
    return matches[0] if matches else None


def heads_path(path: Path) -> Path:
    key, _root, name = _chain_location(path)
    current = dda_home() / "heads" / f"{key}.{name.replace('/', '__')}.json"
    if not current.exists():
        legacy = _legacy_heads_mirror(path, name)
        if legacy is not None:
            return legacy
    return current


def _workdir_root_for(path: Path) -> Path | None:
    """Workdir root for a workdir chain path, else None (global chains)."""
    try:
        _key, root, _name = _chain_location(path)
    except DdaError:
        return None
    return None if root is None else Path(root)


def _check_dda_home_binding(path: Path) -> None:
    """Refuse when the current DDA_HOME differs from the one recorded at lock.

    The heads mirror path is derived from DDA_HOME, which the agent can
    redirect per command. Without this check an attacker points DDA_HOME at
    a fresh (or forged-mirror) dir to hide a missing or short mirror and
    the anchored-append check below would consult the wrong mirror.
    Global (dda-home) chains carry no lock context and are exempt.
    """
    workdir_root = _workdir_root_for(path)
    if workdir_root is None:
        return
    lock_path = workdir_root / ".analysis" / "spec.lock"
    try:
        lock_bytes = lock_path.read_bytes()
    except OSError:
        return  # pre-lock: nothing recorded yet, nothing to enforce
    try:
        recorded_home = json.loads(lock_bytes).get("dda_home")
    except ValueError:
        return
    if not recorded_home:
        return  # lock predates home binding; nothing to enforce
    current_home = canonical_path(dda_home())
    home_matches = current_home == recorded_home
    if not home_matches and isinstance(recorded_home, str) and os.path.isabs(recorded_home):
        try:
            home_matches = canonical_path(recorded_home) == current_home
        except (OSError, ValueError):
            home_matches = False
    if not home_matches:
        raise DdaError(
            f"{path}: current DDA_HOME ({current_home}) differs from the one recorded "
            f"at lock ({recorded_home}); refusing to consult a different heads mirror "
            f"(restore DDA_HOME or re-lock, §3.2 case 8)")


def _write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_fd, temp_path = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    with os.fdopen(temp_fd, "w", encoding="utf-8", newline="\n") as temp_file:
        json.dump(data, temp_file, sort_keys=True)
        temp_file.flush()
        os.fsync(temp_file.fileno())
    for _ in range(50):
        try:
            os.replace(temp_path, path)
            return
        except PermissionError:  # Windows: a reader has the target open
            time.sleep(0.005)
    os.unlink(temp_path)
    raise DdaError(f"could not update {path}")


def _read_heads(path: Path) -> dict | None:
    try:
        with open(heads_path(path), "r", encoding="utf-8") as heads_file:
            return json.load(heads_file)
    except FileNotFoundError:
        return None


# ---------- reading ----------

def _last_line(path: Path) -> bytes | None:
    try:
        chain_file = open(path, "rb")
    except FileNotFoundError:
        return None
    with chain_file:
        chain_file.seek(0, os.SEEK_END)
        file_size = chain_file.tell()
        if file_size == 0:
            return None
        chunk_buf = b""
        read_offset = file_size
        while read_offset > 0:
            chunk_size = min(65536, read_offset)
            read_offset -= chunk_size
            chain_file.seek(read_offset)
            chunk_buf = chain_file.read(chunk_size) + chunk_buf
            body = chunk_buf[:-1] if chunk_buf.endswith(b"\n") else chunk_buf
            newline_index = body.rfind(b"\n")
            if newline_index >= 0:
                return chunk_buf[newline_index + 1:]
        return chunk_buf


def read_records(path: Path) -> list[dict]:
    """Parse every line (no verification). Missing file -> []."""
    try:
        with open(path, "rb") as chain_file:
            raw_bytes = chain_file.read()
    except FileNotFoundError:
        return []
    records = []
    for raw_line in raw_bytes.split(b"\n"):
        if raw_line.strip():
            try:
                records.append(json.loads(raw_line))
            except ValueError:
                records.append({"__corrupt__": True})
    return records


# ---------- appending ----------

def _committed_checkpoint_seq(path: Path) -> int:
    """Highest seq any git-committed Dda-Chain-Head trailer records for C.

    Consulted on every append path (invariant I7″): the live chain must
    extend the newest committed checkpoint whether or not a mirror is
    present. Returns 0 when the workdir is not a git repo, git is
    unavailable, or no trailer mentions this chain. The history scan is
    cached on the commit/reflog state (ledger.chain_checkpoints).
    """
    from . import ledger as _ledger
    try:
        _key, workdir_root, chain_relpath = _chain_location(path)
    except DdaError:
        return 0
    if workdir_root is None:
        return 0
    highest_seq = 0
    for _sha, checkpoint_heads in _ledger.chain_checkpoints(Path(workdir_root)):
        try:
            head_entry = checkpoint_heads.get(chain_relpath)
        except (AttributeError, TypeError):
            continue
        if isinstance(head_entry, dict) and isinstance(head_entry.get("seq"), int):
            highest_seq = max(highest_seq, head_entry["seq"])
    return highest_seq


def _append_locked(path: Path, record: dict) -> dict:
    # Anchored append (invariant I6): a chain file may only be extended
    # exactly at its mirrored head. Restoring an older prefix — with or
    # without the mirror — fails closed instead of silently restarting.
    _check_dda_home_binding(path)
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except FileNotFoundError:
        data = None
    heads = _read_heads(path)
    mirror_seq = heads.get("seq") if isinstance(heads, dict) else None
    if not isinstance(mirror_seq, int) or mirror_seq < 1:
        heads, mirror_seq = None, 0
    if not data:
        # Missing or empty file: a fresh chain starts only from genesis.
        # A non-empty mirror means evidence was deleted (`git clean
        # -fdx` / `git stash -u` remove the file but not the mirror);
        # a committed checkpoint recording this chain means the file was
        # deleted and the mirror rolled back or redirected.
        if mirror_seq > 0:
            raise DdaError(
                f"{path}: file is missing or empty but the heads mirror records "
                f"seq {mirror_seq} (evidence was deleted, e.g. by `git clean -fdx` "
                f"or `git stash -u`); restore it before appending (§3.2 case 8)")
        ckpt = _committed_checkpoint_seq(path)
        if ckpt > 0:
            raise DdaError(
                f"{path}: file is missing or empty with no heads mirror, but a "
                f"committed checkpoint records seq {ckpt} for this chain — "
                f"the chain is below committed checkpoint; restore it before "
                f"appending (§3.2 case 8)")
        seq, prev = 1, GENESIS
    else:
        if not data.endswith(b"\n"):
            raise DdaError(f"{path}: last line is incomplete (torn write); run `dda verify-chain`")
        lines = data.split(b"\n")
        lines.pop()  # trailing newline
        n = len(lines)
        last = lines[-1]
        ckpt = _committed_checkpoint_seq(path)
        if ckpt > n:
            raise DdaError(
                f"{path}: live chain holds {n} line(s) but a committed "
                f"checkpoint records seq {ckpt} for this chain — the prefix "
                f"was rolled back; restore the newer prefix before appending "
                f"(§3.2 case 8)")
        if not isinstance(heads, dict):
            raise DdaError(
                f"{path}: {n} line(s) but no heads mirror records this chain "
                f"(file was not written by the appender, or the mirror was "
                f"deleted); restore the mirror before appending (§3.2 case 8)")
        mirror_hash = heads.get("hash")
        if n != mirror_seq:
            if n < mirror_seq:
                raise DdaError(
                    f"{path}: {n} line(s) but the heads mirror records seq "
                    f"{mirror_seq} — the chain was replaced by an older prefix; "
                    f"restore it before appending (§3.2 case 8)")
            raise DdaError(
                f"{path}: {n} line(s) but the heads mirror records seq "
                f"{mirror_seq} — line(s) after the heads mirror (appended "
                f"outside the appender); run `dda verify-chain` (§3.2 case 8)")
        if line_hash(last) != mirror_hash:
            raise DdaError(
                f"{path}: last line does not match the heads mirror "
                f"(rewritten or forked); restore it before appending (§3.2 case 8)")
        try:
            seq = int(json.loads(last)["seq"]) + 1
        except Exception:
            raise DdaError(f"{path}: last line is not a chain record; run `dda verify-chain`") from None
        prev = line_hash(last)
    rec = dict(record)
    rec.pop("seq", None)
    rec.pop("prev", None)
    rec.setdefault("t", now_iso())
    rec.setdefault("ts", round(time.time(), 3))
    rec["seq"], rec["prev"] = seq, prev
    line = canonical_line(rec)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    # CAS on the mirror: the new entry extends exactly the head we anchored
    # on (new.seq == old.seq+1, new.prev == old.hash). The file lock held
    # across read and write makes this atomic against other appenders.
    # Raises (never asserts: asserts vanish under `python -O`) on a move.
    if seq != mirror_seq + 1:
        raise DdaError(
            f"{path}: mirror moved during append (wrote seq {seq} but anchored "
            f"on mirror seq {mirror_seq}); run `dda verify-chain` (§3.2 case 8)")
    if mirror_seq > 0 and prev != heads.get("hash"):
        raise DdaError(
            f"{path}: mirror moved under the file lock; run `dda verify-chain` "
            f"(§3.2 case 8)")
    cur = _current_heads_path(path)
    had = cur.exists()
    _write_json_atomic(cur, {"seq": seq, "hash": line_hash(line), "file": canonical_path(path)})
    if not had:
        _key, name = heads_ref(path)
        for legacy in _legacy_heads_mirrors(path, name):
            if legacy != cur:
                legacy.unlink(missing_ok=True)
    return rec


def append(path, record: dict, *, spill_on_busy: bool = False, timeout: float = LOCK_TIMEOUT_S) -> dict:
    """Append `record` to the chain at `path`. Returns the stored record (with seq/prev),
    or {"spilled": <file>} when the lock was busy and `spill_on_busy` is set."""
    path = Path(path)
    try:
        with FileLock(Path(str(path) + ".lock"), timeout):
            return _append_locked(path, record)
    except ChainBusy:
        if not spill_on_busy:
            raise
        return {"spilled": str(spill(path, record))}


def spill(path: Path, record: dict) -> Path:
    spill_dir = Path(str(path) + ".spill")
    spill_dir.mkdir(parents=True, exist_ok=True)
    spill_record = dict(record)
    spill_record.setdefault("t", now_iso())
    spill_record.setdefault("ts", round(time.time(), 3))
    spill_filename = f"{os.getpid()}-{time.time_ns()}-{random.randrange(1 << 30):08x}.json"
    temp_path = spill_dir / (spill_filename + ".tmp")
    with open(temp_path, "w", encoding="utf-8") as spill_file:
        json.dump(spill_record, spill_file, sort_keys=True)
        spill_file.flush()
        os.fsync(spill_file.fileno())
    os.replace(temp_path, spill_dir / spill_filename)
    return spill_dir / spill_filename


def pending_spills(path: Path) -> list[Path]:
    spill_dir = Path(str(path) + ".spill")
    return sorted(spill_dir.glob("*.json")) if spill_dir.is_dir() else []


def merge_spills(path, timeout: float = 10.0) -> int:
    """Fold spill files into the chain under the lock. Returns the number merged."""
    path = Path(path)
    if not pending_spills(path):
        return 0
    merged_count = 0
    with FileLock(Path(str(path) + ".lock"), timeout):
        spill_files = pending_spills(path)
        for spill_path in spill_files:
            try:
                spill_record = json.loads(spill_path.read_text(encoding="utf-8"))
            except ValueError:
                spill_record = {"type": "spill-corrupt", "file": spill_path.name}
            spill_record["spilled_from"] = spill_path.name
            _append_locked(path, spill_record)
            spill_path.unlink()
            merged_count += 1
        if merged_count:
            _append_locked(path, {"type": "spill-merge", "count": merged_count})
    return merged_count


# ---------- verification ----------

def verify(path) -> list[str]:
    """Return a list of problems (empty = chain intact and matches its heads mirror)."""
    path = Path(path)
    problems: list[str] = []
    heads = _read_heads(path)
    try:
        with open(path, "rb") as chain_file:
            raw_bytes = chain_file.read()
    except FileNotFoundError:
        if heads and heads.get("seq", 0) > 0:
            problems.append(f"{path.name}: file missing but heads mirror records seq {heads['seq']}")
        return problems
    if not raw_bytes:
        if heads and heads.get("seq", 0) > 0:
            problems.append(f"{path.name}: file empty but heads mirror records seq {heads['seq']} (truncated)")
        return problems
    if not raw_bytes.endswith(b"\n"):
        problems.append(f"{path.name}: last line incomplete (torn write or edit)")
    lines = raw_bytes.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    expected_prev_hash = GENESIS
    line_hashes = []
    for line_num, raw_line in enumerate(lines, 1):
        try:
            chain_record = json.loads(raw_line)
        except ValueError:
            problems.append(f"{path.name}: line {line_num} is not JSON")
            break
        if not isinstance(chain_record, dict) or chain_record.get("seq") != line_num:
            problems.append(f"{path.name}: line {line_num} has seq {chain_record.get('seq') if isinstance(chain_record, dict) else '?'} (expected {line_num})")
            break
        if chain_record.get("prev") != expected_prev_hash:
            problems.append(f"{path.name}: line {line_num} prev hash does not match line {line_num - 1} (edited or forked)")
            break
        if raw_line + b"\n" != canonical_line(chain_record):
            problems.append(f"{path.name}: line {line_num} is not in canonical form (hand-edited)")
            break
        expected_prev_hash = line_hash(raw_line)
        line_hashes.append(expected_prev_hash)
    if problems:
        return problems
    if heads is None:
        problems.append(f"{path.name}: no heads mirror ({heads_path(path).name}) under DDA_HOME "
                        f"{dda_home()} — this workdir's chains were written under a different "
                        f"DDA_HOME (e.g. another profile's plugin copy); run dda from that copy, "
                        f"or restore the mirror (§3.2 case 8)")
    else:
        mirror_seq, mirror_hash = heads.get("seq"), heads.get("hash")
        if not isinstance(mirror_seq, int) or mirror_seq < 1:
            problems.append(f"{path.name}: heads mirror malformed")
        elif mirror_seq > len(line_hashes):
            problems.append(f"{path.name}: {len(line_hashes)} lines but heads mirror records seq {mirror_seq} (truncated)")
        elif line_hashes[mirror_seq - 1] != mirror_hash:
            problems.append(f"{path.name}: line {mirror_seq} does not match the heads mirror (rewritten)")
        elif mirror_seq < len(line_hashes):
            problems.append(f"{path.name}: {len(line_hashes) - mirror_seq} line(s) after the mirrored head (appended outside the appender)")
    return problems


__all__ = ["append", "spill", "merge_spills", "pending_spills", "verify", "read_records", "ChainBusy",
           "FileLock", "heads_path", "now_iso", "canonical_line", "line_hash"]
