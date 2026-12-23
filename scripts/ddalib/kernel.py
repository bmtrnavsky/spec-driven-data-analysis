"""Sanctioned data path (spec §3.3, §4.3, §10, §14 item 3).

After lock, data flows only through `dda run` (the kernel) and declared
connector tools (§6.1); before lock, `dda meta <alias>` is the only allowed
data-root access (§3.3). Variants are registered with `dda variant`, frozen
on first run, and the G6 gate fails orphan runs (data reads with no
registered variant id).

specs-tried.jsonl entry types used here (all hash-chained via ddalib.chain):
  {"type": "variant", ...}        registration: id, parent, variant key, header, why, label
  {"type": "freeze", ...}         first run: variant id + script body hash (evidenceguard reads this)
  {"type": "run", ...}            every kernel execution: variant, run id, body hash, kernel record
  {"type": "variant-locked", ...} the reported (locked) variant id

The kernel is a separate locked subprocess (§10.1): `do_run` freezes
policy into a JSON snapshot in a parent-owned IPC directory outside the
workdir, preflights the baseline in an isolated interpreter with the
exact child env, spawns the child with a clean environment, and after
the child exits imports its audit-event file into `audit.log` through
the locked appender and writes the kernel record. The child never reads
`spec.lock`, the ledger, or any chain, and never appends to one; the
audit hook refuses every `.analysis` open from inside the kernel except
a read-only open of the entry script itself.

The kernel record is parent-owned, never trusted from the child's IPC
status file: the baseline versions and environment hash come from the
parent's preflight, the verdict comes from the child's exit code and
the run-id-bound status file (a status whose run id does not match the
spawned run is treated as untrusted), and the event file is size-capped
and schema-checked before import. A forged or missing status file can
only downgrade a record to untrusted, never upgrade it.

Stdlib only. Everything fails closed: unknown alias, missing lock, invalid
lock, unregistered variant, or a changed script body is an error, never a
silent pass.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import chain, ledger, lockstate
from .layout import ALIAS_RE, DdaError, Workdir, canonical_path, dda_home, load_config, read_text_lf
from .matching import canon

# Required baseline data stack, always installed and pinned (§10.1a).
# `sklearn` is the import name for scikit-learn; everything else imports
# under its distribution name (underscores there normalize to dashes).
BASELINE = ("pandas", "numpy", "pyarrow", "polars", "duckdb", "scipy", "statsmodels", "sklearn",
            "matplotlib", "seaborn", "openpyxl", "xlrd", "ipykernel", "IPython", "jupyter_client")

# The pinned set lives in one requirements-style file in the plugin, so the
# same pins drive the install (`dda baseline install`) and the check.
BASELINE_LOCK = Path(__file__).with_name("kernel-baseline.lock")

# Import name -> distribution name, for the baseline packages where they differ.
DIST_NAMES = {"sklearn": "scikit-learn"}


def dist_name(pkg: str) -> str:
    """Distribution name for a baseline import name, normalized as pip writes it."""
    return DIST_NAMES.get(pkg, pkg).lower().replace("_", "-")


ENFORCED_WRAPPER_PREFIXES = ("enforced", "via-audit-hook")


def wrapper_gap(state: object) -> bool:
    """True when a wrapper state is not enforced (§10.1b).

    Enforced only when `state` is a string starting with `enforced` or
    `via-audit-hook`; anything else (detect-only, legacy wrap-failed,
    unknown/empty string, non-string) is a gap.
    """
    return not (isinstance(state, str) and state.startswith(ENFORCED_WRAPPER_PREFIXES))


def wrapper_gaps(wrappers: object) -> list[tuple[str, str]]:
    """[(lib, detail), ...] for every unenforced wrapper gap (§10.1b).

    A missing, non-dict, or empty `wrappers` map is itself a gap.
    """
    if not isinstance(wrappers, dict) or not wrappers:
        return [("wrappers", "missing or empty wrapper map")]
    gaps: list[tuple[str, str]] = []
    for lib in sorted(wrappers):
        raw = wrappers[lib]
        if wrapper_gap(raw):
            detail = raw[:120] if isinstance(raw, str) and raw else repr(raw)[:120]
            gaps.append((str(lib), detail))
    return gaps


def network_policy_for(wrappers: object, *, status_trusted: bool = True,
                       child_policy: str | None = None) -> str:
    """Compute `network_policy` from `wrappers` using the single §10.1b rule."""
    if not status_trusted:
        return "detect-only (kernel status untrusted)"
    gaps = wrapper_gaps(wrappers)
    if gaps:
        parts = [f"{lib}: {detail}" for lib, detail in gaps]
        return "detect-only (unenforced native path: " + ", ".join(parts) + ")"
    if child_policy and child_policy != "audit+wrapper-enforced":
        return str(child_policy)[:300]
    return "audit+wrapper-enforced"


def record_network_policy(record: object) -> str:
    """Recompute the §10.1b network policy from a kernel record's own fields
    (`wrappers` + `status_trusted`), never from its stored claim."""
    rec = record if isinstance(record, dict) else {}
    trusted = rec.get("status_trusted") is True
    return network_policy_for(rec.get("wrappers") if trusted else None, status_trusted=trusted)


def kernel_record_path(wd: Workdir, run: dict) -> Path | None:
    """The kernel record path for a ledger run entry, confined to
    `.analysis/runs/kernels/<run_id>.json`; None when the entry names any
    other path (absolute, traversal, or mismatched file)."""
    rid = run.get("run_id")
    if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", rid):
        return None
    if run.get("kernel") != f"runs/kernels/{rid}.json":
        return None
    return wd.analysis / "runs" / "kernels" / f"{rid}.json"


def reference_kernel_record(wd: Workdir) -> dict | None:
    """The hash-bound kernel record the footer describes (§8): the latest
    successful run of the locked variant under the current lock, or (no
    variant locked) the latest successful run under the current lock.
    None when absent, unreadable, unbound, or not a JSON object."""
    lock = lockstate.read_lock(wd)
    if not lock:
        return None
    vid = locked_variant_id(wd)
    runs = [r for r in run_entries(wd, vid) if r.get("returncode") == 0
            and r.get("lock_hash") == lock["lock_hash"]]
    if not runs and not vid:
        runs = [r for r in run_entries(wd) if r.get("returncode") == 0
                and r.get("lock_hash") == lock["lock_hash"]]
    if not runs:
        return None
    r = runs[-1]
    kp = kernel_record_path(wd, r)
    if kp is None:
        return None
    try:
        raw = kp.read_bytes()
    except OSError:
        return None
    if not r.get("kernel_hash") or hashlib.sha256(raw).hexdigest() != r.get("kernel_hash"):
        return None
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


KERNEL_GATE_TIMEOUT_S = 2.0


def _kernel_runs_dir() -> Path:
    return dda_home() / "kernel-runs"


def kernel_gate_lock() -> "chain.FileLock":
    return chain.FileLock(dda_home() / "kernel-gate.lock", timeout=KERNEL_GATE_TIMEOUT_S)


def kernel_install_lock() -> "chain.FileLock":
    return chain.FileLock(dda_home() / "kernel-install.lock", timeout=0)


def kernel_run_lock(run_id: str) -> "chain.FileLock":
    return chain.FileLock(_kernel_runs_dir() / f"{run_id}.lock", timeout=0)


def _kernel_runs_active() -> list[Path]:
    """Per-run lock files still held by a live process; stale files are removed."""
    d = _kernel_runs_dir()
    if not d.is_dir():
        return []
    active: list[Path] = []
    for p in sorted(d.glob("*.lock")):
        try:
            with chain.FileLock(p, timeout=0):
                pass
        except chain.ChainBusy:
            active.append(p)
    return active


def kernel_install_in_progress() -> bool:
    """True while a baseline install holds the install lock."""
    try:
        with kernel_install_lock():
            return False
    except chain.ChainBusy:
        return True


@contextmanager
def kernel_run_slot(run_id: str):
    """Hold one per-run lock for the life of a kernel run (§10.1a).

    A short gate decides registration against an active install; after that the
    run holds only its own lock, so other runs can start. The OS releases the
    lock when the process dies; a stale file is ignored and cleaned when probed.
    """
    with kernel_gate_lock():
        if kernel_install_in_progress():
            raise chain.ChainBusy("baseline install in progress")
        slot = kernel_run_lock(run_id)
        slot.__enter__()
    try:
        yield slot
    finally:
        slot.__exit__(None, None, None)


@contextmanager
def kernel_install_slot():
    """Hold the install lock for a baseline install (§10.1a).

    The gate serializes transitions: no run can register while the install
    checks for active runs and takes its lock, and no run can start during it.
    """
    with kernel_gate_lock():
        lock = kernel_install_lock()
        lock.__enter__()
        try:
            if _kernel_runs_active():
                raise chain.ChainBusy("kernel run active")
        except BaseException:
            lock.__exit__(None, None, None)
            raise
    try:
        yield lock
    finally:
        lock.__exit__(None, None, None)


# Test/harness channel for baseline stubs (lets the missing-baseline
# refusal reproduce on any host, with or without the real stack). It is
# read by the PARENT only, from the parent's own environment, validated
# (must be an existing dir when set), frozen into the policy snapshot,
# and STRIPPED from the child env: the child never honours
# DDA_BASELINE_DIR, so user code cannot inject a stub directory that
# shadows the real stack. The child is launched `-I -P` and ignores
# PYTHONPATH/PYTHONHOME; `ddalib` itself is pinned to the repo scripts
# dir and a swapped copy refuses to boot.
BASELINE_DIR_ENV = "DDA_BASELINE_DIR"

# Child-written IPC is untrusted input: caps so a hostile or runaway
# kernel cannot blow up the parent's memory or logs.
STATUS_MAX_BYTES = 1_000_000
EVENTS_MAX_BYTES = 32_000_000
EVENT_LINE_MAX_BYTES = 262_144

# Structured variant header fields (§4.3). A change to any field is a new variant.
HEADER_FIELDS = ("population", "window", "filters", "cuts", "model", "outlier_rule", "definitions")

VARIANT_LABELS = ("exploratory", "post-data-locked", "locked")

# Closed local port for the proxy belt (§10.1b): refused, never routed.
DEAD_PROXY = "http://127.0.0.1:9"

# The child kernel's environment is an allowlist: OS essentials only. Every
# DDA_* value it sees is set explicitly in do_run; nothing else crosses from
# the parent (notably not DDA_GOLDFISH_API_KEY, vault tokens, or mail creds).
CHILD_ENV_ALLOW = (
    "PATH", "HOME", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
    "TMPDIR", "TMP", "TEMP",
    # Windows: enough for `sys.executable` to start and import site packages.
    "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
)

RUN_SCRIPT_SUFFIXES = (".py", ".sql")


def variant_key(header: dict) -> str:
    """Mechanical variant identity: SHA-256 over sorted `field=value` lines (§4.3)."""
    lines = [f"{k}={header[k]}" for k in sorted(header)]
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def tried_records(wd: Workdir) -> list[dict]:
    return chain.read_records(ledger.specs_tried(wd))


def registrations(wd: Workdir) -> dict[str, dict]:
    regs: dict[str, dict] = {}
    for rec in tried_records(wd):
        if rec.get("type") == "variant" and isinstance(rec.get("variant"), str):
            regs.setdefault(rec["variant"], rec)
    return regs


def find_registration(wd: Workdir, vid: str) -> dict | None:
    return registrations(wd).get(vid)


def frozen_hash(wd: Workdir, vid: str) -> str | None:
    for rec in tried_records(wd):
        if rec.get("type") == "freeze" and rec.get("variant") == vid and rec.get("frozen_hash"):
            return rec["frozen_hash"]
    return None


def run_entries(wd: Workdir, vid: str | None = None) -> list[dict]:
    out = [r for r in tried_records(wd) if r.get("type") == "run"]
    return [r for r in out if vid is None or r.get("variant") == vid] if vid else out


def locked_variant_id(wd: Workdir) -> str | None:
    locked = None
    for rec in tried_records(wd):
        if rec.get("type") == "variant-locked" and isinstance(rec.get("variant"), str):
            locked = rec["variant"]
    return locked


def _require_lock(wd: Workdir) -> dict:
    lock = lockstate.read_lock(wd)
    if not lock:
        raise DdaError("no lock yet: lock the spec (`dda lock`) before registering a variant")
    return lock


def _check_vid(vid: str) -> None:
    if not vid or not ALIAS_RE.match(vid):
        raise DdaError(f"invalid variant id {vid!r} (lowercase, digits, - and _)")


def register_variant(wd: Workdir, vid: str, *, parent: str | None = None, why: str,
                     label: str | None = None, header: dict) -> dict:
    """Register a variant (writes specs-tried + ledger). A changed header is a new id."""
    _check_vid(vid)
    if parent:
        _check_vid(parent)
    if not (why or "").strip():
        raise DdaError("a variant needs a reason (`--why`; G6 requires a ledger entry with a reason, §4.3)")
    unknown = sorted(set(header) - set(HEADER_FIELDS))
    if unknown:
        raise DdaError(f"unknown header field(s): {', '.join(unknown)} (allowed: {', '.join(HEADER_FIELDS)})")
    if not header:
        raise DdaError(f"empty header: set at least one of {', '.join(HEADER_FIELDS)} (`--set field=value`)")
    if label is None:
        lock = _require_lock(wd)
        label = "post-data-locked" if str(lock.get("label", "")).startswith("post-data") else "exploratory"
    if label not in VARIANT_LABELS:
        raise DdaError(f"invalid label {label!r} (one of: {', '.join(VARIANT_LABELS)})")
    _require_lock(wd)
    if parent and not find_registration(wd, parent):
        raise DdaError(f"unknown parent variant {parent!r} (register it first, or omit --parent)")
    key = variant_key(header)
    existing = find_registration(wd, vid)
    if existing:
        if existing.get("variant_key") != key:
            raise DdaError(f"variant {vid!r} is already registered with a different header "
                           f"(key {existing.get('variant_key', '')[:12]}); a changed header is a new variant id")
        return existing
    if frozen_hash(wd, vid):
        raise DdaError(f"variant {vid!r} already ran and is frozen")
    parent_header = (find_registration(wd, parent) or {}).get("header") or {} if parent else {}
    diff = sorted(k for k in set(header) | set(parent_header) if header.get(k) != parent_header.get(k))
    rec = {"type": "variant", "variant": vid, "parent": parent, "variant_key": key, "header": header,
           "header_diff": diff, "why": why.strip(), "label": label, "output": None}
    stored = chain.append(ledger.specs_tried(wd), rec)
    chain.append(ledger.ledger_path(wd), {"type": "variant-registered", "variant": vid, "why": why.strip(),
                                         "label": label, "variant_key": key[:16]})
    return stored


def mark_locked(wd: Workdir, vid: str) -> dict:
    """Mark the reported (locked) variant. Verify replays this one (G7)."""
    _check_vid(vid)
    if not find_registration(wd, vid):
        raise DdaError(f"unknown variant {vid!r} (register it with `dda variant` first)")
    _require_lock(wd)
    stored = chain.append(ledger.specs_tried(wd), {"type": "variant-locked", "variant": vid})
    chain.append(ledger.ledger_path(wd), {"type": "variant-locked", "variant": vid})
    return stored


# ---------- dda meta (§3.3) ----------

_CSV_SUFFIXES = {".csv", ".tsv", ".txt"}
_META_READ_CAP = 1 << 20  # 1 MiB: enough for header + type sniffing, never dumped


def _infer_types(rows: list[list[str]], ncols: int) -> list[str]:
    kinds = []
    for c in range(ncols):
        vals = [r[c].strip() for r in rows if c < len(r) and r[c].strip() not in ("", "NA", "NaN", "NULL", "null")]
        if not vals:
            kinds.append("unknown")
            continue
        try:
            for v in vals:
                int(v)
            kinds.append("integer")
            continue
        except ValueError:
            pass
        try:
            for v in vals:
                float(v)
            kinds.append("number")
            continue
        except ValueError:
            pass
        kinds.append("string")
    return kinds


def _csv_meta(path: Path) -> list[str]:
    """Header names, row count, inferred column types. Values are read but never returned."""
    import csv
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            sample = fh.read(_META_READ_CAP)
    except (OSError, UnicodeDecodeError):
        return ["unreadable as text (size and mtime only)"]
    lines = sample.splitlines()
    if not lines:
        return ["empty file: 0 columns, 0 rows"]
    try:
        dialect = csv.Sniffer().sniff(lines[0] + ("\n" + lines[1] if len(lines) > 1 else ""))
    except Exception:
        dialect = csv.excel
    try:
        rows = list(csv.reader(lines, dialect))
    except Exception:
        return ["unparseable header (size and mtime only)"]
    if not rows:
        return ["empty file: 0 columns, 0 rows"]
    header, data = rows[0], rows[1:1001]
    ncols = len(header)
    try:
        with open(path, "rb") as fh:
            total_nl = sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(65536), b""))
    except OSError:
        total_nl = len(lines)
    types = _infer_types(data, ncols)
    out = [f"table {path.name}: {ncols} columns, ~{max(total_nl - 1, 0)} rows"]
    for name, typ in zip(header, types):
        out.append(f"  column {(name or '?')[:80]}: {typ}")
    if len(header) != len(set(header)):
        out.append("  (duplicate column names present)")
    return out


def _file_meta(path: Path) -> list[str]:
    try:
        st = path.stat()
    except OSError as exc:
        return [f"{path.name}: unreadable ({exc.strerror or exc})"]
    head = [f"{path.name}: {st.st_size} bytes, mtime {time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(st.st_mtime))}"]
    if path.suffix.lower() in _CSV_SUFFIXES:
        head += _csv_meta(path)
    elif path.suffix.lower() in (".parquet", ".pq", ".feather", ".arrow", ".ipc"):
        head += ["column listing needs pyarrow (not run by `dda meta`; see `dda run`)"]
    elif path.suffix.lower() in (".xls", ".xlsx", ".ods"):
        head += ["sheet listing needs openpyxl (not run by `dda meta`; see `dda run`)"]
    return head


def do_meta(wd: Workdir, alias: str, *, session: str = "") -> tuple[str, dict]:
    """Metadata only: names, sizes, mtimes, column names/types, row counts. No values, ever."""
    wd.require_initialized()
    cfg = load_config(wd)
    if alias not in cfg["data_roots"]:
        raise DdaError(f"unknown alias {alias!r} (declared: {', '.join(sorted(cfg['data_roots'])) or 'none'})")
    loc = cfg["data_roots"][alias]
    lines = [f"metadata for alias '{alias}' (names, types, counts — no values, §3.3):"]
    for p in loc.get("paths") or []:
        base = Path(p if os.path.isabs(p) else str(wd.root / p))
        if base.is_dir():
            entries = sorted(base.iterdir())
            lines.append(f"path {p}: directory, {len(entries)} entr(ies)")
            for e in entries[:200]:
                if e.is_file():
                    lines += ["  " + l for l in _file_meta(e)]
                else:
                    lines.append(f"  {e.name}/: subdirectory")
            if len(entries) > 200:
                lines.append(f"  ... and {len(entries) - 200} more (listing truncated)")
        elif base.is_file():
            lines.append(f"path {p}: file")
            lines += ["  " + l for l in _file_meta(base)]
        else:
            lines.append(f"path {p}: not found from here (declared locator only)")
    for h in loc.get("hosts") or []:
        lines.append(f"host {h}: declared locator (no fetch; use `dda run` with a connector)")
    for u in loc.get("url_prefixes") or []:
        lines.append(f"url {u}: declared locator (no fetch; use `dda run` with a connector)")
    for t in loc.get("tool_patterns") or []:
        lines.append(f"connector {t}: declared tool pattern (queries run through `dda run` or the tool)")
    text = "\n".join(lines) + "\n"
    rec = {"type": "done", "session": session, "tool": "dda", "subcommand": "meta",
           "call": None, "aliases": [alias], "kind": "meta", "variant": None}
    stored = chain.append(ledger.runs_log(wd), rec)
    return text, stored


# ---------- dda run (§10) ----------

def baseline_versions() -> tuple[dict[str, str | None], list[str]]:
    """Import every baseline package; a missing or unimportable one fails the start (§10.1a).

    The check is importability, exactly as the spec words it. The recorded
    version comes from the installed distribution metadata, or "unknown"
    when a package imports but ships none.
    """
    import importlib
    versions: dict[str, str | None] = {}
    for pkg in BASELINE:
        try:
            importlib.import_module(pkg)
        except Exception:
            versions[pkg] = None
            continue
        try:
            versions[pkg] = importlib.metadata.version(dist_name(pkg))
        except importlib.metadata.PackageNotFoundError:
            versions[pkg] = "unknown"
    missing = sorted(p for p, v in versions.items() if v is None)
    return versions, missing


_HASH_OPT_RE = re.compile(r"^--hash=(sha256:[0-9a-fA-F]{64})$")


def baseline_lock_entries(path: Path | None = None) -> list[dict]:
    """Parse and validate every entry in kernel-baseline.lock (§10.1a).

    Fail closed: joins backslash continuations, refuses any option other than
    `--hash=sha256:<64 hex>`, refuses unhashed entries, refuses non-`==` specs,
    refuses conflicting versions for baseline packages, and requires every
    package in BASELINE to be pinned.
    """
    lock_path = path if path is not None else BASELINE_LOCK
    try:
        text = read_text_lf(lock_path)
    except OSError as exc:
        raise DdaError(f"baseline lockfile unreadable ({lock_path}): {exc.strerror or exc}") from None
    logical_lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        # Strip whitespace-preceded inline comment when not inside a continuation
        if " #" in raw:
            raw = raw.split(" #", 1)[0]
        elif "\t#" in raw:
            raw = raw.split("\t#", 1)[0]
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        buf += raw
        if buf.strip():
            logical_lines.append(buf.strip())
        buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())

    entries: list[dict] = []
    baseline_dists = {dist_name(p) for p in BASELINE}
    seen_baseline: dict[str, str] = {}
    for line in logical_lines:
        tokens = line.split()
        spec_tokens: list[str] = []
        opt_tokens: list[str] = []
        for tok in tokens:
            if tok.startswith("--"):
                opt_tokens.append(tok)
            elif not opt_tokens:
                spec_tokens.append(tok)
            else:
                raise DdaError(f"baseline lockfile unexpected token after options: {tok!r} ({lock_path})")
        spec = " ".join(spec_tokens).strip()
        req_part, _, marker = spec.partition(";")
        req_part = req_part.strip()
        marker = marker.strip()
        name, sep, ver = req_part.partition("==")
        name = name.strip()
        ver = ver.strip()
        if not sep or not name or not ver or any(ch.isspace() for ch in ver):
            raise DdaError(f"baseline lockfile line is not `name==version`: {line!r} ({lock_path})")
        if not (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+!-]*", ver)):
            raise DdaError(f"baseline lockfile name or version is not a plain package spec: "
                           f"{name!r}=={ver!r} ({lock_path})")
        hashes: list[str] = []
        for opt in opt_tokens:
            m = _HASH_OPT_RE.match(opt)
            if not m:
                raise DdaError(f"baseline lockfile disallowed or malformed option {opt!r} "
                               f"for {name!r} ({lock_path})")
            hashes.append(m.group(1).lower())
        if not hashes:
            raise DdaError(f"baseline lockfile entry {name!r} has no --hash=sha256:... ({lock_path})")
        d = dist_name(name)
        if d in baseline_dists:
            if d in seen_baseline and seen_baseline[d] != ver:
                raise DdaError(f"baseline lockfile has conflicting versions for {d}: "
                               f"{seen_baseline[d]} vs {ver} ({lock_path})")
            seen_baseline[d] = ver
        entries.append({"dist": d, "version": ver, "marker": marker, "hashes": hashes})

    unpinned = [p for p in BASELINE if dist_name(p) not in seen_baseline]
    if unpinned:
        raise DdaError(f"baseline lockfile does not pin: {', '.join(unpinned)} ({lock_path})")
    return entries


def baseline_lock() -> dict[str, str]:
    """The pinned baseline as {distribution: version}, read from kernel-baseline.lock.

    Validates the full transitive lockfile and all SHA-256 hashes via
    `baseline_lock_entries()`, then returns only the BASELINE pins.
    """
    entries = baseline_lock_entries()
    by_dist: dict[str, str] = {}
    for entry in entries:
        by_dist.setdefault(entry["dist"], entry["version"])
    return {dist_name(p): by_dist[dist_name(p)] for p in BASELINE}


def preflight_error(versions: object, missing: object, *, error: object = None) -> str | None:
    """Reason the baseline preflight itself failed, or None when it completed.

    Recognizes both an explicit `preflight_error` field and the legacy
    sentinel form `versions == {}` with non-package entries in `missing`
    (e.g. `missing=["preflight did not complete"]`).
    """
    if isinstance(error, str) and error.strip():
        return error.strip()
    if not isinstance(versions, dict):
        return "preflight returned an invalid report"
    if not versions and isinstance(missing, list):
        non_pkgs = [str(m) for m in missing if str(m) not in BASELINE]
        if non_pkgs:
            return "; ".join(non_pkgs)
    if not versions:
        return "preflight returned no baseline versions"
    return None


def _baseline_dir() -> str:
    """The test/harness stub dir, read from the parent's own environment.

    Validated when set: a named-but-missing dir is an error, never a silent
    "check the real stack instead".
    """
    d = os.environ.get(BASELINE_DIR_ENV) or ""
    if d and not os.path.isdir(d):
        raise DdaError(f"{BASELINE_DIR_ENV} names a missing directory: {d!r}")
    return d


def baseline_report() -> dict:
    """Check the baseline against the kernel interpreter, as `dda run` will see it (§10.1a).

    Runs the same isolated `--check-baseline` preflight `dda run` uses, with
    the same child env allowlist, so `dda doctor` reports the gap before the
    work starts instead of at kernel launch. Returns
    {versions, missing, wrappers, preflight_error}.
    """
    bootstrap = str(Path(__file__).resolve().parent / "kernel_bootstrap.py")
    env = {k: os.environ[k] for k in CHILD_ENV_ALLOW if k in os.environ}
    versions, missing, wrappers = _preflight_baseline(bootstrap, env, _baseline_dir())
    err = preflight_error(versions, missing)
    return {"versions": versions, "missing": missing, "wrappers": wrappers,
            "preflight_error": err}


def baseline_install_argv() -> list[str]:
    """The exact command that installs the pinned set into the kernel interpreter.

    uv when it is on PATH (the plugin venv is uv-managed and ships no pip),
    otherwise the interpreter's own pip. Both enforce `--require-hashes`.
    """
    uv = shutil.which("uv")
    if uv:
        return [uv, "pip", "install", "--require-hashes", "--python", sys.executable,
                "-r", str(BASELINE_LOCK)]
    return [sys.executable, "-m", "pip", "install", "--require-hashes",
            "-r", str(BASELINE_LOCK)]


def do_baseline_install(yes: str, wd: Workdir | None = None) -> tuple[int, list[str]]:
    """Install the whole pinned baseline after the user's yes, then verify each package.

    Refuses while a kernel run is active (§10.1a), validates lockfile hashes,
    runs the installer, re-checks every package, and records the yes (words,
    target interpreter, installed versions per package) in the ledger.
    Returns (exit code, report lines).
    """
    if not (yes or "").strip():
        raise DdaError('the install needs the user\'s yes: dda baseline install --yes "<their words>"')
    slot = kernel_install_slot()
    try:
        slot.__enter__()
    except chain.ChainBusy:
        raise DdaError("baseline install refused while a kernel run is active; "
                       "install is before a run, never during one (§10.1a)") from None
    try:
        pins = baseline_lock()
        argv = baseline_install_argv()
        target_ledger = ledger.ledger_path(wd) if wd is not None else ledger.baseline_ledger()
        lines = [f"installing {len(BASELINE)} pinned baseline package(s) into {sys.executable}",
                 "  " + " ".join(argv)]

        def _record(versions_recorded: dict, missing_recorded: list, ok_flag: bool,
                    install_rc: int = 0, err: str | None = None) -> None:
            chain.append(target_ledger, {
                "type": "baseline-install",
                "yes": yes.strip(),
                "interpreter": sys.executable,
                "versions": dict(versions_recorded),
                "missing": list(missing_recorded),
                "ok": ok_flag,
                **({"returncode": install_rc} if install_rc else {}),
                **({"preflight_error": err} if err else {}),
            })

        try:
            proc = subprocess.run(argv, capture_output=True, text=True, errors="replace")
        except OSError as exc:
            lines.append(f"FAIL install did not start: {exc.strerror or exc}")
            _record({}, [], False, install_rc=1)
            return 1, lines
        if proc.returncode != 0:
            lines.append(f"FAIL install exited {proc.returncode}; nothing was verified:")
            lines.append((proc.stderr or proc.stdout).strip()[-1500:])
            rc = proc.returncode or 1
            _record({}, [], False, install_rc=rc)
            return rc, lines
        rep = baseline_report()
        err = preflight_error(rep.get("versions"), rep.get("missing"),
                              error=rep.get("preflight_error"))
        if err:
            lines.append(f"FAIL baseline preflight did not complete after install: {err}")
            _record({}, [], False, err=err)
            return 1, lines
        bad, drifted = [], []
        for pkg in BASELINE:
            want = pins[dist_name(pkg)]
            have = rep["versions"].get(pkg)
            # Importability is the §10.1a contract and the only fatal verdict: an
            # unimportable package refuses the kernel. A different version still
            # starts, so it is reported on the line, not failed.
            ok = have is not None
            off_pin = ok and have != want
            lines.append(f"  {'ok  ' if ok else 'FAIL'} {dist_name(pkg)} {have or 'missing'}"
                         + ("" if ok and not off_pin else f" (pinned {want})")
                         + (" — different version" if off_pin else ""))
            if not ok:
                bad.append(dist_name(pkg))
            elif off_pin:
                drifted.append(dist_name(pkg))
        _record(rep.get("versions") or {}, rep.get("missing") or [], not bad)
        if bad:
            lines.append(f"baseline NOT complete: {len(bad)} of {len(BASELINE)} failed "
                         f"({', '.join(bad)}) — `dda run` will refuse to start")
            return 1, lines
        if drifted:
            lines.append(f"baseline complete; {len(drifted)} of {len(BASELINE)} off the pinned version "
                         f"({', '.join(drifted)}) — it starts, but the environment hash will differ")
            return 0, lines
        lines.append(f"baseline complete: {len(BASELINE)} of {len(BASELINE)} at the pinned versions")
        return 0, lines
    finally:
        slot.__exit__(None, None, None)


def environment_hash(versions: dict[str, str | None], kernel_yaml: bytes | None) -> str:
    lines = [f"{p}=={versions.get(p) or 'missing'}" for p in sorted(versions)]
    lines.append(f"python={sys.version.split()[0]}")
    lines.append(f"kernel.yaml={'sha256:' + hashlib.sha256(kernel_yaml).hexdigest() if kernel_yaml is not None else 'absent'}")
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def _preflight_baseline(bootstrap: str, env: dict, baseline_dir: str) -> tuple[dict, list[str], dict]:
    """Parent-owned baseline check, in an isolated child interpreter.

    Runs `kernel_bootstrap --check-baseline` with the exact env the real
    kernel will get (plus the parent-supplied stub dir on argv, never via
    the environment), and returns (versions, missing, wrappers). The record's
    baseline verdict comes from here — never from the kernel's own status
    file, which user code can rewrite. Fail closed: any preflight failure
    looks like a missing stack, not a pass.
    """
    argv = [sys.executable, "-I", "-P", bootstrap, "--check-baseline",
            baseline_dir if baseline_dir else "-"]
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True,
                              errors="replace", timeout=120)
        payload = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {}, ["preflight did not complete"], {}
    if not isinstance(payload, dict) or proc.returncode != 0 and not payload.get("missing"):
        if isinstance(payload, dict) and payload.get("error"):
            return {}, [f"preflight did not complete: {payload['error']}"], {}
        return {}, ["preflight did not complete"], {}
    versions = payload.get("versions")
    missing = payload.get("missing")
    wrappers = payload.get("wrappers")
    if not isinstance(versions, dict) or not isinstance(missing, list):
        return {}, ["preflight returned an invalid report"], {}
    return versions, [str(m) for m in missing], wrappers if isinstance(wrappers, dict) else {}


def _read_child_status(status_path: Path, run_id: str) -> tuple[dict, bool]:
    """Read the kernel's IPC status file as untrusted input.

    Returns (status, trusted). Trusted requires: file present, within
    size cap, valid JSON dict, and a `run_id` matching this run — binding
    the file to the spawn, so a stale or forged file from another run
    (or written by user code that read the policy) cannot pass.
    """
    try:
        if status_path.stat().st_size > STATUS_MAX_BYTES:
            return {}, False
        raw = status_path.read_text(encoding="utf-8")
    except OSError:
        return {}, False
    try:
        status = json.loads(raw)
    except ValueError:
        return {}, False
    if not isinstance(status, dict):
        return {}, False
    if status.get("run_id") != run_id:
        return status, False
    return status, True


def _read_child_events(events_path: Path) -> list[dict]:
    """Read the kernel's IPC event file as untrusted input.

    Size-capped (total + per-line): a hostile or runaway kernel must not
    be able to blow up the parent's memory. Non-dict and unparsable lines
    are dropped; every surviving record is still validated by the chained
    appender on import.
    """
    child_events: list[dict] = []
    try:
        if events_path.stat().st_size > EVENTS_MAX_BYTES:
            data = events_path.read_bytes()[:EVENTS_MAX_BYTES].decode("utf-8", errors="replace")
        else:
            data = events_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        if len(line.encode("utf-8", errors="replace")) > EVENT_LINE_MAX_BYTES:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            child_events.append(rec)
    return child_events


def _default_seed(lock_hash: str, vid: str) -> int:
    return int(hashlib.sha256(f"{lock_hash}:{vid}".encode()).hexdigest()[:8], 16)


def _variant_script(wd: Workdir, vid: str, script: str) -> tuple[Path, str]:
    if not script:
        raise DdaError("no script given: `dda run --variant <id> variants/<id>.py`")
    sp = Path(os.path.abspath(script))
    allowed = {str((wd.analysis / "variants" / f"{vid}{s}").resolve()) for s in RUN_SCRIPT_SUFFIXES}
    try:
        resolved = str(sp.resolve())
    except OSError:
        raise DdaError(f"script not found: {script}") from None
    if resolved not in allowed:
        raise DdaError(f"variant {vid!r} must run its frozen script "
                       f"(.analysis/variants/{vid}.py|sql), not {script} (§4.3)")
    if sp.suffix not in RUN_SCRIPT_SUFFIXES or not sp.is_file():
        raise DdaError(f"script not found: {sp} (write it under .analysis/variants/ first)")
    if sp.suffix == ".sql":
        raise DdaError("SQL variants are not runnable in this build (no duckdb baseline query path yet); "
                       "use a .py variant")
    return sp, read_text_lf(sp)


def do_run(wd: Workdir, vid: str, script: str, script_args: list[str], *, session: str = "",
           seed: int | None = None, overlay: dict | None = None,
           capture_dir=None) -> dict:
    """Run a variant script in the locked-down kernel. Returns the kernel record.

    `overlay` ({live canon path: snapshot canon path}) replays against a
    frozen snapshot (SPEC §10.3): the child redirects read-mode opens
    through it. `capture_dir` keeps full stdout/stderr files for replay
    diffing (the record itself still carries only tails).
    """
    from . import hooks as _hooks  # local import: hooks never imports kernel
    _check_vid(vid)
    wd.require_initialized()
    # Belt and braces with cli.main: a child can read its parent's
    # environment (`/proc/<ppid>/environ`), so the reviewer key must be gone
    # from THIS process before the kernel exists. The child env allowlist
    # below is not enough on its own.
    os.environ.pop("DDA_GOLDFISH_API_KEY", None)
    reg = find_registration(wd, vid)
    if not reg:
        raise DdaError(f"unknown variant {vid!r}: register it first (`dda variant {vid} --why \"...\"`); "
                       "runs without a registered variant id are orphan runs and fail G6 (§4.3)")
    state, detail, lock = lockstate.quick_status(wd)
    if state != "valid":
        raise DdaError(f"lock is not valid ({state}: {detail}); re-lock before reading data (§3.1)")
    sp, body_text = _variant_script(wd, vid, script)
    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    frozen = frozen_hash(wd, vid)
    if frozen and frozen != body_hash:
        raise DdaError(f"variant {vid!r} is frozen with body {frozen[:12]} but the script now hashes "
                       f"{body_hash[:12]}; a changed script is a new variant id (§4.3)")
    lock_hash = lock["lock_hash"]
    from . import stage8 as _stage8
    prof = _stage8.load_profile(wd)
    if prof is None or prof.get("lock_hash") != lock_hash:
        raise DdaError(f"no profile for the current lock (lock v{lock.get('version')} "
                       f"{lock_hash[:12]}): run `dda profile` before `dda run` — snapshots "
                       "must predate analysis results (§10.3)")
    run_seed = int(seed) if seed is not None else _default_seed(lock_hash, vid)
    run_id = hashlib.sha256(f"{lock_hash}:{vid}:{body_hash}:{time.time_ns()}".encode()).hexdigest()[:12]
    code_hash, blob_ptr = _hooks.write_blob(wd, body_text)
    audit = ledger.audit_log(wd)
    chain.append(audit, {"type": "audit", "kind": "audit", "event": "kernel-launch", "aliases": sorted(lock["aliases"]),
                        "variant": vid, "run_id": run_id, "session": session})

    # Freeze the policy snapshot the locked subprocess will run under.
    # The child never reads spec.lock, the ledger, or any chain; it gets
    # everything from this file, which lives in a parent-owned IPC
    # directory outside the workdir.
    #
    # DDA_BASELINE_DIR (the test/harness stub channel) is read HERE, in
    # the parent, validated, and frozen into the policy. It is stripped
    # from the child env below: user code must not be able to inject a
    # stub directory that shadows the real data stack.
    baseline_dir = _baseline_dir()
    cfg = load_config(wd)
    roots: dict[str, list[str]] = {}
    hosts: set[str] = set()
    for alias in sorted(lock["aliases"]):
        loc = (cfg.get("data_roots") or {}).get(alias) or {}
        paths = []
        for p in loc.get("paths") or []:
            c = canon(p, str(wd.root))
            if c:
                paths.append(c)
        roots[alias] = paths
        hosts |= {str(h).lower() for h in loc.get("hosts") or []}
    ky = wd.analysis / "kernel.yaml"
    try:
        ky_text = ky.read_text(encoding="utf-8")
    except OSError:
        ky_text = None
    policy = {"aliases": sorted(lock["aliases"]), "roots": roots, "hosts": sorted(hosts),
              "snapshots": canon(str(wd.root / "derived" / "snapshots")),
              "analysis_dir": canon(str(wd.analysis)),
              "script": canon(str(sp)),
              "allowed_dirs": sorted(set([p for ps in roots.values() for p in ps if p]
                                         + [canon(str(wd.root / "derived")),
                                            canon(str(wd.root / "outputs"))])),
              "lock_hash": lock_hash, "variant": vid, "run_id": run_id,
              "session": session, "seed": run_seed, "kernel_yaml": ky_text,
              "baseline_dir": baseline_dir,
              "overlay": {str(k): str(v) for k, v in (overlay or {}).items()}}
    policy_bytes = json.dumps(policy, sort_keys=True).encode("utf-8")
    policy_hash = hashlib.sha256(policy_bytes).hexdigest()
    ipc_dir = Path(tempfile.mkdtemp(prefix="dda-kernel-"))
    policy_path = ipc_dir / "policy.json"
    events_path = ipc_dir / "events.jsonl"
    status_path = ipc_dir / "status.json"
    policy_path.write_text(policy_bytes.decode("utf-8"), encoding="utf-8", newline="\n")
    events_path.write_text("", encoding="utf-8")

    # Allowlist, never dict(os.environ): the only parent variables the code
    # under review inherits are the OS essentials it needs to start. In
    # particular DDA_GOLDFISH_API_KEY (the reviewer credential) and any
    # vault/mail/provider secrets never reach it.
    env = {k: os.environ[k] for k in CHILD_ENV_ALLOW if k in os.environ}
    # Isolated launch: no PYTHONPATH/PYTHONHOME (a swapped `ddalib` on the
    # path would run as the kernel), `-I -P` so the child ignores any
    # ambient path configuration; the bootstrap file path is fixed to this
    # repo's scripts dir and pins `ddalib` back to it.
    bootstrap = str(Path(__file__).resolve().parent / "kernel_bootstrap.py")
    env.update({
        "DDA_POLICY_FILE": str(policy_path),
        "DDA_IPC_EVENTS": str(events_path),
        "DDA_IPC_STATUS": str(status_path),
        "DDA_KERNEL_STATUS": str(status_path),
        # Containment: the audit hook refuses subprocess spawns, `os`-level
        # raw mutation, and `.analysis` enumeration only when this is set
        # (captured at hook install, before user code runs, so user code
        # cannot switch it off). Set for every kernel, no exceptions.
        "DDA_KERNEL_ACTIVE": "1",
        "DDA_WORKDIR": str(wd.root),
        "DDA_MILESTONE": wd.milestone or "",
        "DDA_VARIANT": vid,
        "DDA_RUN_ID": run_id,
        "DDA_SESSION": session,
        "DDA_LOCK_HASH": lock_hash,
        "DDA_SEED": str(run_seed),
        "PYTHONHASHSEED": str(run_seed % 4294967296),
        # No proxy is inherited: the child can never be routed through a
        # proxy chosen by the parent's environment.
        "HTTP_PROXY": DEAD_PROXY,
        "HTTPS_PROXY": DEAD_PROXY,
    })
    # Parent-owned baseline preflight: run the SAME startup check the
    # child will run, in an isolated interpreter with the exact child env,
    # BEFORE spawning the real kernel. The child's status file is
    # child-writable (user code runs in the same process and inherits the
    # IPC env vars), so the record's baseline verdict must not come from
    # it: a forged status claiming a complete stack can never upgrade the
    # record. If the stack is incomplete the run is refused here, before
    # any user code executes.
    try:
        with kernel_run_slot(run_id):
            versions, missing, _wrappers = _preflight_baseline(bootstrap, env, baseline_dir)
            err = preflight_error(versions, missing)
            if err:
                shutil.rmtree(ipc_dir, ignore_errors=True)
                raise DdaError(f"dda kernel does not start: baseline preflight failed: {err} (§10.1a)")
            if missing:
                shutil.rmtree(ipc_dir, ignore_errors=True)
                raise DdaError(f"dda kernel does not start: missing baseline packages: "
                               f"{', '.join(missing)} (§10.1a); install the pinned set: "
                               f"dda baseline install --yes \"<their words>\"")
            env_hash = environment_hash(versions, ky_text.encode("utf-8") if ky_text is not None else None)
            t0 = time.time()
            # errors="replace": the child runs `-I` (PYTHONUTF8 is ignored there),
            # so its stdio encoding is the platform locale, not necessarily UTF-8.
            proc = subprocess.run([sys.executable, "-I", "-P", bootstrap, str(sp), *script_args],
                                  cwd=str(wd.root), env=env, capture_output=True, text=True,
                                  errors="replace")
            dt = round(time.time() - t0, 3)
            # The status file is child-writable: user code runs in the same
            # process as the bootstrap and inherits the IPC env vars, so it can
            # overwrite status.json with forged claims. The parent therefore owns
            # the verdict: the baseline and environment hash come from the
            # preflight above, and a status file is only *informational* when its
            # run id matches this run. A forged, stale, or missing status can only
            # downgrade the record to untrusted, never upgrade it.
            status, status_trusted = _read_child_status(status_path, run_id)
            child_events = _read_child_events(events_path)
    except chain.ChainBusy:
        shutil.rmtree(ipc_dir, ignore_errors=True)
        raise DdaError("dda kernel does not start: a kernel run is already active "
                       "(or a baseline install is in progress) (§10.1a)") from None
    try:
        shutil.rmtree(ipc_dir, ignore_errors=True)
    except OSError:
        pass
    # Parent-owned network policy: enforced only when the preflight saw
    # the full stack AND the (bound, trusted) child status reports no
    # unenforced native path. The child's bad news is believed (fail
    # closed); its good news is verified against the preflight.
    net = network_policy_for(
        status.get("wrappers") if status_trusted else None,
        status_trusted=status_trusted,
        child_policy=status.get("network_policy") if status_trusted else None,
    )
    record = {"run_id": run_id, "variant": vid, "variant_key": reg.get("variant_key"),
              "lock_hash": lock_hash, "seed": run_seed, "python": sys.version.split()[0],
              "ipc": True, "policy_hash": policy_hash, "event_count": len(child_events),
              "baseline": versions, "environment_hash": env_hash, "network_policy": net,
              "status_trusted": status_trusted,
              "replay": bool(overlay),
              "snapshot_overlay": {str(k): str(v) for k, v in (overlay or {}).items()},
              "overlay_status": status.get("snapshot_overlay") if status_trusted else "untrusted (status not bound)",
              "audit_hook": status.get("audit_hook") if status_trusted else "untrusted (status not bound)",
              "wrappers": status.get("wrappers") if status_trusted else "untrusted (status not bound)",
              "display": status.get("display") if status_trusted else "untrusted (status not bound)",
              "returncode": proc.returncode,
              "elapsed_s": dt, "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:]}
    kdir = wd.analysis / "runs" / "kernels"
    kdir.mkdir(parents=True, exist_ok=True)
    kpath = kdir / f"{run_id}.json"
    with open(kpath, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write("\n")
    # Hash-bind the record: the `run` entry carries the sha256 of the
    # kernel file, so a hand-edited record no longer passes G6.
    kernel_hash = hashlib.sha256(kpath.read_bytes()).hexdigest()
    if not frozen:
        chain.append(ledger.specs_tried(wd), {"type": "freeze", "variant": vid, "frozen_hash": body_hash,
                                             "run_id": run_id, "code_hash": code_hash})
    chain.append(ledger.specs_tried(wd), {"type": "run", "variant": vid, "run_id": run_id,
                                         "body_hash": body_hash, "code_hash": code_hash, "seed": run_seed,
                                         "lock_hash": lock_hash, "label": reg.get("label"),
                                         "kernel": f"runs/kernels/{run_id}.json", "kernel_hash": kernel_hash,
                                         "policy_hash": policy_hash, "returncode": proc.returncode,
                                         "replay": bool(overlay),
                                         "snapshot_overlay": {str(k): str(v) for k, v in (overlay or {}).items()}})
    chain.append(ledger.runs_log(wd), {"type": "done", "session": session, "tool": "dda", "subcommand": "run",
                                      "call": run_id, "aliases": sorted(lock["aliases"]), "kind": "data",
                                      "variant": vid, "code_hash": code_hash, "blob": blob_ptr,
                                      "kernel": f"runs/kernels/{run_id}.json"})
    from . import lineage as _lineage
    _lineage.stage_event(wd, "run", lock_hash=lock_hash, version=lock.get("version"),
                         variant=vid, run_id=run_id, body_hash=body_hash,
                         replay=bool(overlay), returncode=proc.returncode)
    # Import the child's IPC events into the audit log through the locked
    # appender — the only path kernel audit traffic takes into evidence.
    # kernel-start/stop ride along; if the child died before logging its
    # stop, the parent synthesizes one so the run is still bounded.
    for rec in child_events:
        rec = dict(rec)
        rec.setdefault("variant", vid)
        rec.setdefault("run_id", run_id)
        rec.setdefault("session", session)
        rec.setdefault("type", "audit")
        rec.setdefault("kind", "audit")
        chain.append(audit, rec, spill_on_busy=True)
    if not any(isinstance(r, dict) and r.get("event") == "kernel-stop" for r in child_events):
        chain.append(audit, {"type": "audit", "kind": "audit", "event": "kernel-stop",
                            "aliases": sorted(lock["aliases"]), "variant": vid, "run_id": run_id,
                            "session": session, "returncode": proc.returncode, "elapsed_s": dt,
                            "synthesized": "child exited without logging kernel-stop"})
    record["kernel_file"] = str(kpath)
    record["blob"] = blob_ptr
    if capture_dir is not None:
        # Full stdout/stderr for replay diffing (records carry tails only).
        cap = Path(capture_dir)
        cap.mkdir(parents=True, exist_ok=True)
        (cap / "stdout.txt").write_text(proc.stdout[-5_000_000:], encoding="utf-8", errors="replace")
        (cap / "stderr.txt").write_text(proc.stderr[-5_000_000:], encoding="utf-8", errors="replace")
        record["captured_stdout"] = str(cap / "stdout.txt")
        record["captured_stderr"] = str(cap / "stderr.txt")
    if proc.returncode != 0:
        raise DdaError(f"kernel exited {proc.returncode} (record: runs/kernels/{run_id}.json):\n"
                       f"{(proc.stderr or proc.stdout).strip()[-1500:]}", code=proc.returncode or 1)
    return record


__all__ = ["BASELINE", "BASELINE_LOCK", "DIST_NAMES", "dist_name", "ENFORCED_WRAPPER_PREFIXES",
           "wrapper_gap", "wrapper_gaps", "network_policy_for", "record_network_policy",
           "kernel_record_path", "reference_kernel_record", "kernel_gate_lock", "kernel_run_lock",
           "kernel_install_lock", "kernel_run_slot", "kernel_install_slot", "kernel_install_in_progress",
           "HEADER_FIELDS",
           "VARIANT_LABELS", "variant_key", "registrations", "find_registration", "frozen_hash", "run_entries",
           "locked_variant_id", "register_variant", "mark_locked", "do_meta", "do_run", "baseline_versions",
           "baseline_lock_entries", "baseline_lock", "preflight_error", "baseline_report",
           "baseline_install_argv", "do_baseline_install", "environment_hash"]
