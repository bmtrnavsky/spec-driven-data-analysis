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
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import chain, ledger, lockstate
from .layout import ALIAS_RE, DdaError, Workdir, dda_home, load_config, read_text_lf, venv_python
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


def dist_name(package: str) -> str:
    """Distribution name for a baseline import name, normalized as pip writes it."""
    return DIST_NAMES.get(package, package).lower().replace("_", "-")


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
    for library in sorted(wrappers):
        wrapper_state = wrappers[library]
        if wrapper_gap(wrapper_state):
            detail = wrapper_state[:120] if isinstance(wrapper_state, str) and wrapper_state else repr(wrapper_state)[:120]
            gaps.append((str(library), detail))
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
    kernel_record = record if isinstance(record, dict) else {}
    status_is_trusted = kernel_record.get("status_trusted") is True
    return network_policy_for(kernel_record.get("wrappers") if status_is_trusted else None, status_trusted=status_is_trusted)


def kernel_record_path(workdir: Workdir, run_entry: dict) -> Path | None:
    """The kernel record path for a ledger run entry, confined to
    `.analysis/runs/kernels/<run_id>.json`; None when the entry names any
    other path (absolute, traversal, or mismatched file)."""
    run_id = run_entry.get("run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", run_id):
        return None
    if run_entry.get("kernel") != f"runs/kernels/{run_id}.json":
        return None
    return workdir.analysis / "runs" / "kernels" / f"{run_id}.json"


def reference_kernel_record(workdir: Workdir) -> dict | None:
    """The hash-bound kernel record the footer describes (§8): the latest
    successful run of the locked variant under the current lock, or (no
    variant locked) the latest successful run under the current lock.
    None when absent, unreadable, unbound, or not a JSON object."""
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return None
    variant_id = locked_variant_id(workdir)
    matching_runs = [r for r in run_entries(workdir, variant_id) if r.get("returncode") == 0
            and r.get("lock_hash") == spec_lock_record["lock_hash"]]
    if not matching_runs and not variant_id:
        matching_runs = [r for r in run_entries(workdir) if r.get("returncode") == 0
                and r.get("lock_hash") == spec_lock_record["lock_hash"]]
    if not matching_runs:
        return None
    latest_run = matching_runs[-1]
    record_path = kernel_record_path(workdir, latest_run)
    if record_path is None:
        return None
    try:
        record_bytes = record_path.read_bytes()
    except OSError:
        return None
    if not latest_run.get("kernel_hash") or hashlib.sha256(record_bytes).hexdigest() != latest_run.get("kernel_hash"):
        return None
    try:
        kernel_record = json.loads(record_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return kernel_record if isinstance(kernel_record, dict) else None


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
    runs_dir = _kernel_runs_dir()
    if not runs_dir.is_dir():
        return []
    active: list[Path] = []
    for lock_path in sorted(runs_dir.glob("*.lock")):
        try:
            with chain.FileLock(lock_path, timeout=0):
                pass
        except chain.ChainBusy:
            active.append(lock_path)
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
        file_lock = kernel_run_lock(run_id)
        file_lock.__enter__()
    try:
        yield file_lock
    finally:
        file_lock.__exit__(None, None, None)


@contextmanager
def kernel_install_slot():
    """Hold the install lock for a baseline install (§10.1a).

    The gate serializes transitions: no run can register while the install
    checks for active runs and takes its lock, and no run can start during it.
    """
    with kernel_gate_lock():
        file_lock = kernel_install_lock()
        file_lock.__enter__()
        try:
            if _kernel_runs_active():
                raise chain.ChainBusy("kernel run active")
        except BaseException:
            file_lock.__exit__(None, None, None)
            raise
    try:
        yield file_lock
    finally:
        file_lock.__exit__(None, None, None)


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


def tried_records(workdir: Workdir) -> list[dict]:
    return chain.read_records(ledger.specs_tried(workdir))


def registrations(workdir: Workdir) -> dict[str, dict]:
    variant_registrations: dict[str, dict] = {}
    for tried_record in tried_records(workdir):
        if tried_record.get("type") == "variant" and isinstance(tried_record.get("variant"), str):
            variant_registrations.setdefault(tried_record["variant"], tried_record)
    return variant_registrations


def find_registration(workdir: Workdir, variant_id: str) -> dict | None:
    return registrations(workdir).get(variant_id)


def frozen_hash(workdir: Workdir, variant_id: str) -> str | None:
    for tried_record in tried_records(workdir):
        if tried_record.get("type") == "freeze" and tried_record.get("variant") == variant_id and tried_record.get("frozen_hash"):
            return tried_record["frozen_hash"]
    return None


def run_entries(workdir: Workdir, variant_id: str | None = None) -> list[dict]:
    entries = [r for r in tried_records(workdir) if r.get("type") == "run"]
    return [r for r in entries if variant_id is None or r.get("variant") == variant_id] if variant_id else entries


def locked_variant_id(workdir: Workdir) -> str | None:
    locked_id = None
    for tried_record in tried_records(workdir):
        if tried_record.get("type") == "variant-locked" and isinstance(tried_record.get("variant"), str):
            locked_id = tried_record["variant"]
    return locked_id


def _require_lock(workdir: Workdir) -> dict:
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        raise DdaError("no lock yet: lock the spec (`dda lock`) before registering a variant")
    return spec_lock_record


def _check_vid(variant_id: str) -> None:
    if not variant_id or not ALIAS_RE.match(variant_id):
        raise DdaError(f"invalid variant id {variant_id!r} (lowercase, digits, - and _)")


def register_variant(workdir: Workdir, variant_id: str, *, parent: str | None = None, why: str,
                     label: str | None = None, header: dict) -> dict:
    """Register a variant (writes specs-tried + ledger). A changed header is a new id."""
    _check_vid(variant_id)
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
        spec_lock_record = _require_lock(workdir)
        label = "post-data-locked" if str(spec_lock_record.get("label", "")).startswith("post-data") else "exploratory"
    if label not in VARIANT_LABELS:
        raise DdaError(f"invalid label {label!r} (one of: {', '.join(VARIANT_LABELS)})")
    _require_lock(workdir)
    if parent and not find_registration(workdir, parent):
        raise DdaError(f"unknown parent variant {parent!r} (register it first, or omit --parent)")
    computed_key = variant_key(header)
    existing_registration = find_registration(workdir, variant_id)
    if existing_registration:
        if existing_registration.get("variant_key") != computed_key:
            raise DdaError(f"variant {variant_id!r} is already registered with a different header "
                           f"(key {existing_registration.get('variant_key', '')[:12]}); a changed header is a new variant id")
        return existing_registration
    if frozen_hash(workdir, variant_id):
        raise DdaError(f"variant {variant_id!r} already ran and is frozen")
    parent_header = (find_registration(workdir, parent) or {}).get("header") or {} if parent else {}
    header_diff = sorted(k for k in set(header) | set(parent_header) if header.get(k) != parent_header.get(k))
    variant_record = {"type": "variant", "variant": variant_id, "parent": parent, "variant_key": computed_key, "header": header,
           "header_diff": header_diff, "why": why.strip(), "label": label, "output": None}
    stored_record = chain.append(ledger.specs_tried(workdir), variant_record)
    chain.append(ledger.ledger_path(workdir), {"type": "variant-registered", "variant": variant_id, "why": why.strip(),
                                         "label": label, "variant_key": computed_key[:16]})
    return stored_record


def mark_locked(workdir: Workdir, variant_id: str) -> dict:
    """Mark the reported (locked) variant. Verify replays this one (G7)."""
    _check_vid(variant_id)
    if not find_registration(workdir, variant_id):
        raise DdaError(f"unknown variant {variant_id!r} (register it with `dda variant` first)")
    _require_lock(workdir)
    stored_record = chain.append(ledger.specs_tried(workdir), {"type": "variant-locked", "variant": variant_id})
    chain.append(ledger.ledger_path(workdir), {"type": "variant-locked", "variant": variant_id})
    return stored_record


# ---------- dda meta (§3.3) ----------

_CSV_SUFFIXES = {".csv", ".tsv", ".txt"}
_META_READ_CAP = 1 << 20  # 1 MiB: enough for header + type sniffing, never dumped


def _infer_types(rows: list[list[str]], column_count: int) -> list[str]:
    column_types = []
    for col_index in range(column_count):
        non_null_values = [r[col_index].strip() for r in rows if col_index < len(r) and r[col_index].strip() not in ("", "NA", "NaN", "NULL", "null")]
        if not non_null_values:
            column_types.append("unknown")
            continue
        try:
            for v in non_null_values:
                int(v)
            column_types.append("integer")
            continue
        except ValueError:
            pass
        try:
            for v in non_null_values:
                float(v)
            column_types.append("number")
            continue
        except ValueError:
            pass
        column_types.append("string")
    return column_types


def _csv_meta(path: Path) -> list[str]:
    """Header names, row count, inferred column types. Values are read but never returned."""
    import csv
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as text_file:
            sample = text_file.read(_META_READ_CAP)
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
    header, sample_rows = rows[0], rows[1:1001]
    column_count = len(header)
    try:
        with open(path, "rb") as binary_file:
            newline_count = sum(chunk.count(b"\n") for chunk in iter(lambda: binary_file.read(65536), b""))
    except OSError:
        newline_count = len(lines)
    column_types = _infer_types(sample_rows, column_count)
    summary_lines = [f"table {path.name}: {column_count} columns, ~{max(newline_count - 1, 0)} rows"]
    for name, col_type in zip(header, column_types):
        summary_lines.append(f"  column {(name or '?')[:80]}: {col_type}")
    if len(header) != len(set(header)):
        summary_lines.append("  (duplicate column names present)")
    return summary_lines


def _file_meta(path: Path) -> list[str]:
    try:
        file_stat = path.stat()
    except OSError as exc:
        return [f"{path.name}: unreadable ({exc.strerror or exc})"]
    meta_lines = [f"{path.name}: {file_stat.st_size} bytes, mtime {time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(file_stat.st_mtime))}"]
    if path.suffix.lower() in _CSV_SUFFIXES:
        meta_lines += _csv_meta(path)
    elif path.suffix.lower() in (".parquet", ".pq", ".feather", ".arrow", ".ipc"):
        meta_lines += ["column listing needs pyarrow (not run by `dda meta`; see `dda run`)"]
    elif path.suffix.lower() in (".xls", ".xlsx", ".ods"):
        meta_lines += ["sheet listing needs openpyxl (not run by `dda meta`; see `dda run`)"]
    return meta_lines


def do_meta(workdir: Workdir, alias: str, *, session: str = "") -> tuple[str, dict]:
    """Metadata only: names, sizes, mtimes, column names/types, row counts. No values, ever."""
    workdir.require_initialized()
    config = load_config(workdir)
    if alias not in config["data_roots"]:
        raise DdaError(f"unknown alias {alias!r} (declared: {', '.join(sorted(config['data_roots'])) or 'none'})")
    alias_locator = config["data_roots"][alias]
    lines = [f"metadata for alias '{alias}' (names, types, counts — no values, §3.3):"]
    for declared_path in alias_locator.get("paths") or []:
        target_path = Path(declared_path if os.path.isabs(declared_path) else str(workdir.root / declared_path))
        if target_path.is_dir():
            entries = sorted(target_path.iterdir())
            lines.append(f"path {declared_path}: directory, {len(entries)} entr(ies)")
            for child_path in entries[:200]:
                if child_path.is_file():
                    lines += ["  " + meta_line for meta_line in _file_meta(child_path)]
                else:
                    lines.append(f"  {child_path.name}/: subdirectory")
            if len(entries) > 200:
                lines.append(f"  ... and {len(entries) - 200} more (listing truncated)")
        elif target_path.is_file():
            lines.append(f"path {declared_path}: file")
            lines += ["  " + meta_line for meta_line in _file_meta(target_path)]
        else:
            lines.append(f"path {declared_path}: not found from here (declared locator only)")
    for host in alias_locator.get("hosts") or []:
        lines.append(f"host {host}: declared locator (no fetch; use `dda run` with a connector)")
    for url_prefix in alias_locator.get("url_prefixes") or []:
        lines.append(f"url {url_prefix}: declared locator (no fetch; use `dda run` with a connector)")
    for tool_pattern in alias_locator.get("tool_patterns") or []:
        lines.append(f"connector {tool_pattern}: declared tool pattern (queries run through `dda run` or the tool)")
    text = "\n".join(lines) + "\n"
    run_record = {"type": "done", "session": session, "tool": "dda", "subcommand": "meta",
           "call": None, "aliases": [alias], "kind": "meta", "variant": None}
    stored_record = chain.append(ledger.runs_log(workdir), run_record)
    return text, stored_record


# ---------- dda run (§10) ----------

def baseline_versions() -> tuple[dict[str, str | None], list[str]]:
    """Import every baseline package; a missing or unimportable one fails the start (§10.1a).

    The check is importability, exactly as the spec words it. The recorded
    version comes from the installed distribution metadata, or "unknown"
    when a package imports but ships none.
    """
    import importlib
    versions: dict[str, str | None] = {}
    for package in BASELINE:
        try:
            importlib.import_module(package)
        except Exception:
            versions[package] = None
            continue
        try:
            versions[package] = importlib.metadata.version(dist_name(package))
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "unknown"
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
    pending_line = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not pending_line and (not stripped or stripped.startswith("#")):
            continue
        # Strip whitespace-preceded inline comment when not inside a continuation
        if " #" in raw_line:
            raw_line = raw_line.split(" #", 1)[0]
        elif "\t#" in raw_line:
            raw_line = raw_line.split("\t#", 1)[0]
        if raw_line.rstrip().endswith("\\"):
            pending_line += raw_line.rstrip()[:-1] + " "
            continue
        pending_line += raw_line
        if pending_line.strip():
            logical_lines.append(pending_line.strip())
        pending_line = ""
    if pending_line.strip():
        logical_lines.append(pending_line.strip())

    entries: list[dict] = []
    baseline_dists = {dist_name(p) for p in BASELINE}
    seen_baseline: dict[str, str] = {}
    for line in logical_lines:
        tokens = line.split()
        spec_tokens: list[str] = []
        opt_tokens: list[str] = []
        for token in tokens:
            if token.startswith("--"):
                opt_tokens.append(token)
            elif not opt_tokens:
                spec_tokens.append(token)
            else:
                raise DdaError(f"baseline lockfile unexpected token after options: {token!r} ({lock_path})")
        spec = " ".join(spec_tokens).strip()
        req_part, _, marker = spec.partition(";")
        req_part = req_part.strip()
        marker = marker.strip()
        name, sep, version = req_part.partition("==")
        name = name.strip()
        version = version.strip()
        if not sep or not name or not version or any(ch.isspace() for ch in version):
            raise DdaError(f"baseline lockfile line is not `name==version`: {line!r} ({lock_path})")
        if not (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+!-]*", version)):
            raise DdaError(f"baseline lockfile name or version is not a plain package spec: "
                           f"{name!r}=={version!r} ({lock_path})")
        hashes: list[str] = []
        for option in opt_tokens:
            hash_match = _HASH_OPT_RE.match(option)
            if not hash_match:
                raise DdaError(f"baseline lockfile disallowed or malformed option {option!r} "
                               f"for {name!r} ({lock_path})")
            hashes.append(hash_match.group(1).lower())
        if not hashes:
            raise DdaError(f"baseline lockfile entry {name!r} has no --hash=sha256:... ({lock_path})")
        dist = dist_name(name)
        if dist in baseline_dists:
            if dist in seen_baseline and seen_baseline[dist] != version:
                raise DdaError(f"baseline lockfile has conflicting versions for {dist}: "
                               f"{seen_baseline[dist]} vs {version} ({lock_path})")
            seen_baseline[dist] = version
        entries.append({"dist": dist, "version": version, "marker": marker, "hashes": hashes})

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
    baseline_dir = os.environ.get(BASELINE_DIR_ENV) or ""
    if baseline_dir and not os.path.isdir(baseline_dir):
        raise DdaError(f"{BASELINE_DIR_ENV} names a missing directory: {baseline_dir!r}")
    return baseline_dir


def baseline_report() -> dict:
    """Check the baseline against the kernel interpreter, as `dda run` will see it (§10.1a).

    Runs the same isolated `--check-baseline` preflight `dda run` uses, with
    the same child env allowlist, so `dda doctor` reports the gap before the
    work starts instead of at kernel launch. Returns
    {versions, missing, wrappers, preflight_error}.
    """
    bootstrap_path = str(Path(__file__).resolve().parent / "kernel_bootstrap.py")
    child_env = {k: os.environ[k] for k in CHILD_ENV_ALLOW if k in os.environ}
    versions, missing, wrappers, python_version = _preflight_baseline(bootstrap_path, child_env, _baseline_dir())
    error_message = preflight_error(versions, missing)
    return {"versions": versions, "missing": missing, "wrappers": wrappers,
            "python": python_version, "preflight_error": error_message}


def install_python() -> str:
    """Interpreter a baseline install targets: the shared home venv, never sys.executable.

    Installing into the Python that launched dda would modify the caller's own
    environment (SPEC separation), so a missing shared venv refuses instead.
    """
    python_path = venv_python()
    if python_path.is_file():
        return python_path.as_posix()
    raise DdaError(f"the shared SDDA interpreter is missing ({python_path.as_posix()}); "
                   f"run `dda install --venv` first — baseline install never installs into the Python that launched dda")


def kernel_python() -> str:
    """Interpreter for the kernel run path: the shared home venv when it exists, else the launcher.

    Run-path callers `_preflight_baseline()` and `do_run()` keep this fallback
    (unchanged; the review did not object to them). The install path uses
    `install_python()` instead, which refuses when the shared venv is missing.
    """
    python_path = venv_python()
    return python_path.as_posix() if python_path.is_file() else sys.executable


def baseline_install_argv() -> list[str]:
    """The exact command that installs the pinned set into the kernel interpreter.

    uv when it is on PATH (the plugin venv is uv-managed and ships no pip),
    otherwise the interpreter's own pip. Both enforce `--require-hashes`.
    Refuses before building either command when the shared interpreter is
    missing, so no installer can fall back to `sys.executable`.
    """
    python = install_python()
    uv_path = shutil.which("uv")
    if uv_path:
        return [uv_path, "pip", "install", "--require-hashes", "--python", python,
                "-r", str(BASELINE_LOCK)]
    return [python, "-m", "pip", "install", "--require-hashes",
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
    install_slot = kernel_install_slot()
    try:
        install_slot.__enter__()
    except chain.ChainBusy:
        raise DdaError("baseline install refused while a kernel run is active; "
                       "install is before a run, never during one (§10.1a)") from None
    try:
        pins = baseline_lock()
        argv = baseline_install_argv()
        target_ledger = ledger.ledger_path(wd) if wd is not None else ledger.baseline_ledger()
        lines = [f"installing {len(BASELINE)} pinned baseline package(s) into {kernel_python()}",
                 "  " + " ".join(argv)]

        def _record(versions_recorded: dict, missing_recorded: list, all_installed: bool,
                    install_rc: int = 0, err: str | None = None) -> None:
            chain.append(target_ledger, {
                "type": "baseline-install",
                "yes": yes.strip(),
                "interpreter": kernel_python(),
                "versions": dict(versions_recorded),
                "missing": list(missing_recorded),
                "ok": all_installed,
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
            exit_code = proc.returncode or 1
            _record({}, [], False, install_rc=exit_code)
            return exit_code, lines
        report = baseline_report()
        preflight_err = preflight_error(report.get("versions"), report.get("missing"),
                              error=report.get("preflight_error"))
        if preflight_err:
            lines.append(f"FAIL baseline preflight did not complete after install: {preflight_err}")
            _record({}, [], False, err=preflight_err)
            return 1, lines
        failed_packages, drifted_packages = [], []
        for package in BASELINE:
            pinned_version = pins[dist_name(package)]
            installed_version = report["versions"].get(package)
            # Importability is the §10.1a contract and the only fatal verdict: an
            # unimportable package refuses the kernel. A different version still
            # starts, so it is reported on the line, not failed.
            is_importable = installed_version is not None
            version_drifted = is_importable and installed_version != pinned_version
            lines.append(f"  {'ok  ' if is_importable else 'FAIL'} {dist_name(package)} {installed_version or 'missing'}"
                         + ("" if is_importable and not version_drifted else f" (pinned {pinned_version})")
                         + (" — different version" if version_drifted else ""))
            if not is_importable:
                failed_packages.append(dist_name(package))
            elif version_drifted:
                drifted_packages.append(dist_name(package))
        _record(report.get("versions") or {}, report.get("missing") or [], not failed_packages)
        if failed_packages:
            lines.append(f"baseline NOT complete: {len(failed_packages)} of {len(BASELINE)} failed "
                         f"({', '.join(failed_packages)}) — `dda run` will refuse to start")
            return 1, lines
        if drifted_packages:
            lines.append(f"baseline complete; {len(drifted_packages)} of {len(BASELINE)} off the pinned version "
                         f"({', '.join(drifted_packages)}) — it starts, but the environment hash will differ")
            return 0, lines
        lines.append(f"baseline complete: {len(BASELINE)} of {len(BASELINE)} at the pinned versions")
        return 0, lines
    finally:
        install_slot.__exit__(None, None, None)


def environment_hash(versions: dict[str, str | None], kernel_yaml: bytes | None,
                     python_version: str | None = None) -> str:
    lines = [f"{p}=={versions.get(p) or 'missing'}" for p in sorted(versions)]
    # The kernel's interpreter, not the launcher's: inside the kernel `sys.version`
    # is right; the parent passes the preflight's `python_version`.
    lines.append(f"python={python_version or sys.version.split()[0]}")
    lines.append(f"kernel.yaml={'sha256:' + hashlib.sha256(kernel_yaml).hexdigest() if kernel_yaml is not None else 'absent'}")
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def _preflight_baseline(bootstrap: str, env: dict, baseline_dir: str) -> tuple[dict, list[str], dict, str]:
    """Parent-owned baseline check, in an isolated child interpreter.

    Runs `kernel_bootstrap --check-baseline` with the exact env the real
    kernel will get (plus the parent-supplied stub dir on argv, never via
    the environment), and returns (versions, missing, wrappers, python).
    The record's baseline verdict and kernel Python version come from here
    — never from the kernel's own status file, which user code can rewrite.
    Fail closed: any preflight failure looks like a missing stack, not a pass.
    """
    argv = [kernel_python(), "-I", "-P", bootstrap, "--check-baseline",
            baseline_dir if baseline_dir else "-"]
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True,
                              errors="replace", timeout=120)
        payload = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {}, ["preflight did not complete"], {}, ""
    if not isinstance(payload, dict) or proc.returncode != 0 and not payload.get("missing"):
        if isinstance(payload, dict) and payload.get("error"):
            return {}, [f"preflight did not complete: {payload['error']}"], {}, ""
        return {}, ["preflight did not complete"], {}, ""
    versions = payload.get("versions")
    missing = payload.get("missing")
    wrappers = payload.get("wrappers")
    python_version = payload.get("python")
    if (not isinstance(versions, dict) or not isinstance(missing, list)
            or not isinstance(python_version, str) or not python_version):
        return {}, ["preflight returned an invalid report"], {}, ""
    return versions, [str(m) for m in missing], wrappers if isinstance(wrappers, dict) else {}, python_version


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
        raw_text = status_path.read_text(encoding="utf-8")
    except OSError:
        return {}, False
    try:
        status = json.loads(raw_text)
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
            event_record = json.loads(line)
        except ValueError:
            continue
        if isinstance(event_record, dict):
            child_events.append(event_record)
    return child_events


def _default_seed(lock_hash: str, variant_id: str) -> int:
    return int(hashlib.sha256(f"{lock_hash}:{variant_id}".encode()).hexdigest()[:8], 16)


def _variant_script(workdir: Workdir, variant_id: str, script: str) -> tuple[Path, str]:
    if not script:
        raise DdaError("no script given: `dda run --variant <id> variants/<id>.py`")
    script_path = Path(os.path.abspath(script))
    allowed = {str((workdir.analysis / "variants" / f"{variant_id}{s}").resolve()) for s in RUN_SCRIPT_SUFFIXES}
    try:
        resolved = str(script_path.resolve())
    except OSError:
        raise DdaError(f"script not found: {script}") from None
    if resolved not in allowed:
        raise DdaError(f"variant {variant_id!r} must run its frozen script "
                       f"(.analysis/variants/{variant_id}.py|sql), not {script} (§4.3)")
    if script_path.suffix not in RUN_SCRIPT_SUFFIXES or not script_path.is_file():
        raise DdaError(f"script not found: {script_path} (write it under .analysis/variants/ first)")
    if script_path.suffix == ".sql":
        raise DdaError("SQL variants are not runnable in this build (no duckdb baseline query path yet); "
                       "use a .py variant")
    return script_path, read_text_lf(script_path)


def _policy_snapshot(workdir: Workdir, spec_lock_record: dict, variant_id: str, script_path: Path, run_id: str,
                     session: str, run_seed: int, lock_hash: str,
                     overlay: dict | None) -> tuple[bytes, str, str, str | None]:
    """Build the frozen policy: (policy bytes, policy hash, baseline dir, kernel.yaml text)."""
    # DDA_BASELINE_DIR (the test/harness stub channel) is read HERE, in
    # the parent, validated, and frozen into the policy. It is stripped
    # from the child env below: user code must not be able to inject a
    # stub directory that shadows the real data stack.
    baseline_dir = _baseline_dir()
    config = load_config(workdir)
    roots: dict[str, list[str]] = {}
    hosts: set[str] = set()
    for alias in sorted(spec_lock_record["aliases"]):
        alias_locator = (config.get("data_roots") or {}).get(alias) or {}
        paths = []
        for declared_path in alias_locator.get("paths") or []:
            canonical_root = canon(declared_path, str(workdir.root))
            if canonical_root:
                paths.append(canonical_root)
        roots[alias] = paths
        hosts |= {str(h).lower() for h in alias_locator.get("hosts") or []}
    kernel_config_path = workdir.analysis / "kernel.yaml"
    try:
        kernel_config_text = kernel_config_path.read_text(encoding="utf-8")
    except OSError:
        kernel_config_text = None
    policy = {"aliases": sorted(spec_lock_record["aliases"]), "roots": roots, "hosts": sorted(hosts),
              "snapshots": canon(str(workdir.root / "derived" / "snapshots")),
              "analysis_dir": canon(str(workdir.analysis)),
              "script": canon(str(script_path)),
              "allowed_dirs": sorted(set([p for ps in roots.values() for p in ps if p]
                                         + [canon(str(workdir.root / "derived")),
                                            canon(str(workdir.root / "outputs"))])),
              "lock_hash": lock_hash, "variant": variant_id, "run_id": run_id,
              "session": session, "seed": run_seed, "kernel_yaml": kernel_config_text,
              "baseline_dir": baseline_dir,
              "overlay": {str(k): str(v) for k, v in (overlay or {}).items()}}
    policy_bytes = json.dumps(policy, sort_keys=True).encode("utf-8")
    policy_hash = hashlib.sha256(policy_bytes).hexdigest()
    return policy_bytes, policy_hash, baseline_dir, kernel_config_text


def _write_ipc_policy(policy_bytes: bytes) -> tuple[Path, Path, Path, Path]:
    """Create the parent-owned IPC directory: (ipc dir, policy path, events path, status path)."""
    ipc_dir = Path(tempfile.mkdtemp(prefix="dda-kernel-"))
    policy_path = ipc_dir / "policy.json"
    events_path = ipc_dir / "events.jsonl"
    status_path = ipc_dir / "status.json"
    policy_path.write_text(policy_bytes.decode("utf-8"), encoding="utf-8", newline="\n")
    events_path.write_text("", encoding="utf-8")
    return ipc_dir, policy_path, events_path, status_path


def _child_env(policy_path: Path, events_path: Path, status_path: Path, workdir: Workdir, variant_id: str,
               run_id: str, session: str, lock_hash: str, run_seed: int) -> dict[str, str]:
    """Build the allowlisted environment the kernel child runs under."""
    # Allowlist, never dict(os.environ): the only parent variables the code
    # under review inherits are the OS essentials it needs to start. In
    # particular DDA_GOLDFISH_API_KEY (the reviewer credential) and any
    # vault/mail/provider secrets never reach it.
    child_env = {k: os.environ[k] for k in CHILD_ENV_ALLOW if k in os.environ}
    child_env.update({
        "DDA_POLICY_FILE": str(policy_path),
        "DDA_IPC_EVENTS": str(events_path),
        "DDA_IPC_STATUS": str(status_path),
        "DDA_KERNEL_STATUS": str(status_path),
        # Containment: the audit hook refuses subprocess spawns, `os`-level
        # raw mutation, and `.analysis` enumeration only when this is set
        # (captured at hook install, before user code runs, so user code
        # cannot switch it off). Set for every kernel, no exceptions.
        "DDA_KERNEL_ACTIVE": "1",
        "DDA_WORKDIR": str(workdir.root),
        "DDA_MILESTONE": workdir.milestone or "",
        "DDA_VARIANT": variant_id,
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
    return child_env


def _checked_baseline(bootstrap_path: str, child_env: dict, baseline_dir: str, kernel_config_text: str | None,
                      ipc_dir: Path) -> tuple[dict, str, str]:
    """Refuse an incomplete baseline stack, else return (versions, environment hash, kernel python version)."""
    versions, missing, _wrappers, python_version = _preflight_baseline(bootstrap_path, child_env, baseline_dir)
    preflight_err = preflight_error(versions, missing)
    if preflight_err:
        shutil.rmtree(ipc_dir, ignore_errors=True)
        raise DdaError(f"dda kernel does not start: baseline preflight failed: {preflight_err} (§10.1a)")
    if missing:
        shutil.rmtree(ipc_dir, ignore_errors=True)
        if venv_python().is_file():
            remediation = 'install the pinned set: dda baseline install --yes "<their words>"'
        else:
            # Baseline install refuses without the shared interpreter (it never
            # installs into the launcher's Python), so name the venv command.
            remediation = (f"the shared SDDA interpreter is missing ({venv_python().as_posix()}) — "
                           f"run `dda install --venv` first")
        raise DdaError(f"dda kernel does not start: missing baseline packages: "
                       f"{', '.join(missing)} (§10.1a); {remediation}")
    env_hash = environment_hash(versions, kernel_config_text.encode("utf-8") if kernel_config_text is not None else None,
                                python_version)
    return versions, env_hash, python_version


def _store_kernel_record(workdir: Workdir, record: dict) -> tuple[Path, str]:
    """Write the kernel record file and return (record path, sha256 of the file)."""
    kernels_dir = workdir.analysis / "runs" / "kernels"
    kernels_dir.mkdir(parents=True, exist_ok=True)
    record_path = kernels_dir / f"{record['run_id']}.json"
    with open(record_path, "w", encoding="utf-8", newline="\n") as record_file:
        json.dump(record, record_file, indent=2, sort_keys=True)
        record_file.write("\n")
    kernel_hash = hashlib.sha256(record_path.read_bytes()).hexdigest()
    return record_path, kernel_hash


def _import_child_events(audit_log_path: Path, child_events: list[dict], variant_id: str, run_id: str, session: str,
                         lock_aliases: list[str], returncode: int, elapsed_s: float) -> None:
    """Append the child's IPC events to the audit log, bounding the run with a kernel-stop."""
    # Import the child's IPC events into the audit log through the locked
    # appender — the only path kernel audit traffic takes into evidence.
    # kernel-start/stop ride along; if the child died before logging its
    # stop, the parent synthesizes one so the run is still bounded.
    for event_record in child_events:
        event_record = dict(event_record)
        event_record.setdefault("variant", variant_id)
        event_record.setdefault("run_id", run_id)
        event_record.setdefault("session", session)
        event_record.setdefault("type", "audit")
        event_record.setdefault("kind", "audit")
        chain.append(audit_log_path, event_record, spill_on_busy=True)
    if not any(isinstance(r, dict) and r.get("event") == "kernel-stop" for r in child_events):
        chain.append(audit_log_path, {"type": "audit", "kind": "audit", "event": "kernel-stop",
                            "aliases": lock_aliases, "variant": variant_id, "run_id": run_id,
                            "session": session, "returncode": returncode, "elapsed_s": elapsed_s,
                            "synthesized": "child exited without logging kernel-stop"})


def _capture_kernel_stdio(record: dict, capture_dir, proc: subprocess.CompletedProcess) -> None:
    """Write the child's stdout/stderr files and note their paths on the record."""
    capture_path = Path(capture_dir)
    capture_path.mkdir(parents=True, exist_ok=True)
    (capture_path / "stdout.txt").write_text(proc.stdout[-5_000_000:], encoding="utf-8", errors="replace")
    (capture_path / "stderr.txt").write_text(proc.stderr[-5_000_000:], encoding="utf-8", errors="replace")
    record["captured_stdout"] = str(capture_path / "stdout.txt")
    record["captured_stderr"] = str(capture_path / "stderr.txt")


def do_run(workdir: Workdir, variant_id: str, script: str, script_args: list[str], *, session: str = "",
           seed: int | None = None, overlay: dict | None = None,
           capture_dir=None) -> dict:
    """Run a variant script in the locked-down kernel. Returns the kernel record.

    `overlay` ({live canon path: snapshot canon path}) replays against a
    frozen snapshot (SPEC §10.3): the child redirects read-mode opens
    through it. `capture_dir` keeps full stdout/stderr files for replay
    diffing (the record itself still carries only tails).
    """
    from . import hooks as _hooks  # local import: hooks never imports kernel
    _check_vid(variant_id)
    workdir.require_initialized()
    # Belt and braces with cli.main: a child can read its parent's
    # environment (`/proc/<ppid>/environ`), so the reviewer key must be gone
    # from THIS process before the kernel exists. The child env allowlist
    # below is not enough on its own.
    os.environ.pop("DDA_GOLDFISH_API_KEY", None)
    variant_registration = find_registration(workdir, variant_id)
    if not variant_registration:
        raise DdaError(f"unknown variant {variant_id!r}: register it first (`dda variant {variant_id} --why \"...\"`); "
                       "runs without a registered variant id are orphan runs and fail G6 (§4.3)")
    state, detail, spec_lock_record = lockstate.quick_status(workdir)
    if state != "valid":
        raise DdaError(f"lock is not valid ({state}: {detail}); re-lock before reading data (§3.1)")
    script_path, body_text = _variant_script(workdir, variant_id, script)
    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    frozen = frozen_hash(workdir, variant_id)
    if frozen and frozen != body_hash:
        raise DdaError(f"variant {variant_id!r} is frozen with body {frozen[:12]} but the script now hashes "
                       f"{body_hash[:12]}; a changed script is a new variant id (§4.3)")
    lock_hash = spec_lock_record["lock_hash"]
    from . import stage8 as _stage8
    profile = _stage8.load_profile(workdir)
    if profile is None or profile.get("lock_hash") != lock_hash:
        raise DdaError(f"no profile for the current lock (lock v{spec_lock_record.get('version')} "
                       f"{lock_hash[:12]}): run `dda profile` before `dda run` — snapshots "
                       "must predate analysis results (§10.3)")
    run_seed = int(seed) if seed is not None else _default_seed(lock_hash, variant_id)
    run_id = hashlib.sha256(f"{lock_hash}:{variant_id}:{body_hash}:{time.time_ns()}".encode()).hexdigest()[:12]
    code_hash, blob_ptr = _hooks.write_blob(workdir, body_text)
    audit_log_path = ledger.audit_log(workdir)
    lock_aliases = sorted(spec_lock_record["aliases"])
    chain.append(audit_log_path, {"type": "audit", "kind": "audit", "event": "kernel-launch", "aliases": lock_aliases,
                        "variant": variant_id, "run_id": run_id, "session": session})

    # Freeze the policy snapshot the locked subprocess will run under.
    # The child never reads spec.lock, the ledger, or any chain; it gets
    # everything from this file, which lives in a parent-owned IPC
    # directory outside the workdir.
    policy_bytes, policy_hash, baseline_dir, kernel_config_text = _policy_snapshot(
        workdir, spec_lock_record, variant_id, script_path, run_id, session, run_seed, lock_hash, overlay)
    ipc_dir, policy_path, events_path, status_path = _write_ipc_policy(policy_bytes)
    child_env = _child_env(policy_path, events_path, status_path, workdir, variant_id, run_id, session,
                           lock_hash, run_seed)
    # Isolated launch: no PYTHONPATH/PYTHONHOME (a swapped `ddalib` on the
    # path would run as the kernel), `-I -P` so the child ignores any
    # ambient path configuration; the bootstrap file path is fixed to this
    # repo's scripts dir and pins `ddalib` back to it.
    bootstrap_path = str(Path(__file__).resolve().parent / "kernel_bootstrap.py")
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
            versions, env_hash, kernel_python_version = _checked_baseline(bootstrap_path, child_env, baseline_dir,
                                                                          kernel_config_text, ipc_dir)
            start_time = time.time()
            # errors="replace": the child runs `-I` (PYTHONUTF8 is ignored there),
            # so its stdio encoding is the platform locale, not necessarily UTF-8.
            proc = subprocess.run([kernel_python(), "-I", "-P", bootstrap_path, str(script_path), *script_args],
                                  cwd=str(workdir.root), env=child_env, capture_output=True, text=True,
                                  errors="replace")
            elapsed_s = round(time.time() - start_time, 3)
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
    network_policy = network_policy_for(
        status.get("wrappers") if status_trusted else None,
        status_trusted=status_trusted,
        child_policy=status.get("network_policy") if status_trusted else None,
    )
    record = {"run_id": run_id, "variant": variant_id, "variant_key": variant_registration.get("variant_key"),
              "lock_hash": lock_hash, "seed": run_seed, "python": kernel_python_version,
              "ipc": True, "policy_hash": policy_hash, "event_count": len(child_events),
              "baseline": versions, "environment_hash": env_hash, "network_policy": network_policy,
              "status_trusted": status_trusted,
              "replay": bool(overlay),
              "snapshot_overlay": {str(k): str(v) for k, v in (overlay or {}).items()},
              "overlay_status": status.get("snapshot_overlay") if status_trusted else "untrusted (status not bound)",
              "audit_hook": status.get("audit_hook") if status_trusted else "untrusted (status not bound)",
              "wrappers": status.get("wrappers") if status_trusted else "untrusted (status not bound)",
              "display": status.get("display") if status_trusted else "untrusted (status not bound)",
              "returncode": proc.returncode,
              "elapsed_s": elapsed_s, "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:]}
    # Hash-bind the record: the `run` entry carries the sha256 of the
    # kernel file, so a hand-edited record no longer passes G6.
    record_path, kernel_hash = _store_kernel_record(workdir, record)
    if not frozen:
        chain.append(ledger.specs_tried(workdir), {"type": "freeze", "variant": variant_id, "frozen_hash": body_hash,
                                             "run_id": run_id, "code_hash": code_hash})
    chain.append(ledger.specs_tried(workdir), {"type": "run", "variant": variant_id, "run_id": run_id,
                                         "body_hash": body_hash, "code_hash": code_hash, "seed": run_seed,
                                         "lock_hash": lock_hash, "label": variant_registration.get("label"),
                                         "kernel": f"runs/kernels/{run_id}.json", "kernel_hash": kernel_hash,
                                         "policy_hash": policy_hash, "returncode": proc.returncode,
                                         "replay": bool(overlay),
                                         "snapshot_overlay": {str(k): str(v) for k, v in (overlay or {}).items()}})
    chain.append(ledger.runs_log(workdir), {"type": "done", "session": session, "tool": "dda", "subcommand": "run",
                                      "call": run_id, "aliases": lock_aliases, "kind": "data",
                                      "variant": variant_id, "code_hash": code_hash, "blob": blob_ptr,
                                      "kernel": f"runs/kernels/{run_id}.json"})
    from . import lineage as _lineage
    _lineage.stage_event(workdir, "run", lock_hash=lock_hash, version=spec_lock_record.get("version"),
                         variant=variant_id, run_id=run_id, body_hash=body_hash,
                         replay=bool(overlay), returncode=proc.returncode)
    _import_child_events(audit_log_path, child_events, variant_id, run_id, session, lock_aliases,
                         proc.returncode, elapsed_s)
    record["kernel_file"] = str(record_path)
    record["blob"] = blob_ptr
    if capture_dir is not None:
        # Full stdout/stderr for replay diffing (records carry tails only).
        _capture_kernel_stdio(record, capture_dir, proc)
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
