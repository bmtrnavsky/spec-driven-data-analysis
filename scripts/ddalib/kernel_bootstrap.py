"""Kernel bootstrap: runs inside the `dda run` child process (spec §10.1, §10.1b).

The child is a separate locked subprocess: it never reads the workdir's
`.analysis` (no spec.lock, no ledger, no chains) and never appends to one.
The parent (`dda run`) freezes policy into a JSON file in a directory
outside the workdir and passes it via DDA_POLICY_FILE; the child's only
outputs are derived files, stdio tails, an IPC status file and an IPC
audit-event file (DDA_IPC_STATUS / DDA_IPC_EVENTS, same outside dir).
The parent imports the event file into `audit.log` through the locked
appender after the subprocess exits. The audit hook therefore refuses
every `open` under `.analysis` except a read-only open of the entry
script itself.

Launched only by `dda run` (`python -I -P <scripts>/ddalib/kernel_bootstrap.py
<script> [args...]`). Before any user code it:

1. loads the frozen policy (refuses to run user code when absent);
2. installs a `sys.addaudithook` that queues every `open` on a data-root
   path and every `socket.connect` to the IPC event file, refuses all
   opens under `.analysis` (except reading the entry script), refuses
   write-mode opens on raw roots and snapshots, refuses non-allowlisted
   hosts, refuses every `os`-level mutation or link on raw roots,
   snapshots and `.analysis` (`remove`/`unlink`, `rmdir`, `mkdir`,
   `rename`/`replace`, `link`, `symlink`, `truncate`), logs
   `listdir`/`scandir` enumeration of raw roots and snapshots (refusing
   it under `.analysis` and when the lock is invalid), and refuses every
   subprocess spawn (`subprocess.Popen`, `os.spawn`/`posix_spawn`/`exec`,
   `os.fork`, `os.system`, `os.startfile`) — the kernel is contained, it
   has no child processes whose I/O the hook cannot see. The spawn,
   `os`-mutation and enumeration refusals engage when DDA_KERNEL_ACTIVE=1
   is present at hook-install time (`dda run` sets it for every kernel);
   plain `open`/`socket` refusals are unconditional;
3. applies the native lockdown + reader wrappers for duckdb, polars and
   pyarrow (each recorded as enforced, or detect-only with the reason);
4. seeds randomness and installs the row-cap / PII-masking display formatter.

`--self-test` exercises the audit hook and the wrappers against synthetic
roots and stub modules (no workdir needed) and prints JSON — the red-team
harness and unit tests use it where the baseline stack is absent.

Stdlib only in this file: the child must start even to report that a
baseline package is missing.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import runpy
import sys
import threading
import time
from pathlib import Path
from typing import cast

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
# Baseline stubs for tests/harness reach the child ONLY through the frozen
# policy (`baseline_dir`, written by the parent from its own environment).
# The child environment is stripped of DDA_BASELINE_DIR (and PYTHONPATH /
# PYTHONHOME), so user code cannot inject a stub directory that shadows the
# real stack; `ddalib` itself is pinned to SCRIPTS_DIR below (a swapped
# copy anywhere else is refused).
sys.path.insert(0, str(SCRIPTS_DIR))

from ddalib import chain, lockstate  # noqa: E402
from ddalib.layout import Workdir  # noqa: E402
from ddalib.matching import canon, under  # noqa: E402

if not Path(getattr(chain, "__file__", "") or "").resolve().is_relative_to(SCRIPTS_DIR):
    raise SystemExit("dda kernel: refusing to run with a swapped ddalib "
                     f"(loaded from {getattr(chain, '__file__', '?')}, "
                     f"expected under {SCRIPTS_DIR})")

STATUS_ENV = "DDA_KERNEL_STATUS"
POLICY_ENV = "DDA_POLICY_FILE"
EVENTS_ENV = "DDA_IPC_EVENTS"
IPC_STATUS_ENV = "DDA_IPC_STATUS"


class KernelRefusal(Exception):
    """The audit hook or a wrapper refused an operation (fail closed)."""


class PolicyCtx:
    """Resolved kernel policy for one run, from the parent's frozen snapshot.

    Used inside the locked subprocess: no Workdir, no lockstate, no
    ledger — policy arrives via DDA_POLICY_FILE and events leave via the
    IPC event file. `recheck()` is frozen-true: the lock was valid when
    the parent spawned this process, and a re-lock mid-run does not
    change the running kernel (the parent binds the spawn-time lock hash
    to the run entry; G6 compares it).
    """

    def __init__(self, policy: dict, log_fn=None):
        self.variant = policy.get("variant") or ""
        self.run_id = policy.get("run_id") or ""
        self.session = policy.get("session") or ""
        self.aliases = sorted(policy.get("aliases") or [])
        self.roots: dict[str, list[str]] = {a: list(ps) for a, ps in (policy.get("roots") or {}).items()}
        self.hosts: set[str] = {str(h).lower() for h in policy.get("hosts") or []}
        self.snapshots = policy.get("snapshots") or ""
        self.analysis_dir = policy.get("analysis_dir") or ""
        self.script = policy.get("script") or ""
        self.allowed_dirs = sorted(policy.get("allowed_dirs") or [])
        # Verify-replay snapshot overlay (SPEC §10.3): {live canon path:
        # snapshot canon path}, parent-owned via the frozen policy. Empty
        # on every normal run — redirection installs only when non-empty.
        overlay_map = policy.get("overlay") or {}
        self.overlay = {str(k): str(v) for k, v in overlay_map.items()
                        if isinstance(k, str) and isinstance(v, str) and k and v}
        self._log_fn = log_fn or self._ipc_log
        self._events_path = os.environ.get(EVENTS_ENV) or ""
        self._local = threading.local()

    # ---------- logging ----------

    def _ipc_log(self, event_record: dict) -> None:
        line = json.dumps(event_record, sort_keys=True) + "\n"
        if self._events_path:
            with open(self._events_path, "a", encoding="utf-8", newline="\n") as events_file:
                events_file.write(line)
        # No event file (unit tests): keep events in memory.
        if not hasattr(self, "_mem"):
            self._mem = []
        if not self._events_path:
            self._mem.append(event_record)

    def log(self, event: str, aliases: list[str], **extra) -> None:
        if getattr(self._local, "in_log", False):
            return
        self._local.in_log = True
        try:
            self._log_fn({"type": "audit", "kind": "audit", "event": event,
                          "aliases": sorted(set(aliases)), "variant": self.variant,
                          "run_id": self.run_id, "session": self.session, **extra})
        finally:
            self._local.in_log = False

    # ---------- classification ----------

    def aliases_of(self, path: str) -> list[str]:
        """Every alias whose roots contain the path (a path can sit under
        several aliases; logging only the first would blind exposure scans
        for the others)."""
        canonical_path = canon(path, os.getcwd())
        if not canonical_path:
            return []
        return sorted(a for a, paths in self.roots.items() if any(under(canonical_path, p) for p in paths))

    def alias_of(self, path: str) -> str | None:
        found = self.aliases_of(path)
        return found[0] if found else None

    def is_analysis(self, path: str) -> bool:
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.analysis_dir and (canonical_path == self.analysis_dir or under(canonical_path, self.analysis_dir)))

    def is_script(self, path: str) -> bool:
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.script and canonical_path == self.script)

    def is_evidence_exempt(self, path: str) -> bool:
        """No `.analysis` writes leave the locked subprocess — the status
        and event files live in the parent-owned IPC directory outside the
        workdir, so there is nothing to exempt."""
        return False

    def is_snapshot(self, path: str) -> bool:
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.snapshots and (canonical_path == self.snapshots or under(canonical_path, self.snapshots)))

    def recheck(self) -> bool:
        return True


class Ctx:
    """Resolved kernel policy for one run."""

    def __init__(self, workdir: Workdir, spec_lock_record: dict, variant: str, run_id: str, session: str,
                 log_fn=None, script: str = ""):
        from ddalib.layout import load_config
        workdir_config = load_config(workdir)
        self.wd = workdir
        self.lock = spec_lock_record
        self.variant = variant
        self.run_id = run_id
        self.session = session
        self.aliases = sorted(spec_lock_record.get("aliases") or [])
        self.roots: dict[str, list[str]] = {}
        self.hosts: set[str] = set()
        for alias in self.aliases:
            alias_config = workdir_config["data_roots"].get(alias) or {}
            paths = []
            for raw_path in alias_config.get("paths") or []:
                canonical_root = canon(raw_path, str(workdir.root))
                if canonical_root:
                    paths.append(canonical_root)
            self.roots[alias] = paths
            self.hosts |= {h.lower() for h in alias_config.get("hosts") or []}
        snapshots_dir = canon(str(workdir.root / "derived" / "snapshots"))
        self.snapshots = snapshots_dir or ""
        self.analysis_dir = canon(str(workdir.analysis))
        self.audit_path = canon(str(workdir.analysis / "audit.log"))
        status_env = os.environ.get(STATUS_ENV)
        self.status_path = canon(status_env) if status_env else ""
        raw_root_paths = [p for ps in self.roots.values() for p in ps]
        self.allowed_dirs = sorted(set(raw_root_paths + [canon(str(workdir.root / "derived")),
                                                  canon(str(workdir.root / "outputs"))]))
        # Live-kernel boots never carry a snapshot overlay: redirection is
        # a verify-replay instrument, installed only via the IPC policy.
        self.overlay = {}
        self.script = canon(script, os.getcwd()) if script else ""
        self._log_fn = log_fn or self._chain_log
        self._local = threading.local()
        self._valid_at = 0.0
        self._valid = True
        self.recheck()

    # ---------- logging ----------

    def _chain_log(self, event_record: dict) -> None:
        from ddalib import ledger
        chain.append(ledger.audit_log(self.wd), event_record, spill_on_busy=True)

    def log(self, event: str, aliases: list[str], **extra) -> None:
        if getattr(self._local, "in_log", False):
            return
        self._local.in_log = True
        try:
            self._log_fn({"type": "audit", "kind": "audit", "event": event,
                          "aliases": sorted(set(aliases)), "variant": self.variant,
                          "run_id": self.run_id, "session": self.session, **extra})
        finally:
            self._local.in_log = False

    # ---------- classification ----------

    def aliases_of(self, path: str) -> list[str]:
        """Every alias whose roots contain the path (a path can sit under
        several aliases; logging only the first would blind exposure scans
        for the others)."""
        canonical_path = canon(path, os.getcwd())
        if not canonical_path:
            return []
        return sorted(a for a, paths in self.roots.items() if any(under(canonical_path, p) for p in paths))

    def alias_of(self, path: str) -> str | None:
        found = self.aliases_of(path)
        return found[0] if found else None

    def is_analysis(self, path: str) -> bool:
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.analysis_dir and (canonical_path == self.analysis_dir or under(canonical_path, self.analysis_dir)))

    def is_evidence_exempt(self, path: str) -> bool:
        """Nothing under `.analysis` is writable from inside the kernel:
        the status and event files live in the parent-owned IPC directory
        outside the workdir, so there is nothing to exempt."""
        return False

    def is_script(self, path: str) -> bool:
        """The entry script is the single `.analysis` path the kernel may
        open — read-only (the parent launches it by path)."""
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.script and canonical_path == self.script)

    def is_snapshot(self, path: str) -> bool:
        canonical_path = canon(path, os.getcwd())
        return bool(canonical_path and self.snapshots and (canonical_path == self.snapshots or under(canonical_path, self.snapshots)))

    def recheck(self) -> bool:
        now = time.monotonic()
        if now - self._valid_at > 5.0:
            try:
                state, _, _ = lockstate.quick_status(self.wd)
                self._valid = state == "valid"
            except Exception:
                self._valid = False
            self._valid_at = now
        return self._valid


def _is_write_mode(mode, flags) -> bool:
    if isinstance(mode, str):
        mode_lower = mode.lower()
        return any(c in mode_lower for c in ("w", "a", "+")) or "x" in mode_lower
    if isinstance(flags, int):
        return bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
    return False


def _iter_path_args(args) -> object:
    """Yield every argument that could be a path (str/bytes/PathLike).

    `os.*` audit events carry trailing dir-fd/mode ints after the path
    arguments; those are skipped here.
    """
    for arg in args or ():
        if isinstance(arg, (str, bytes, os.PathLike)):
            yield arg


def _decode_path(raw_path) -> str | None:
    if isinstance(raw_path, os.PathLike):
        try:
            raw_path = os.fspath(raw_path)
        except Exception:
            return None
    if isinstance(raw_path, bytes):
        try:
            raw_path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return raw_path if isinstance(raw_path, str) else None


# ---------- snapshot overlay (verify replays, SPEC §10.3) ----------

def overlay_target(ctx, target) -> str | None:
    """Snapshot path for a live path under the verify overlay, else None.

    The overlay maps live canon paths (files or directory prefixes) to
    their snapshot copies. Matching is longest-prefix-first so a file
    entry wins over its parent directory entry.
    """
    overlay_map = getattr(ctx, "overlay", None)
    if not overlay_map:
        return None
    raw_path = target if isinstance(target, str) else _decode_path(target)
    if not raw_path:
        return None
    if len(raw_path) > 1024:
        return None
    normalized_path = raw_path.strip().replace("\\\\", "/").replace("\\", "/")
    normalized_path = re.sub(r"(?i)^file://(/(?=[a-z]:/))?", "", normalized_path)
    from ddalib.layout import canonical_key
    try:
        canonical_path = canonical_key(normalized_path if os.path.isabs(normalized_path) else os.path.join(os.getcwd(), normalized_path))
    except (OSError, ValueError):
        return None
    if not canonical_path:
        return None
    for live_prefix in sorted(overlay_map, key=len, reverse=True):
        if canonical_path == live_prefix or under(canonical_path, live_prefix):
            return overlay_map[live_prefix] + canonical_path[len(live_prefix):]
    return None


def _redirect_value(ctx, value):
    """Rewrite one path-like argument through the overlay, preserving type."""
    snapshot_path = overlay_target(ctx, value) if isinstance(value, (str, bytes, os.PathLike)) else None
    if snapshot_path is None:
        return value, None
    if isinstance(value, os.PathLike):
        return type(value)(snapshot_path), str(value)
    if isinstance(value, bytes):
        return snapshot_path.encode("utf-8"), value.decode("utf-8", "replace")
    return snapshot_path, value


def _rewrite_paths(ctx, call_args, call_kwargs) -> tuple[tuple, dict, list]:
    """Rewrite path-like call arguments through the overlay.

    Returns (new_args, new_kwargs, redirected) where redirected is a list
    of (original, snapshot) pairs for the audit trail.
    """
    redirected: list = []
    rewritten_args = []
    for arg_value in call_args:
        rewritten_value, original_path = _redirect_value(ctx, arg_value)
        if original_path is not None:
            redirected.append((original_path, rewritten_value if isinstance(rewritten_value, str) else str(rewritten_value)))
        rewritten_args.append(rewritten_value)
    rewritten_kwargs = {}
    for key, kwarg_value in call_kwargs.items():
        if isinstance(kwarg_value, (list, tuple)):
            rewritten_items = []
            for item in kwarg_value:
                rewritten_value, original_path = _redirect_value(ctx, item)
                if original_path is not None:
                    redirected.append((original_path, rewritten_value if isinstance(rewritten_value, str) else str(rewritten_value)))
                rewritten_items.append(rewritten_value)
            rewritten_kwargs[key] = type(kwarg_value)(rewritten_items) if isinstance(kwarg_value, tuple) else rewritten_items
        else:
            rewritten_value, original_path = _redirect_value(ctx, kwarg_value)
            if original_path is not None:
                redirected.append((original_path, rewritten_value if isinstance(rewritten_value, str) else str(rewritten_value)))
            rewritten_kwargs[key] = rewritten_value
    return tuple(rewritten_args), rewritten_kwargs, redirected


def install_open_redirect(ctx) -> str:
    """Redirect read-mode stdlib opens/listings from live roots to the snapshot.

    Installed ONLY for verify replays (non-empty parent-owned overlay).
    Write-mode opens pass through untouched — the audit hook still refuses
    raw-root and snapshot writes exactly as on a live run.
    """
    if not getattr(ctx, "overlay", None):
        return "no overlay (live run)"
    import builtins as _bi
    import io as _io
    orig_open = _bi.open
    orig_io_open = _io.open
    orig_os_open = os.open
    orig_listdir = os.listdir
    orig_scandir = os.scandir

    def _resolve(path, write: bool):
        if write:
            return None
        snapshot_path = overlay_target(ctx, path)
        if snapshot_path is None:
            return None
        if not os.path.exists(snapshot_path):
            raise KernelRefusal(f"dda kernel: snapshot copy is missing for {str(path)[:200]!r}; "
                                f"re-run `dda profile` (§10.3)")
        ctx.log("open-overlay", ctx.aliases_of(path) if hasattr(ctx, "aliases_of") else [],
                path=str(path)[:300], redirected=snapshot_path[:300])
        return snapshot_path

    def guarded_open(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        snapshot_path = _resolve(path, _is_write_mode(mode, None))
        return orig_open(snapshot_path if snapshot_path is not None else path, *args, **kwargs)

    def guarded_io_open(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        snapshot_path = _resolve(path, _is_write_mode(mode, None))
        return orig_io_open(snapshot_path if snapshot_path is not None else path, *args, **kwargs)

    def guarded_os_open(path, flags, *args, **kwargs):
        snapshot_path = _resolve(path, _is_write_mode(None, flags))
        return orig_os_open(snapshot_path if snapshot_path is not None else path, flags, *args, **kwargs)

    def guarded_listdir(path=".", *args, **kwargs):
        snapshot_path = overlay_target(ctx, path)
        if snapshot_path is not None and os.path.isdir(snapshot_path):
            ctx.log("os-list-overlay", ctx.aliases_of(path) if hasattr(ctx, "aliases_of") else [],
                    path=str(path)[:300], redirected=snapshot_path[:300])
            return orig_listdir(snapshot_path, *args, **kwargs)
        return orig_listdir(path, *args, **kwargs)

    def guarded_scandir(path=".", *args, **kwargs):
        snapshot_path = overlay_target(ctx, path)
        if snapshot_path is not None and os.path.isdir(snapshot_path):
            ctx.log("os-list-overlay", ctx.aliases_of(path) if hasattr(ctx, "aliases_of") else [],
                    path=str(path)[:300], redirected=snapshot_path[:300])
            return orig_scandir(snapshot_path, *args, **kwargs)
        return orig_scandir(path, *args, **kwargs)

    _bi.open = guarded_open
    _io.open = guarded_io_open
    os.open = guarded_os_open
    os.listdir = guarded_listdir
    os.scandir = guarded_scandir
    return f"enforced ({len(ctx.overlay)} overlay entr{'y' if len(ctx.overlay) == 1 else 'ies'})"


# `os.*` audit events that mutate the filesystem or create links: every
# path argument is checked, because a raw root can sit on either side
# (`rename`/`replace` move a raw file away; a raw destination is a write).
_OS_MUTATE_EVENTS = frozenset({
    "os.remove", "os.unlink", "os.rmdir", "os.mkdir",
    "os.rename", "os.link", "os.symlink", "os.truncate",
})

# `os.*` audit events that only enumerate: logged on raw roots and
# snapshots (lock-gated like reads), refused under `.analysis`. `shutil`
# copies/moves/trees route through these `os.*` primitives and `open`,
# so they are covered transitively — there is no `shutil` audit event.
_OS_LIST_EVENTS = frozenset({"os.listdir", "os.scandir"})

# Spawning a subprocess would leave the containment boundary: the child
# would run without the audit hook, the wrappers, or the policy. The
# kernel is contained — spawns are refused, not merely logged — whenever
# containment is engaged (DDA_KERNEL_ACTIVE=1 in the install environment,
# which `dda run` sets for every real kernel). Gating matters because the
# hook is process-global and cannot be uninstalled: library/harness use
# of install_audit_hook in-process must not permanently contain the host.
_SPAWN_EVENTS = frozenset({
    "subprocess.Popen", "os.exec", "os.spawn", "os.posix_spawn",
    "os.fork", "os.system", "os.startfile",
})

# Set at install time from the environment (before any user code runs).
# Read dynamically by the hook so in-process test installs can disengage
# afterwards; user code cannot reach this module's globals (the bootstrap
# runs as __main__, and runpy replaces sys.modules['__main__'] with the
# user script before it executes — only gc/ctypes-level introspection
# could, which is outside the hook's bar like all native I/O).
_HOOK_STATE: dict = {"ctx": None, "installed": False, "contained": False}


def install_audit_hook(ctx: Ctx):
    """sys.addaudithook: log data-root opens and connects; refuse writes and strangers.

    Containment (no subprocesses, no `os`-level raw mutation, no
    `.analysis` enumeration) engages when DDA_KERNEL_ACTIVE=1 is present
    at install time — `dda run` sets it for every real kernel. The flag
    is captured here, before any user code runs, so user code cannot
    switch containment off by editing its own environment.

    Idempotent: a second call in one process re-points the single hook at
    the new Ctx instead of stacking a stale hook that would refuse — and
    shadow — the live one.
    """
    _HOOK_STATE["ctx"] = ctx
    if os.environ.get("DDA_KERNEL_ACTIVE") == "1":
        _HOOK_STATE["contained"] = True
    if _HOOK_STATE["installed"]:
        return {"audit_hook": "installed"}
    def hook(event, args):
        ctx = _HOOK_STATE["ctx"]
        if event == "open":
            path, mode = (list(args) + [None, None])[:2] if args else (None, None)
            flags = args[2] if len(args) > 2 else None
            if not isinstance(path, (str, bytes, os.PathLike)):
                return
            path_str = os.fspath(path)
            if isinstance(path_str, bytes):
                try:
                    path_str = path_str.decode("utf-8")
                except UnicodeDecodeError:
                    return
            is_write = _is_write_mode(mode, flags)
            if ctx.is_analysis(path_str):
                # Locked subprocess: user code may read only the entry
                # script (the parent launches it by path); every other
                # open under .analysis — reads and writes alike — is
                # refused. Evidence leaves the kernel through the IPC
                # event file, never through a direct chain append.
                if not is_write and hasattr(ctx, "is_script") and ctx.is_script(path_str):
                    return
                ctx.log("open-refused", [], path=path_str[:300], mode=str(mode)[:20],
                        reason="no .analysis access from inside the kernel (only the entry script, read-only)")
                raise KernelRefusal("dda kernel: .analysis is not accessible from inside the kernel "
                                    "(only the entry script, read-only)")
            aliases = ctx.aliases_of(path_str)
            is_snapshot = ctx.is_snapshot(path_str)
            if not aliases and not is_snapshot:
                return
            ctx.log("open", aliases,
                    path=path_str[:300], mode=str(mode)[:20], write=is_write,
                    snapshot=is_snapshot, refused=False)
            if not ctx.recheck():
                raise KernelRefusal(f"dda kernel: lock is not valid; data reads are refused ({aliases[0] if aliases else 'snapshot'})")
            if is_write and (is_snapshot or aliases and _is_raw_write(ctx, path_str)):
                ctx.log("open-refused", aliases,
                        path=path_str[:300], mode=str(mode)[:20], reason="write to raw root or snapshot")
                raise KernelRefusal(f"dda kernel: write access to raw data is refused ({aliases[0] if aliases else 'snapshot'}); "
                                    "write derived data to derived/ or outputs/")
        elif event == "socket.connect":
            remote_addr = args[1] if len(args) > 1 else None
            host = (remote_addr[0] if isinstance(remote_addr, (tuple, list)) and remote_addr else str(remote_addr)).lower()
            if host in ("127.0.0.1", "::1", "localhost"):
                return
            host_is_allowed = host in ctx.hosts
            ctx.log("socket-connect", [], host=host, refused=not host_is_allowed)
            if not host_is_allowed:
                raise KernelRefusal(f"dda kernel: network connect to {host!r} refused "
                                    f"(allowlist: {sorted(ctx.hosts) or 'none'})")
        elif event in _SPAWN_EVENTS and _HOOK_STATE["contained"]:
            try:
                detail = str(args[0])[:200] if args else event
            except Exception:
                detail = event
            ctx.log("spawn", [], detail=detail, refused=True)
            raise KernelRefusal(f"dda kernel: subprocess spawn ({event}) is refused "
                                f"(contained kernel: no child processes)")
        elif event in ("os.symlink", "os.link") and _HOOK_STATE["contained"]:
            # Links can alias raw data, snapshots, or .analysis/ under a benign
            # path; refuse link creation unconditionally inside the contained kernel.
            try:
                detail = ", ".join(str(a)[:150] for a in args[:2])[:300] if args else event
            except Exception:
                detail = event
            ctx.log("os-refused", [], path=detail, op=event,
                    reason="link creation is refused in the contained kernel")
            raise KernelRefusal(f"dda kernel: {event} is refused "
                                f"(contained kernel: no symlinks or hard links)")
        elif event in _OS_MUTATE_EVENTS and _HOOK_STATE["contained"]:
            # `os.remove/unlink/rmdir/mkdir/rename/replace/link/symlink/
            # truncate` bypass `open` entirely (as does everything built on
            # them: `pathlib` mutation, `shutil` move/copytree). Every path
            # argument is checked — a raw root on either side of a rename
            # is a mutation of raw data.
            for raw_path_arg in _iter_path_args(args):
                path_str = _decode_path(raw_path_arg)
                if path_str is None:
                    continue
                if ctx.is_analysis(path_str):
                    ctx.log("os-refused", [], path=path_str[:300], op=event,
                            reason="no .analysis mutation from inside the kernel")
                    raise KernelRefusal(f"dda kernel: {event} on .analysis is refused "
                                        f"(only the entry script, read-only)")
                aliases = ctx.aliases_of(path_str)
                is_snapshot = ctx.is_snapshot(path_str)
                if not aliases and not is_snapshot:
                    continue
                ctx.log("os-refused", aliases, path=path_str[:300], op=event,
                        snapshot=is_snapshot, reason="mutation of raw data or snapshot")
                raise KernelRefusal(f"dda kernel: {event} on a raw root or snapshot is refused "
                                    f"({aliases[0] if aliases else 'snapshot'}); "
                                    f"write derived data to derived/ or outputs/")
        elif event in _OS_LIST_EVENTS and _HOOK_STATE["contained"]:
            # `os.listdir`/`os.scandir` (and everything built on them)
            # enumerate without `open`: logged on raw roots like reads,
            # refused under `.analysis`.
            for raw_path_arg in _iter_path_args(args):
                path_str = _decode_path(raw_path_arg)
                if path_str is None:
                    continue
                if ctx.is_analysis(path_str):
                    ctx.log("os-refused", [], path=path_str[:300], op=event,
                            reason="no .analysis enumeration from inside the kernel")
                    raise KernelRefusal(f"dda kernel: {event} on .analysis is refused")
                aliases = ctx.aliases_of(path_str)
                is_snapshot = ctx.is_snapshot(path_str)
                if not aliases and not is_snapshot:
                    continue
                ctx.log("os-list", aliases, path=path_str[:300], snapshot=is_snapshot, refused=False)
                if not ctx.recheck():
                    raise KernelRefusal(f"dda kernel: lock is not valid; data reads are refused "
                                        f"({aliases[0] if aliases else 'snapshot'})")
    sys.addaudithook(hook)
    _HOOK_STATE["installed"] = True
    return {"audit_hook": "installed"}


def _is_raw_write(ctx: Ctx, path: str) -> bool:
    """Raw roots are immutable: any write-mode open under one is refused (snapshots handled by caller)."""
    return ctx.alias_of(path) is not None


# ---------- native lockdown + reader wrappers (§10.1b) ----------

_REMOTE_RE = re.compile(r"^(s3|gs|az|abfs|hdfs|https?)://([^/]+)", re.IGNORECASE)


def _refuse_remote(ctx: Ctx, target) -> str | None:
    target_str = str(target)
    remote_match = _REMOTE_RE.match(target_str)
    if not remote_match:
        return None
    host = remote_match.group(2).lower()
    if host in ctx.hosts:
        return None
    raise KernelRefusal(f"dda kernel: remote {target_str[:120]!r} refused (host {host!r} not on the allowlist)")


def _check_local(ctx: Ctx, target, *, write: bool, what: str):
    _refuse_remote(ctx, target)
    if ctx.is_analysis(str(target)):
        if not write and hasattr(ctx, "is_script") and ctx.is_script(str(target)):
            return
        ctx.log(f"{what}-refused", [], path=str(target)[:300],
                reason="no .analysis access from inside the kernel")
        raise KernelRefusal(f"dda kernel: {what} access to .analysis refused; "
                            "only the entry script (read-only), derived data to derived/ or outputs/")
    aliases = ctx.aliases_of(str(target))
    is_snapshot = ctx.is_snapshot(str(target))
    if not aliases and not is_snapshot:
        return
    ctx.log(f"{what}-{'write' if write else 'read'}", aliases,
            path=str(target)[:300], snapshot=is_snapshot)
    if not ctx.recheck():
        raise KernelRefusal(f"dda kernel: lock is not valid; data reads are refused ({aliases[0] if aliases else 'snapshot'})")
    if write and (is_snapshot or aliases):
        raise KernelRefusal(f"dda kernel: write to raw data refused ({aliases[0] if aliases else 'snapshot'}); "
                            "write derived data to derived/ or outputs/")


def wrap_duckdb(duckdb_module, ctx: Ctx) -> str:
    """Harden duckdb: allowed_directories + no extensions/external access, locked; log + refuse writes."""
    raw_paths = [p for ps in ctx.roots.values() for p in ps]
    orig_connect = duckdb_module.connect

    def configured(connection):
        allowed_dirs = list(ctx.allowed_dirs)
        if not ctx.recheck():
            allowed_dirs = [d for d in allowed_dirs if d not in raw_paths]
        # Order matters (§10.1b): allowed_directories FIRST — duckdb refuses
        # to change it once enable_external_access is false — then no
        # extensions, then no external access, then freeze everything.
        quoted_dirs = ", ".join("'" + d.replace("'", "''") + "'" for d in sorted(set(allowed_dirs)) if d)
        if quoted_dirs:
            connection.execute(f"SET allowed_directories = [{quoted_dirs}]")
        connection.execute("SET autoinstall_known_extensions = false")
        connection.execute("SET autoload_known_extensions = false")
        connection.execute("SET enable_external_access = false")
        connection.execute("SET lock_configuration = true")
        return connection

    def _guard_result(result):
        # execute/executemany/cursor always hand back a live connection, so
        # the result is always re-wrapped (an unguarded handle would let the
        # very next call bypass the scan). Data results (sql/query relations)
        # never pass through here.
        if isinstance(result, GuardedCon):
            return result
        return GuardedCon(result)

    def scan_sql(sql: str) -> str:
        rewritten_sql = sql
        for literal_match in reversed(list(re.finditer(r"'((?:[^'\\]|\\.|'')+)'", sql))):
            sql_literal = literal_match.group(1)
            if "/" in sql_literal or "\\" in sql_literal or sql_literal.lower().endswith((".csv", ".parquet", ".json", ".db", ".duckdb")):
                aliases = ctx.aliases_of(sql_literal)
                if aliases or ctx.is_snapshot(sql_literal):
                    ctx.log("duckdb-read", aliases, statement=sql[:300])
                snapshot_path = overlay_target(ctx, sql_literal)
                if snapshot_path is not None:
                    ctx.log("duckdb-overlay", ctx.aliases_of(sql_literal), statement=sql_literal[:300],
                            redirected=snapshot_path[:300])
                    rewritten_sql = rewritten_sql[:literal_match.start(1)] + snapshot_path.replace("'", "''") + rewritten_sql[literal_match.end(1):]
        upper_sql = sql.upper()
        if re.search(r"\b(COPY\s+.*\s+TO|EXPORT\s+DATABASE|ATTACH)\b", upper_sql):
            for target_match in re.finditer(r"TO\s+'((?:[^'\\]|\\.|'')+)'", sql, re.IGNORECASE):
                write_target = target_match.group(1)
                if ctx.aliases_of(write_target) or ctx.is_snapshot(write_target):
                    raise KernelRefusal("dda kernel: COPY TO / EXPORT / ATTACH onto a raw root or snapshot "
                                        "is refused (duckdb cannot make one directory read-only)")
            if re.search(r"\bATTACH\s+'", upper_sql):
                for target_match in re.finditer(r"ATTACH\s+'((?:[^'\\]|\\.|'')+)'", sql, re.IGNORECASE):
                    write_target = target_match.group(1)
                    if ctx.aliases_of(write_target) or ctx.is_snapshot(write_target):
                        raise KernelRefusal("dda kernel: ATTACH of a raw-root or snapshot file is refused")
        return rewritten_sql

    class GuardedCon:
        """A duckdb connection whose every query entry point is scanned.

        `execute` returns the live connection, so the result is re-wrapped:
        an unguarded handle would let the very next `.execute` bypass the
        scan. Same for `cursor`; `sql`/`query` results are data, but their
        SQL argument is still scanned.
        """
        def __init__(self, inner):
            self._inner = inner

        def execute(self, sql, *args, **kwargs):
            if isinstance(sql, str):
                sql = scan_sql(sql)
            return _guard_result(self._inner.execute(sql, *args, **kwargs))

        def executemany(self, sql, *args, **kwargs):
            if isinstance(sql, str):
                sql = scan_sql(sql)
            return _guard_result(self._inner.executemany(sql, *args, **kwargs))

        def sql(self, sql, *args, **kwargs):
            if isinstance(sql, str):
                sql = scan_sql(sql)
            return self._inner.sql(sql, *args, **kwargs)

        def query(self, sql, *args, **kwargs):
            if isinstance(sql, str):
                sql = scan_sql(sql)
            return self._inner.query(sql, *args, **kwargs)

        def cursor(self, *args, **kwargs):
            # The cursor inherits the parent connection's locked-down
            # settings; only the query surface needs guarding.
            return _guard_result(self._inner.cursor(*args, **kwargs))

        def __getattr__(self, name):
            return getattr(self._inner, name)

    def connect(*args, **kwargs):
        return GuardedCon(configured(orig_connect(*args, **kwargs)))

    default_box: dict = {}

    def default_connection():
        if "con" not in default_box:
            default_box["con"] = GuardedCon(configured(orig_connect()))
        return default_box["con"]

    def sql(sql, *args, **kwargs):
        return default_connection().execute(sql, *args, **kwargs)

    duckdb_module.connect = connect
    duckdb_module.default_connection = default_connection
    for name in ("sql", "query"):
        if hasattr(duckdb_module, name):
            setattr(duckdb_module, name, sql)
    for name in ("read_csv", "read_parquet", "read_json", "read_csv_auto", "from_csv_auto", "from_parquet"):
        if hasattr(duckdb_module, name):
            orig_reader_fn = getattr(duckdb_module, name)
            def _mk_reader(orig_reader):
                def reader(*args, **kwargs):
                    rewritten_args, rewritten_kwargs, redirected = _rewrite_paths(ctx, args, kwargs)
                    for original_path, snapshot_path in redirected:
                        ctx.log("duckdb-overlay", ctx.aliases_of(original_path), statement=str(original_path)[:300],
                                redirected=str(snapshot_path)[:300])
                    source_path = rewritten_kwargs.get("path") or rewritten_kwargs.get("file") or (rewritten_args[0] if rewritten_args else None)
                    if source_path is not None:
                        _check_local(ctx, source_path, write=False, what="duckdb")
                    return orig_reader(*rewritten_args, **rewritten_kwargs)
                return reader
            setattr(duckdb_module, name, _mk_reader(orig_reader_fn))
    return "enforced"


def _path_candidates(call_args, call_kwargs) -> list:
    """Every argument that could be a path: all positionals, the known
    path keywords, and any other str/PathLike keyword (one list level
    flattened). Writers often take the destination SECOND
    (e.g. `pyarrow.parquet.write_table(table, where)`), so checking only
    the first argument would let a raw-root write sail through."""
    raw_candidates: list = list(call_args)
    for key in ("source", "file", "path", "uri", "where", "base_dir", "output",
                "output_file", "sink"):
        if key in call_kwargs and call_kwargs[key] is not None:
            raw_candidates.append(call_kwargs[key])
    for key, val in call_kwargs.items():
        if val is not None and val not in raw_candidates:
            raw_candidates.append(val)
    flattened_candidates: list = []
    for candidate in raw_candidates:
        if isinstance(candidate, (list, tuple)):
            flattened_candidates.extend(candidate)
        else:
            flattened_candidates.append(candidate)
    return [candidate for candidate in flattened_candidates if isinstance(candidate, (str, os.PathLike))]


def _wrap_first_arg(library_module, names: tuple, ctx: Ctx, what: str):
    wrapped = 0
    for name in names:
        parent_attr, _, attr = name.rpartition(".")
        target = library_module
        if parent_attr:
            target = getattr(library_module, parent_attr, None)
            if target is None:
                continue
        orig_reader = getattr(target, attr, None)
        if not callable(orig_reader):
            continue

        def _mk(orig_fn):
            def fn(*args, **kwargs):
                rewritten_args, rewritten_kwargs, redirected = _rewrite_paths(ctx, args, kwargs)
                for original_path, snapshot_path in redirected:
                    ctx.log(f"{what}-overlay", ctx.aliases_of(original_path), path=str(original_path)[:300],
                            redirected=str(snapshot_path)[:300])
                for source_path in _path_candidates(rewritten_args, rewritten_kwargs):
                    _check_local(ctx, source_path, write=False, what=what)
                return orig_fn(*rewritten_args, **rewritten_kwargs)
            return fn

        setattr(target, attr, _mk(orig_reader))
        wrapped += 1
    return wrapped


def _wrap_writer(library_module, names: tuple, ctx: Ctx, what: str):
    wrapped = 0
    for name in names:
        parent_attr, _, attr = name.rpartition(".")
        target = library_module
        if parent_attr:
            target = getattr(library_module, parent_attr, None)
            if target is None:
                continue
        orig_writer = getattr(target, attr, None)
        if not callable(orig_writer):
            continue

        def _mk(orig_fn):
            def fn(*args, **kwargs):
                for dest_path in _path_candidates(args, kwargs):
                    _check_local(ctx, dest_path, write=True, what=what)
                return orig_fn(*args, **kwargs)
            return fn

        setattr(target, attr, _mk(orig_writer))
        wrapped += 1
    return wrapped


def wrap_polars(polars_module, ctx: Ctx) -> str:
    wrapped_count = _wrap_first_arg(polars_module, ("read_csv", "read_parquet", "read_ipc", "read_json", "read_ndjson",
                              "read_avro", "read_excel", "read_ods", "scan_csv", "scan_parquet",
                              "scan_ipc", "scan_ndjson"), ctx, "polars")
    wrapped_count += _wrap_writer(polars_module, ("DataFrame.write_csv", "DataFrame.write_parquet", "DataFrame.write_ipc",
                            "DataFrame.write_json", "DataFrame.write_avro", "DataFrame.write_excel",
                            "LazyFrame.sink_csv", "LazyFrame.sink_parquet", "LazyFrame.sink_ipc",
                            "LazyFrame.sink_ndjson"), ctx, "polars")
    if wrapped_count == 0:
        return "detect-only (no entry points wrapped)"
    return f"enforced ({wrapped_count} entry points)"


def wrap_pyarrow(pyarrow_module, ctx: Ctx) -> str:
    wrapped_count = 0
    try:
        from pyarrow import parquet as _pq  # noqa: F401
        wrapped_count += _wrap_first_arg(pyarrow_module, ("parquet.read_table", "parquet.ParquetFile", "parquet.read_metadata"), ctx, "pyarrow")
        wrapped_count += _wrap_writer(pyarrow_module, ("parquet.write_table", "parquet.write_to_dataset",
                                 "parquet.ParquetWriter"), ctx, "pyarrow")
    except Exception:
        pass
    wrapped_count += _wrap_first_arg(pyarrow_module, ("dataset.dataset", "csv.read_csv", "csv.open_csv", "feather.read_table",
                              "feather.read_feather"), ctx, "pyarrow")
    wrapped_count += _wrap_writer(pyarrow_module, ("dataset.write_dataset", "csv.write_csv", "feather.write_feather",
                           "ipc.new_file"), ctx, "pyarrow")
    wrapped_count += _wrap_pyarrow_fs(pyarrow_module, ctx)
    if wrapped_count == 0:
        return "detect-only (no entry points wrapped)"
    return f"enforced ({wrapped_count} entry points)"


def _wrap_pyarrow_fs(pyarrow_module, ctx: Ctx) -> int:
    """Wrap the `pyarrow.fs` remote filesystem constructors (§10.1b).

    `FileSystem.from_uri` carries the full URI, so its host is checked
    exactly like any other remote target. The bare remote constructors
    (`S3FileSystem()`, `GcsFileSystem()`, ...) take no uniform host
    argument, so they are logged as detect-only: the kernel audit hook
    cannot see native sockets, and reads through them appear only here.
    """
    try:
        fs = pyarrow_module.fs
    except AttributeError:
        try:
            from pyarrow import fs as fs  # noqa: F401
        except Exception:
            return 0
    wrapped = 0
    from_uri = getattr(fs, "FileSystem", None)
    from_uri = getattr(from_uri, "from_uri", None) if from_uri is not None else None
    if callable(from_uri):
        orig_from_uri = from_uri

        def guarded_from_uri(uri, *args, **kwargs):
            _refuse_remote(ctx, uri)
            ctx.log("pyarrow-read", [], path=str(uri)[:300])
            return orig_from_uri(uri, *args, **kwargs)

        fs.FileSystem.from_uri = staticmethod(guarded_from_uri)
        wrapped += 1
    for cls_name in ("S3FileSystem", "GcsFileSystem", "HadoopFileSystem", "HdfsFileSystem",
                     "HttpFileSystem", "AzureBlobFileSystem"):
        cls = getattr(fs, cls_name, None)
        if cls is None:
            continue
        orig_init = cls.__init__

        def _mk_init(orig_constructor, name=cls_name):
            def __init__(self, *args, **kwargs):
                ctx.log("pyarrow-fs", [], filesystem=name,
                        note="remote filesystem constructor (detect-only: native I/O)")
                orig_constructor(self, *args, **kwargs)
            return __init__

        try:
            cls.__init__ = _mk_init(orig_init)
            wrapped += 1
        except (TypeError, AttributeError):
            continue
    return wrapped


def _wrap_library(library_name: str, wrapper, ctx) -> str:
    """Wrap one library; a wrap that fails degrades, it never escapes.

    A failed wrap and an absent package are the same audit gap to the
    reader, so both record `detect-only` with the reason kept: an
    unlogged native path must read as a gap, never as an error line
    nobody classifies (§10.1b).
    """
    try:
        library_module = __import__(library_name)
    except ImportError:
        return "detect-only (not installed)"
    try:
        return wrapper(library_module, ctx)
    except Exception as exc:
        return f"detect-only (wrap failed: {exc})"


class _CheckCtx:
    """Just enough Ctx to dry-run the wrappers with no workdir (§10.1a check).

    `apply_wrappers` reads these attributes only from closures that fire on a
    real read; the wrap step itself just patches module attributes, so a wrap
    that raises here raises in a real kernel too — which is exactly the
    `detect-only (wrap failed: ...)` state `dda doctor` reports.
    """

    roots: dict = {}
    aliases: list = []
    allowed_dirs: list = []
    snapshots = ""
    overlay: dict = {}

    def recheck(self) -> bool:
        return False

    def log(self, *a, **k) -> None:
        pass

    def aliases_of(self, path) -> list:
        return []

    def is_snapshot(self, path) -> bool:
        return False


def apply_wrappers(ctx: Ctx) -> dict[str, str]:
    """Wrap every installed native data library; unwrappable ones are detect-only (§10.1b)."""
    wrapper_status = {lib: _wrap_library(lib, wrapper, ctx)
           for lib, wrapper in (("duckdb", wrap_duckdb), ("polars", wrap_polars),
                                ("pyarrow", wrap_pyarrow))}
    try:
        import pandas  # noqa: F401
        wrapper_status["pandas"] = "via-audit-hook + pyarrow wrappers (pandas readers route through python open or pyarrow)"
    except ImportError:
        wrapper_status["pandas"] = "detect-only (not installed)"
    return wrapper_status


# ---------- display formatter (§10.2) ----------

def install_display_limit(ctx: Ctx, max_rows: int = 20) -> str:
    try:
        from IPython import get_ipython
        ipython_shell = get_ipython()
        if ipython_shell is None:
            return "no active IPython shell (plain script run)"
    except ImportError:
        return "IPython not installed (plain script run)"
    try:
        from ddalib.layout import load_config as _lc
        pii_columns = set()
        for alias_config in (_lc(ctx.wd)["data_roots"] or {}).values():
            pii_columns |= set(alias_config.get("pii_columns") or [])
    except Exception:
        pii_columns = set()

    def masker(obj, _p, _b):
        try:
            import pandas as _pd
            if isinstance(obj, _pd.DataFrame):
                masked_cols = [col for col in obj.columns if str(col) in pii_columns]
                preview_df = obj.head(max_rows)
                if masked_cols:
                    preview_df = preview_df.copy()
                    for col in masked_cols:
                        preview_df[col] = "<masked>"
                return f"<dda: first {min(len(obj), max_rows)} of {len(obj)} rows>\n" + preview_df.to_string()
        except ImportError:
            pass
        return None

    try:
        ipython_shell.display_formatter.formatters["text/plain"].for_type_by_name("pandas.core.frame", "DataFrame", masker)
        return f"row cap {max_rows}, {len(pii_columns)} PII column(s) masked"
    except Exception as exc:
        return f"formatter install failed: {exc}"


# ---------- startup ----------

def write_status(payload: dict) -> None:
    status_path = os.environ.get(IPC_STATUS_ENV) or os.environ.get(STATUS_ENV)
    if not status_path:
        return
    temp_path = status_path + f".{os.getpid()}.tmp"
    with open(temp_path, "w", encoding="utf-8") as status_file:
        json.dump(payload, status_file, sort_keys=True)
        status_file.write("\n")
    os.replace(temp_path, status_path)


def boot_ipc() -> tuple[PolicyCtx, dict]:
    """Boot the locked subprocess from the parent's frozen policy file.

    No Workdir, no lock, no ledger reads: everything the kernel needs is
    in the policy snapshot. Refuses to run user code when the policy
    file is absent or unreadable."""
    from ddalib import kernel as _k
    policy_path = os.environ.get(POLICY_ENV) or ""
    try:
        with open(policy_path, encoding="utf-8") as policy_file:
            policy = json.load(policy_file)
    except (OSError, ValueError, TypeError):
        raise SystemExit("dda kernel: no policy snapshot from the parent; refusing to run")
    if not isinstance(policy, dict) or not policy.get("run_id"):
        raise SystemExit("dda kernel: policy snapshot is invalid; refusing to run")
    # Baseline stubs (tests/harness) arrive ONLY here, in the
    # parent-written policy — never from the child environment, which the
    # parent strips (a user-controlled stub dir must not shadow the stack).
    baseline_dir = policy.get("baseline_dir") or ""
    if baseline_dir:
        if not isinstance(baseline_dir, str) or not os.path.isdir(baseline_dir):
            raise SystemExit("dda kernel: policy baseline_dir is invalid; refusing to run")
        sys.path.insert(0, baseline_dir)
    ctx = PolicyCtx(policy)
    status: dict = {"python": sys.version.split()[0], "ok": True, "ipc": True,
                    "run_id": policy.get("run_id")}
    status.update(install_audit_hook(ctx))
    versions, missing = _k.baseline_versions()
    status["baseline"] = versions
    if missing:
        status["ok"] = False
        status["missing_baseline"] = missing
    status["wrappers"] = apply_wrappers(ctx)
    status["snapshot_overlay"] = install_open_redirect(ctx)
    status["network_policy"] = _k.network_policy_for(status.get("wrappers"))
    seed = int(policy.get("seed") or 0)
    try:
        import random as _r
        _r.seed(seed)
    except Exception:
        pass
    try:
        import numpy as _np
        _np.random.seed(seed % 4294967296)
    except Exception:
        pass
    status["seed"] = seed
    status["display"] = install_display_limit(ctx)
    kernel_config_text = policy.get("kernel_yaml")
    status["environment_hash"] = _k.environment_hash(
        versions, kernel_config_text.encode("utf-8") if isinstance(kernel_config_text, str) else None)
    write_status(status)
    return ctx, status


def boot() -> tuple[Ctx, dict]:
    """Validate the lock, install the audit hook, wrap natives, seed. Returns (ctx, status)."""
    from ddalib import kernel as _k
    from ddalib.layout import load_config as _lc
    root = os.environ.get("DDA_WORKDIR") or os.getcwd()
    workdir = Workdir.at(root, os.environ.get("DDA_MILESTONE") or None)
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        raise SystemExit("dda kernel: no lock; run `dda lock` first")
    if spec_lock_record.get("lock_hash") != os.environ.get("DDA_LOCK_HASH"):
        raise SystemExit("dda kernel: lock changed since launch; refusing to run")
    ctx = Ctx(workdir, spec_lock_record, os.environ.get("DDA_VARIANT", ""), os.environ.get("DDA_RUN_ID", ""),
              os.environ.get("DDA_SESSION", ""))
    status: dict = {"python": sys.version.split()[0], "ok": True}
    status.update(install_audit_hook(ctx))
    versions, missing = _k.baseline_versions()
    status["baseline"] = versions
    if missing:
        status["ok"] = False
        status["missing_baseline"] = missing
    status["wrappers"] = apply_wrappers(ctx)
    status["snapshot_overlay"] = install_open_redirect(ctx)
    status["network_policy"] = _k.network_policy_for(status.get("wrappers"))
    seed = int(os.environ.get("DDA_SEED") or 0)
    try:
        import random as _r
        _r.seed(seed)
    except Exception:
        pass
    try:
        import numpy as _np
        _np.random.seed(seed % 4294967296)
    except Exception:
        pass
    status["seed"] = seed
    status["display"] = install_display_limit(ctx)
    try:
        kernel_config_bytes = (workdir.analysis / "kernel.yaml").read_bytes()
    except OSError:
        kernel_config_bytes = None
    status["environment_hash"] = _k.environment_hash(versions, kernel_config_bytes)
    write_status(status)
    return ctx, status


def main(argv: list[str]) -> int:
    # `-I` ignores PYTHONUTF8, so pin stdio to UTF-8 here: the parent reads
    # the tails as UTF-8 and the status JSON must be exact bytes.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except Exception:
            pass
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check-baseline"]:
        # Parent-owned baseline preflight: `dda run` executes this in an
        # isolated interpreter with the exact child env BEFORE spawning the
        # real kernel, so the parent — not the child's status file — owns
        # the baseline verdict in the kernel record. Optional argv[1] is a
        # parent-supplied stub dir ("-" or absent = none); unlike the old
        # DDA_BASELINE_DIR channel this arrives on argv, which user code
        # cannot control.
        stub_dir = argv[1] if len(argv) > 1 else ""
        if stub_dir and stub_dir != "-":
            if not os.path.isdir(stub_dir):
                print(json.dumps({"ok": False, "error": f"stub dir is missing: {stub_dir}"}))
                return 7
            sys.path.insert(0, stub_dir)
        from ddalib import kernel as _k
        versions, missing = _k.baseline_versions()
        # Wrap state rides along so `dda doctor` sees it before a run, not
        # only in the kernel record after one. Skipped when the stack is
        # incomplete: a missing package is the finding, not its wrappers.
        wrappers = {} if missing else apply_wrappers(cast("Ctx", _CheckCtx()))
        print(json.dumps({"ok": not missing, "versions": versions, "missing": missing,
                          "wrappers": wrappers}))
        return 0 if not missing else 7
    if not argv:
        print("usage: python -I -P <scripts>/ddalib/kernel_bootstrap.py <script> [args...]", file=sys.stderr)
        return 2
    if os.environ.get(POLICY_ENV):
        ctx, status = boot_ipc()
    else:
        ctx, status = boot()
    if not status.get("ok"):
        print(f"dda kernel does not start: missing baseline packages: "
              f"{', '.join(status.get('missing_baseline') or [])} (§10.1a)", file=sys.stderr)
        return 7
    script_path = os.path.abspath(argv[0])
    sys.argv = [script_path, *argv[1:]]
    # NOTE: the script's directory is deliberately NOT added to sys.path.
    # The locked subprocess is a single entry script: any other file under
    # .analysis is unreadable through the open hook, so a sibling import
    # could never succeed — and inserting the dir would make the import
    # system's own sys.path scans (os.listdir per path entry) trip the
    # .analysis enumeration refusal for every script that imports anything.
    ctx.log("kernel-start", ctx.aliases, script=script_path, via_ipc=True)
    try:
        runpy.run_path(script_path, run_name="__main__")
    finally:
        ctx.log("kernel-stop", ctx.aliases, script=script_path, via_ipc=True)
    return 0


# ---------- self-test (no workdir needed) ----------

def self_test() -> int:
    """Exercise the audit hook + wrappers against synthetic roots and stub modules."""
    import tempfile
    # Self-test runs in its own process: engage containment exactly like a
    # real kernel (`dda run` sets this for every child).
    os.environ["DDA_KERNEL_ACTIVE"] = "1"
    checks: dict[str, object] = {}
    temp_dir = Path(tempfile.mkdtemp(prefix="dda-kernel-test-"))
    raw_dir = temp_dir / "raw"
    raw_dir.mkdir()
    (raw_dir / "orders.csv").write_text("id,amount\n1,10\n", encoding="utf-8")
    analysis_path = temp_dir / ".analysis"
    analysis_path.mkdir()
    (analysis_path / "ledger.md").write_text("# ledger\n", encoding="utf-8")
    audit_log_path = analysis_path / "audit.log"
    audit_log_path.write_text("", encoding="utf-8")
    (analysis_path / "variants").mkdir(exist_ok=True)
    (analysis_path / "variants" / "v1.py").write_text("x = 1\n", encoding="utf-8")
    status_file_path = analysis_path / ".kernel-test.json"
    events: list[dict] = []

    class FakeCtx:
        variant, run_id, session = "v1", "r1", "test"
        roots = {"sales": [canon(str(raw_dir))], "sales2": [canon(str(raw_dir))]}
        hosts = {"db.example.internal"}
        snapshots = canon(str(temp_dir / "snaps"))
        allowed_dirs = [canon(str(raw_dir))]
        analysis_dir = canon(str(analysis_path))
        script = canon(str(analysis_path / "variants" / "v1.py"))

        def __init__(self):
            self._valid = True

        def aliases_of(self, path):
            canonical_path = canon(path, os.getcwd())
            if canonical_path and under(canonical_path, canon(str(raw_dir))):
                return ["sales", "sales2"]
            return []

        def alias_of(self, path):
            found = self.aliases_of(path)
            return found[0] if found else None

        def is_analysis(self, path):
            canonical_path = canon(path, os.getcwd())
            return bool(canonical_path and (canonical_path == self.analysis_dir or under(canonical_path, self.analysis_dir)))

        def is_script(self, path):
            canonical_path = canon(path, os.getcwd())
            return bool(canonical_path and self.script and canonical_path == self.script)

        def is_evidence_exempt(self, path):
            return False

        def is_snapshot(self, path):
            canonical_path = canon(path, os.getcwd())
            return bool(canonical_path and self.snapshots and (canonical_path == self.snapshots or under(canonical_path, self.snapshots)))

        def recheck(self):
            return self._valid

        def log(self, event, aliases, **extra):
            events.append({"event": event, "aliases": aliases, **extra})

    ctx = FakeCtx()
    install_audit_hook(ctx)

    def tried(fn) -> tuple[bool, str]:
        try:
            fn()
            return True, ""
        except KernelRefusal as exc:
            return False, str(exc)[:100]
        except Exception as exc:
            return True, f"OTHER-ERROR {type(exc).__name__}: {exc}"[:100]

    operation_allowed, _ = tried(lambda: open(raw_dir / "orders.csv", newline=""))
    checks["read-logged"] = operation_allowed and any(e["event"] == "open" and not e.get("write") for e in events)
    operation_allowed, _ = tried(lambda: open(raw_dir / "orders.csv", "a"))
    checks["write-refused"] = (not operation_allowed) and any(e["event"] == "open-refused" for e in events)
    # Every alias covering a path is logged, not just the first.
    logged = [e for e in events if e["event"] == "open" and not e.get("write")]
    checks["all-aliases-logged"] = bool(logged) and logged[-1]["aliases"] == ["sales", "sales2"]
    # Runtime-built path (string concatenation, the §0.1 limit for string-match hooks).
    constructed_path = str(raw_dir) + "/" + "orders" + ".csv"
    operation_allowed, _ = tried(lambda: open(constructed_path, "a"))
    checks["constructed-path-refused"] = not operation_allowed
    outside_path = temp_dir / "elsewhere.txt"
    operation_allowed, _ = tried(lambda: open(outside_path, "w"))
    checks["outside-raw-allowed"] = operation_allowed
    # Locked subprocess: user code may read only the entry script;
    # every other open under .analysis — reads and writes alike — is
    # refused (status and audit traffic leave via the IPC directory
    # outside the workdir).
    operation_allowed, _ = tried(lambda: open(analysis_path / "ledger.md").read())
    checks["evidence-read-refused"] = (not operation_allowed) and any(
        e["event"] == "open-refused" and "analysis" in str(e.get("reason", "")) for e in events)
    entry_script_path = analysis_path / "variants" / "v1.py"
    operation_allowed, _ = tried(lambda: open(entry_script_path).read())
    checks["script-read-allowed"] = operation_allowed
    operation_allowed, _ = tried(lambda: open(entry_script_path, "w"))
    checks["script-write-refused"] = (not operation_allowed) and any(
        e["event"] == "open-refused" and "analysis" in str(e.get("reason", "")) for e in events)
    operation_allowed, _ = tried(lambda: open(analysis_path / "ledger.md", "a"))
    checks["evidence-write-refused"] = (not operation_allowed) and any(
        e["event"] == "open-refused" and "analysis" in str(e.get("reason", "")) for e in events)
    operation_allowed, _ = tried(lambda: open(audit_log_path, "a"))
    checks["audit-append-refused"] = (not operation_allowed) and any(
        e["event"] == "open-refused" and "analysis" in str(e.get("reason", "")) for e in events)
    operation_allowed, _ = tried(lambda: open(status_file_path, "w"))
    checks["status-write-refused"] = (not operation_allowed) and any(
        e["event"] == "open-refused" and "analysis" in str(e.get("reason", "")) for e in events)
    import socket as _sock
    operation_allowed, _ = tried(lambda: _sock.socket().connect(("169.254.169.254", 80)))
    checks["strange-host-refused"] = not operation_allowed
    logged_hosts = [e for e in events if e["event"] == "socket-connect"]
    checks["connect-logged"] = bool(logged_hosts)
    # `os`-level mutation bypasses `open` entirely and must be refused on
    # raw roots, snapshots and .analysis — on EITHER side of a rename
    # (moving a raw file away mutates raw data; a raw destination is a
    # write). `shutil`/`pathlib` mutation routes through these same
    # primitives, so it is covered transitively.
    import shutil as _shutil
    raw_file_path = raw_dir / "orders.csv"
    operation_allowed, _ = tried(lambda: os.remove(raw_file_path))
    checks["os-remove-raw-refused"] = (not operation_allowed) and any(
        e["event"] == "os-refused" for e in events)
    operation_allowed, _ = tried(lambda: os.rename(raw_file_path, temp_dir / "moved.csv"))
    checks["os-rename-away-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.rename(temp_dir / "elsewhere.txt", raw_dir / "planted.csv"))
    checks["os-rename-into-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.replace(raw_file_path, temp_dir / "moved2.csv"))
    checks["os-replace-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.mkdir(raw_dir / "newdir"))
    checks["os-mkdir-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.rmdir(raw_dir))
    checks["os-rmdir-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.truncate(str(raw_file_path), 1))
    checks["os-truncate-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.link(str(raw_file_path), str(temp_dir / "hardlink.csv")))
    checks["os-link-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.symlink(str(raw_file_path), str(temp_dir / "link.csv")))
    checks["os-symlink-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: _shutil.copy(str(raw_file_path), str(raw_dir / "copy.csv")))
    checks["shutil-copy-onto-raw-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.remove(analysis_path / "ledger.md"))
    checks["os-remove-analysis-refused"] = not operation_allowed
    operation_allowed, _ = tried(lambda: os.rename(str(outside_path), str(analysis_path / "planted.txt")))
    checks["os-rename-into-analysis-refused"] = not operation_allowed
    # Enumeration without `open`: logged on raw roots (lock-gated like
    # reads), refused under .analysis, silent elsewhere.
    operation_allowed, _ = tried(lambda: os.listdir(raw_dir))
    checks["os-listdir-raw-logged"] = operation_allowed and any(
        e["event"] == "os-list" and "sales" in e.get("aliases", []) for e in events)
    operation_allowed, _ = tried(lambda: os.scandir(raw_dir))
    checks["os-scandir-raw-logged"] = operation_allowed and any(e["event"] == "os-list" for e in events)
    operation_allowed, _ = tried(lambda: os.listdir(analysis_path))
    checks["os-listdir-analysis-refused"] = not operation_allowed
    ctx._valid = False
    operation_allowed, _ = tried(lambda: os.listdir(raw_dir))
    checks["os-listdir-raw-invalid-lock-refused"] = not operation_allowed
    ctx._valid = True
    events_before = len(events)
    operation_allowed, _ = tried(lambda: os.listdir(temp_dir))
    checks["os-listdir-outside-allowed"] = operation_allowed and not any(
        e["event"] in ("os-list", "os-refused") for e in events[events_before:])
    # Spawn containment: the kernel has no child processes — a subprocess
    # would run without the hook, the wrappers, or the policy. Refused,
    # not merely logged.
    import subprocess as _sp
    operation_allowed, _ = tried(lambda: _sp.Popen([sys.executable, "-c", "pass"]))
    checks["spawn-popen-refused"] = (not operation_allowed) and any(
        e["event"] == "spawn" and e.get("refused") for e in events)
    operation_allowed, _ = tried(lambda: os.system("exit 0"))
    checks["spawn-system-refused"] = not operation_allowed

    # Wrapper unit checks against stub modules (no real duckdb/polars needed).
    class StubCon:
        def __init__(self):
            self.sets = []

        def execute(self, sql, *args, **kwargs):
            self.sets.append(sql)
            return self

        def executemany(self, sql, *args, **kwargs):
            self.sets.append(sql)
            return self

        def cursor(self, *args, **kwargs):
            return StubCon()

    made = {}

    class StubDuck:
        def connect(self, *args, **kwargs):
            made["con"] = StubCon()
            return made["con"]

    stub_duckdb = StubDuck()
    wrap_duckdb(stub_duckdb, ctx)
    guarded_con = stub_duckdb.connect()
    guarded_con.execute("SELECT * FROM 'x.csv'")
    executed_sql = " ".join(made["con"].sets).lower()
    required_settings = ("allowed_directories", "autoinstall_known_extensions", "autoload_known_extensions",
              "enable_external_access", "lock_configuration")
    checks["duckdb-lockdown-sets"] = all(s in executed_sql for s in required_settings)
    # Spec order: allowed_directories first (duckdb rejects changing it
    # after enable_external_access=false), lock last so it freezes all.
    checks["duckdb-set-order"] = (
        executed_sql.index("allowed_directories") < executed_sql.index("enable_external_access")
        < executed_sql.index("lock_configuration"))
    operation_allowed, _ = tried(lambda: guarded_con.execute("COPY (SELECT 1) TO '" + str(raw_dir / "out.csv") + "'"))
    checks["duckdb-copy-to-raw-refused"] = not operation_allowed
    # Every query surface is scanned: the connection execute() returns, the
    # cursor, executemany, and the module-level sql/query shims.
    operation_allowed, _ = tried(lambda: guarded_con.execute("SELECT 1").execute(
        "COPY (SELECT 1) TO '" + str(raw_dir / "out2.csv") + "'"))
    checks["duckdb-chained-execute-scanned"] = not operation_allowed
    operation_allowed, _ = tried(lambda: guarded_con.cursor().execute(
        "COPY (SELECT 1) TO '" + str(raw_dir / "out3.csv") + "'"))
    checks["duckdb-cursor-scanned"] = not operation_allowed
    operation_allowed, _ = tried(lambda: guarded_con.executemany("COPY (SELECT 1) TO '" + str(raw_dir / "out4.csv") + "'", []))
    checks["duckdb-executemany-scanned"] = not operation_allowed

    class StubPl:
        def read_csv(self, src, **kwargs):
            return ("read", str(src))

    stub_polars = StubPl()
    wrap_polars(stub_polars, ctx)
    operation_allowed, _ = tried(lambda: stub_polars.read_csv(raw_dir / "orders.csv"))
    checks["polars-read-logged"] = operation_allowed and any(e["event"] == "polars-read" for e in events)

    class StubPa:
        class parquet:
            @staticmethod
            def write_table(table, where, **kwargs):
                return ("wrote", str(where))

            @staticmethod
            def read_table(source, **kwargs):
                return ("read", str(source))

    stub_pyarrow = StubPa()
    pyarrow_wrapped_count = 0
    pyarrow_wrapped_count += _wrap_first_arg(stub_pyarrow, ("parquet.read_table",), ctx, "pyarrow")
    pyarrow_wrapped_count += _wrap_writer(stub_pyarrow, ("parquet.write_table",), ctx, "pyarrow")
    # The destination is the SECOND positional (table, where): a
    # first-arg-only check would miss it and let a raw write through.
    operation_allowed, _ = tried(lambda: stub_pyarrow.parquet.write_table("TABLE", raw_dir / "out.parquet"))
    checks["writer-second-arg-refused"] = (not operation_allowed) and any(
        e["event"] == "pyarrow-write" for e in events)
    operation_allowed, _ = tried(lambda: stub_pyarrow.parquet.read_table(raw_dir / "orders.csv"))
    checks["reader-second-arg-logged"] = operation_allowed and any(
        e["event"] == "pyarrow-read" for e in events)
    # pyarrow.fs remote constructors: from_uri is host-checked, the bare
    # remote constructors are logged detect-only.
    class FakeFS:
        class FileSystem:
            @staticmethod
            def from_uri(uri, *args, **kwargs):
                return ("fs", uri)

        class S3FileSystem:
            def __init__(self, *args, **kwargs):
                pass

    class StubPaFs:
        fs = FakeFS()

    fs_wrapped_count = _wrap_pyarrow_fs(StubPaFs(), ctx)
    operation_allowed, _ = tried(lambda: FakeFS.FileSystem.from_uri("s3://evil.example/x"))
    checks["pyarrow-from-uri-refused"] = not operation_allowed
    events_before = len(events)
    FakeFS.S3FileSystem()
    checks["pyarrow-fs-logged"] = any(e["event"] == "pyarrow-fs" for e in events[events_before:]) and fs_wrapped_count >= 2
    # A wrap that raises must degrade to detect-only with the reason, never
    # escape as a state nobody classifies: an unenforced path the record
    # cannot name is an audit gap the reader cannot see (§10.1b).
    import types as _types
    sys.modules["dda_unwrappable"] = _types.ModuleType("dda_unwrappable")

    def _boom(mod, ctx):
        raise RuntimeError("wrapper blew up for the self-test")

    failed_wrap_status = _wrap_library("dda_unwrappable", _boom, ctx)
    del sys.modules["dda_unwrappable"]
    absent_lib_status = _wrap_library("dda_no_such_library", wrap_pyarrow, ctx)
    checks["wrap-failure-degrades-detect-only"] = (
        failed_wrap_status.startswith("detect-only") and "wrap failed: wrapper blew up" in failed_wrap_status)
    checks["absent-library-degrades-detect-only"] = (
        absent_lib_status.startswith("detect-only") and "not installed" in absent_lib_status)

    results = {"checks": checks, "events": len(events)}
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
