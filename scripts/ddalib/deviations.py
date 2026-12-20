"""The honest record of what a run did on its own after the plan yes (§7.3).

One hash-chained log, `.analysis/deviations.jsonl`. Two writers: `dda
deviation fix|call` (the agent, through a clean dda command) and dda itself —
an amendment after the plan yes, a teardown fallback to self re-reads, and the
definitions merge `dda approve plan` performs.

The log is self-reported: an agent could skip an entry. The independent
cross-checks are the ones dda already keeps and the footer already prints —
the amendment count, the variants tried, and the gate history in wayfinder.
"""
from __future__ import annotations

import os

from . import chain, lockstate
from .layout import DdaError, Workdir

TYPES = ("fix", "call")


def log_path(wd: Workdir):
    return wd.analysis / "deviations.jsonl"


def append(wd: Workdir, kind: str, what: str, why: str, step: str | None = None,
           commit: bool = True) -> dict:
    """Append one entry. `kind` is `fix` (a repair) or `call` (a judgment call).

    `commit=False` leaves the commit to the caller: `dda approve plan` folds
    the merge entry into its own merge commit, so the record lands with the
    act it describes.
    """
    if kind not in TYPES:
        raise DdaError(f"deviation type must be one of {', '.join(TYPES)}, got {kind!r}")
    what = " ".join(str(what or "").split())
    why = " ".join(str(why or "").split())
    if not what or not why:
        raise DdaError("a deviation needs what happened (--why too): the record is the point")
    from . import approvals as _approvals
    wd.require_initialized()
    lock = lockstate.read_lock(wd) or {}
    rec = {"type": kind, "what": what[:500], "why": why[:500],
           "plan": (_approvals.current_digest(wd, "plan") or "")[:16],
           "lock": str(lock.get("lock_hash") or "")[:16],
           "session": os.environ.get("HERMES_SESSION_ID") or ""}
    if step:
        rec["step"] = str(step).upper()[:8]
    chain.append(log_path(wd), rec)
    if commit:
        _commit(wd, rec)
    return rec


def _commit(wd: Workdir, rec: dict) -> None:
    """Commit the entry so evidence stays in git history and G9 sees a clean tree."""
    from . import ledger as _ledger
    try:
        if not _ledger.in_git_repo(wd.root):
            return
        _ledger.git_commit(wd.root, [log_path(wd)],
                           f"dda deviation {rec['type']}: {rec['what'][:80]}",
                           trailers=_ledger.chain_head_trailers(wd))
    except (DdaError, OSError):
        pass  # the entry is chained; the commit is best effort


def read(wd: Workdir) -> list[dict]:
    return chain.read_records(log_path(wd))


def lines(wd: Workdir) -> list[str]:
    """One report line per entry: when, what, and the plan digest it belongs to."""
    out = []
    for r in read(wd):
        if r.get("__corrupt__"):
            out.append("- unreadable deviation entry (the chain does not verify)")
            continue
        step = f" [{r['step']}]" if r.get("step") else ""
        out.append(f"- {r.get('t', 'time unrecorded')}{step} {r.get('type')}: "
                   f"{r.get('what')} — why: {r.get('why')} "
                   f"(plan {r.get('plan') or 'none'})")
    return out


__all__ = ["append", "read", "lines", "log_path", "TYPES"]
