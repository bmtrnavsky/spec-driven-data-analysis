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


def log_path(workdir: Workdir):
    return workdir.analysis / "deviations.jsonl"


def append(workdir: Workdir, kind: str, what_happened: str, reason: str, step: str | None = None,
           commit: bool = True) -> dict:
    """Append one entry. `kind` is `fix` (a repair) or `call` (a judgment call).

    `commit=False` leaves the commit to the caller: `dda approve plan` folds
    the merge entry into its own merge commit, so the record lands with the
    act it describes.
    """
    if kind not in TYPES:
        raise DdaError(f"deviation type must be one of {', '.join(TYPES)}, got {kind!r}")
    what_happened = " ".join(str(what_happened or "").split())
    reason = " ".join(str(reason or "").split())
    if not what_happened or not reason:
        raise DdaError("a deviation needs what happened (--why too): the record is the point")
    from . import approvals as _approvals
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir) or {}
    deviation_record = {"type": kind, "what": what_happened[:500], "why": reason[:500],
                        "plan": (_approvals.current_digest(workdir, "plan") or "")[:16],
                        "lock": str(spec_lock_record.get("lock_hash") or "")[:16],
                        "session": os.environ.get("HERMES_SESSION_ID") or ""}
    if step:
        deviation_record["step"] = str(step).upper()[:8]
    chain.append(log_path(workdir), deviation_record)
    if commit:
        _commit(workdir, deviation_record)
    return deviation_record


def _commit(workdir: Workdir, deviation_record: dict) -> None:
    """Commit the entry so evidence stays in git history and G9 sees a clean tree."""
    from . import ledger as _ledger
    try:
        if not _ledger.in_git_repo(workdir.root):
            return
        _ledger.git_commit(workdir.root, [log_path(workdir)],
                           f"dda deviation {deviation_record['type']}: {deviation_record['what'][:80]}",
                           trailers=_ledger.chain_head_trailers(workdir))
    except (DdaError, OSError):
        pass  # the entry is chained; the commit is best effort


def read(workdir: Workdir) -> list[dict]:
    return chain.read_records(log_path(workdir))


def lines(workdir: Workdir) -> list[str]:
    """One report line per entry: when, what, and the plan digest it belongs to."""
    out = []
    for entry in read(workdir):
        if entry.get("__corrupt__"):
            out.append("- unreadable deviation entry (the chain does not verify)")
            continue
        step = f" [{entry['step']}]" if entry.get("step") else ""
        out.append(f"- {entry.get('t', 'time unrecorded')}{step} {entry.get('type')}: "
                   f"{entry.get('what')} — why: {entry.get('why')} "
                   f"(plan {entry.get('plan') or 'none'})")
    return out


__all__ = ["append", "read", "lines", "log_path", "TYPES"]
