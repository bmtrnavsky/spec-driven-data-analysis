"""`dda plan`: one packet, one digest, one stop (SPEC §3.2).

The agent runs this after Teardown. It builds the plan packet (bound spec
sections, config, and the definitions the spec pins), prints the 16-character
digest, checks everything that could stop the run later, and prints one screen
the user can approve. Nothing here locks, writes evidence, or decides
anything: the yes is `dda approve plan <digest> --yes "<words>"`, run by the
user, and that one act covers the tier, the spec, the config, and the
definitions.
"""
from __future__ import annotations

import os

from . import approvals, deviations, gates5, gates6, gates8, ledger, lockhash, review
from .layout import DdaError, Workdir, load_config, read_text_lf


def digest(wd: Workdir) -> str:
    """The 16-character plan digest, or "" when the spec has no pins yet."""
    d = approvals.current_digest(wd, "plan")
    return (d or "")[:16]


def preflight(wd: Workdir) -> list[str]:
    """Everything that would stop the run later, checked while the user is here.

    Every item returned is something the agent fixes itself before asking, so
    a non-empty list never becomes a question for the user.
    """
    problems: list[str] = []
    for label, fn in (("G0 intake", gates5.gate_g0), ("G1 define", gates6.gate_g1)):
        ok, reason, _info = fn(wd)
        if not ok:
            problems.append(f"{label}: {reason}")
    comp = None
    try:
        comp = lockhash.compute(wd, allow_proposals=True)
    except DdaError as exc:
        problems.append(f"tier rules: the spec does not compute ({exc})")
    if comp is not None:
        ok, why, _info = gates8.tier_rules(wd, comp)
        if not ok:
            problems.append(f"tier rules: {why}")
    problems += _environment(wd, comp)
    return problems


def _environment(wd: Workdir, comp) -> list[str]:
    """The environment a run needs, checked before the stop rather than during it."""
    return check_environment(wd, comp)


def check_environment(wd: Workdir, comp=None) -> list[str]:
    problems: list[str] = []
    sid = os.environ.get("HERMES_SESSION_ID") or ""
    if not sid:
        problems.append("hooks: no session id in this shell, so a bound session cannot be checked")
    elif not ledger.heartbeat_log(sid).is_file():
        problems.append("hooks: not seen for this session — the guardrails are not running; "
                        "install the hooks block and make one dda call")
    try:
        chain_problems, _merged = ledger.verify_all(wd, merge=False)
    except (DdaError, OSError) as exc:
        chain_problems = [str(exc)]
    problems += [f"evidence chains: {p}" for p in chain_problems[:3]]
    if not ledger.in_git_repo(wd.root):
        problems.append("git: the workdir is not a git repo; approvals must be committable")
    tier = ""
    if comp is not None and comp.tier:
        tier = comp.tier
    if tier == "PUBLISH" and not review.provider_available(wd):
        problems.append("reviewer key: PUBLISH needs a reachable reviewer key; "
                        "a missing key parks the run at G3")
    return problems


def _sections(wd: Workdir) -> dict:
    try:
        return lockhash.parse_sections(read_text_lf(wd.spec_path))
    except (DdaError, OSError):
        return {}


def pins(wd: Workdir) -> list[str]:
    """Metric pins with the copy that satisfies each: `registry` or `proposed`."""
    out = []
    for pin in sorted({m.group(0) for m in lockhash.PIN_RE.finditer(_sections(wd).get("Metrics", ""))}):
        try:
            _d, _text, proposed = lockhash.resolve_pin_any(wd, pin)
        except DdaError:
            out.append(f"{pin} (UNRESOLVED)")
            continue
        out.append(f"{pin} ({'proposed — merged by `dda approve plan`' if proposed else 'registry'})")
    return out


def summary(wd: Workdir) -> str:
    """One screen: the plan, what a yes covers, what it does not, and the command."""
    sections = _sections(wd)
    dger = digest(wd)
    comp = None
    try:
        comp = lockhash.compute(wd, allow_proposals=True)
    except DdaError:
        pass
    cfg = ""
    try:
        cfg = lockhash.config_hash(wd)[:12]
        cfg_names = ", ".join(sorted((load_config(wd).get("data_roots") or {})))
    except DdaError:
        cfg_names = ""
    tried = []
    try:
        from . import chain as _chain
        tried = sorted({r.get("variant") for r in _chain.read_records(ledger.specs_tried(wd))
                        if r.get("type") == "variant" and r.get("variant")})
    except Exception:
        pass
    one = lambda k: " ".join((sections.get(k) or "").split())[:400] or "—"  # noqa: E731
    lines = [
        f"DDA plan {dger} — ONE approval covers the plan; the run then goes to completion.",
        "",
        f"Question:  {one('Question')}",
        f"Decision:  {one('Decision it informs') or one('Decision')}",
        f"Tier/rung: {(comp.tier if comp else '?')} / {(comp.rung if comp else '?')}",
        f"Sources:   {', '.join(comp.aliases) if comp else '—'} (config {cfg or 'unreadable'})",
        "Metrics:",
    ]
    lines += [f"  - {p}" for p in (pins(wd) or ["—"])]
    lines += [
        f"Cuts:      {one('Planned comparisons and cuts')}",
        f"Thresholds:{one('Thresholds that would change the decision')}",
        f"Tolerance: {one('Reproduction tolerance')}",
        f"Variants tried so far: {', '.join(tried) or 'none'}",
        "",
        "Your yes covers: the tier, this spec, the config, and the metric definitions.",
        "It does NOT cover: publishing, any write outside the workdir, money, an irreversible",
        "action, a credential the agent lacks, or the G8 sign-off at PUBLISH (a separate yes).",
        "After your yes the run locks, profiles, analyzes, verifies, reports, and archives",
        "without stopping again. A major issue stops it and says so.",
        "",
        f"Run this in your own terminal:  dda approve plan {dger} --yes \"<your words>\"",
    ]
    return "\n".join(lines)


def check(wd: Workdir) -> tuple[int, str]:
    """(exit code, text) for `dda plan`: 0 ready, 1 something must be fixed first."""
    wd.require_initialized()
    dger = digest(wd)
    if not dger:
        return 1, ("dda plan: cannot build the packet — the spec has no resolvable metric pin, "
                   "so there is nothing to approve yet. Run `dda gate G1` and fix what it names.")
    problems = preflight(wd)
    text = summary(wd)
    if problems:
        return 1, (text + "\n\nNOT READY — fix these before asking (the agent fixes them, not you):\n"
                   + "\n".join(f"  - {p}" for p in problems))
    return 0, text


__all__ = ["check", "digest", "preflight", "summary", "pins", "check_environment"]
