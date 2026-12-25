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


def digest(workdir: Workdir) -> str:
    """The 16-character plan digest, or "" when the spec has no pins yet."""
    full_digest = approvals.current_digest(workdir, "plan")
    return (full_digest or "")[:16]


def preflight(workdir: Workdir) -> list[str]:
    """Everything that would stop the run later, checked while the user is here.

    Every item returned is something the agent fixes itself before asking, so
    a non-empty list never becomes a question for the user.
    """
    problems: list[str] = []
    for gate_label, gate_func in (("G0 intake", gates5.gate_g0), ("G1 define", gates6.gate_g1)):
        gate_passed, reason, _info = gate_func(workdir)
        if not gate_passed:
            problems.append(f"{gate_label}: {reason}")
    lock_components = None
    try:
        lock_components = lockhash.compute(workdir, allow_proposals=True)
    except DdaError as exc:
        problems.append(f"tier rules: the spec does not compute ({exc})")
    if lock_components is not None:
        tier_rules_passed, tier_rules_reason, _info = gates8.tier_rules(workdir, lock_components)
        if not tier_rules_passed:
            problems.append(f"tier rules: {tier_rules_reason}")
    problems += _environment(workdir, lock_components)
    return problems


def _environment(workdir: Workdir, lock_components) -> list[str]:
    """The environment a run needs, checked before the stop rather than during it."""
    return check_environment(workdir, lock_components)


def check_environment(workdir: Workdir, lock_components=None) -> list[str]:
    """Returns the pre-run environment problems: hooks session, evidence chains, git repo, and PUBLISH reviewer key."""
    problems: list[str] = []
    session_id = os.environ.get("HERMES_SESSION_ID") or ""
    if not session_id:
        problems.append("hooks: no session id in this shell, so a bound session cannot be checked")
    elif not ledger.heartbeat_log(session_id).is_file():
        problems.append("hooks: not seen for this session — the guardrails are not running; "
                        "install the hooks block and make one dda call")
    try:
        chain_problems, _merged = ledger.verify_all(workdir, merge=False)
    except (DdaError, OSError) as exc:
        chain_problems = [str(exc)]
    problems += [f"evidence chains: {p}" for p in chain_problems[:3]]
    if not ledger.in_git_repo(workdir.root):
        problems.append("git: the workdir is not a git repo; approvals must be committable")
    tier = ""
    if lock_components is not None and lock_components.tier:
        tier = lock_components.tier
    if tier == "PUBLISH" and not review.provider_available(workdir):
        problems.append("reviewer key: PUBLISH needs a reachable reviewer key; "
                        "a missing key parks the run at G3")
    return problems


def _sections(workdir: Workdir) -> dict:
    try:
        return lockhash.parse_sections(read_text_lf(workdir.spec_path))
    except (DdaError, OSError):
        return {}


def pins(workdir: Workdir) -> list[str]:
    """Metric pins with the copy that satisfies each: `registry` or `proposed`."""
    formatted_pins = []
    for pin in sorted({m.group(0) for m in lockhash.PIN_RE.finditer(_sections(workdir).get("Metrics", ""))}):
        try:
            _definition, _definition_text, is_proposed = lockhash.resolve_pin_any(workdir, pin)
        except DdaError:
            formatted_pins.append(f"{pin} (UNRESOLVED)")
            continue
        formatted_pins.append(f"{pin} ({'proposed — merged by `dda approve plan`' if is_proposed else 'registry'})")
    return formatted_pins


def summary(workdir: Workdir) -> str:
    """One screen: the plan, what a yes covers, what it does not, and the command."""
    sections = _sections(workdir)
    plan_digest = digest(workdir)
    lock_components = None
    try:
        lock_components = lockhash.compute(workdir, allow_proposals=True)
    except DdaError:
        pass
    config_hash_prefix = ""
    try:
        config_hash_prefix = lockhash.config_hash(workdir)[:12]
        data_roots_csv = ", ".join(sorted((load_config(workdir).get("data_roots") or {})))
    except DdaError:
        data_roots_csv = ""
    tried_variants = []
    try:
        from . import chain as _chain
        tried_variants = sorted({record.get("variant") for record in _chain.read_records(ledger.specs_tried(workdir))
                        if record.get("type") == "variant" and record.get("variant")})
    except Exception:
        pass
    one_line_text = lambda k: " ".join((sections.get(k) or "").split())[:400] or "—"  # noqa: E731
    lines = [
        f"DDA plan {plan_digest} — ONE approval covers the plan; the run then goes to completion.",
        "",
        f"Question:  {one_line_text('Question')}",
        f"Decision:  {one_line_text('Decision it informs') or one_line_text('Decision')}",
        f"Tier/rung: {(lock_components.tier if lock_components else '?')} / {(lock_components.rung if lock_components else '?')}",
        f"Sources:   {', '.join(lock_components.aliases) if lock_components else '—'} (config {config_hash_prefix or 'unreadable'})",
        "Metrics:",
    ]
    lines += [f"  - {p}" for p in (pins(workdir) or ["—"])]
    lines += [
        f"Cuts:      {one_line_text('Planned comparisons and cuts')}",
        f"Thresholds:{one_line_text('Thresholds that would change the decision')}",
        f"Tolerance: {one_line_text('Reproduction tolerance')}",
        f"Variants tried so far: {', '.join(tried_variants) or 'none'}",
        "",
        "Your yes covers: the tier, this spec, the config, and the metric definitions.",
        "It does NOT cover: publishing, any write outside the workdir, money, an irreversible",
        "action, a credential the agent lacks, or the G8 sign-off at PUBLISH (a separate yes).",
        "After your yes the run locks, profiles, analyzes, verifies, reports, and archives",
        "without stopping again. A major issue stops it and says so.",
        "",
        f"Run this in your own terminal:  dda approve plan {plan_digest} --yes \"<your words>\"",
    ]
    return "\n".join(lines)


def check(workdir: Workdir) -> tuple[int, str]:
    """(exit code, text) for `dda plan`: 0 ready, 1 something must be fixed first."""
    workdir.require_initialized()
    plan_digest = digest(workdir)
    if not plan_digest:
        return 1, ("dda plan: cannot build the packet — the spec has no resolvable metric pin, "
                   "so there is nothing to approve yet. Run `dda gate G1` and fix what it names.")
    problems = preflight(workdir)
    summary_text = summary(workdir)
    if problems:
        return 1, (summary_text + "\n\nNOT READY — fix these before asking (the agent fixes them, not you):\n"
                   + "\n".join(f"  - {p}" for p in problems))
    return 0, summary_text


__all__ = ["check", "digest", "preflight", "summary", "pins", "check_environment"]
