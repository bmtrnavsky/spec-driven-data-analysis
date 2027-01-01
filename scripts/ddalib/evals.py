"""Phase 9: correction evals (SPEC §14 item 9, §9).

`dda evals new` drafts a case in `evals/corrections/NNN/case.md`,
`dda evals match` performs the mechanical match (every binding case
whose trigger keys intersect the spec's aliases, pins, and declared
pattern tags), and `dda evals run` executes the deterministic checks
of matched cases — the same checks `dda verify` runs. A case becomes
binding only with a (verified, or unverified below PUBLISH) `correction`
approval for its directory; unbound drafts are reported, never blocking.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from .layout import DdaError, Workdir
from . import lockhash
from . import lockstate

CORRECTIONS_DIR = Path("evals") / "corrections"
CASE_FILE = "case.md"

# Closed pattern-tag vocabulary (§9). Re-exported from lockhash (one copy).
PATTERN_TAGS = lockhash.PATTERN_TAGS

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_triggers(raw: str) -> list[str]:
    """Split comma/semicolon-separated trigger keys, lowercased, deduped.

    Trigger keys are typed — `alias:<name>`, `def:<name>`, or
    `tag:<tag>`. Untyped keys are rejected at the CLI so a typo cannot
    silently unbind a case; the matcher still normalizes legacy untyped
    keys found in old approved payloads (alias, then definition, then
    pattern tag) and intersects the resulting typed sets.
    """
    triggers: list[str] = []
    for trigger_key in re.split(r"[,;]", raw or ""):
        trigger_key = trigger_key.strip().lower()
        if trigger_key and trigger_key not in triggers:
            triggers.append(trigger_key)
    return triggers


def split_trigger(key: str) -> tuple[str, str] | None:
    """Split a typed trigger key into (kind, name); None when untyped."""
    m = re.match(r"^(alias|def|tag):([a-z0-9][a-z0-9_\-]*)$", key.strip().lower())
    return (m.group(1), m.group(2)) if m else None


def validate_triggers(triggers: list[str]) -> list[str]:
    """Reject empty, untyped, or malformed keys.

    `tag:` names must come from the closed vocabulary; `alias:`/`def:`
    names only need well-formed spellings here — the mechanical match
    decides whether they name a locked alias or definition. Anything
    else is refused so typos cannot silently unbind a case.
    """
    if not triggers:
        raise DdaError("at least one trigger key is required "
                       "(typed: alias:<name>, def:<name>, or tag:<tag> from skills/correct/SKILL.md)")
    malformed_triggers = [t for t in triggers if not split_trigger(t)]
    if malformed_triggers:
        raise DdaError(f"bad trigger key(s) {', '.join(malformed_triggers)} "
                       "(typed keys only: alias:<name>, def:<name>, tag:<tag>)")
    unknown_tags = [t for t in triggers
               if t.startswith("tag:") and t.split(":", 1)[1] not in PATTERN_TAGS]
    if unknown_tags:
        raise DdaError(f"unknown pattern tag(s) {', '.join(unknown_tags)} "
                       f"(closed vocabulary: {len(PATTERN_TAGS)} tags in skills/correct/SKILL.md)")
    return []


def check_path_rel(check_file: str) -> str:
    """Confine a deterministic-check path to outputs/ or derived/."""
    relative_path = check_file.strip().lstrip("/").replace("\\", "/")
    top_dir = relative_path.split("/", 1)[0]
    if top_dir not in ("outputs", "derived") or ".." in relative_path.split("/"):
        raise DdaError(f"check file {check_file!r} escapes outputs//derived/ — refused")
    return relative_path


def next_case_id(workdir: Workdir) -> str:
    """Returns the next unused correction case id, zero-padded to three digits."""
    corrections_dir = workdir.root / CORRECTIONS_DIR
    existing_ids = []
    if corrections_dir.is_dir():
        for entry in corrections_dir.iterdir():
            if entry.is_dir() and re.fullmatch(r"[0-9]+", entry.name):
                existing_ids.append(int(entry.name))
    return f"{(max(existing_ids) + 1) if existing_ids else 1:03d}"


def render_case(title: str, triggers: list[str], what_happened: str = "",
                what_wrong: str = "", correct_behavior: str = "",
                check_file: str | None = None, check_sha256: str | None = None,
                review_question: str = "", source: str = "") -> str:
    """Renders the correction case.md text for the given fields."""
    if check_sha256 and not check_file:
        raise DdaError("--check-sha256 needs --check-file (a check names a file plus its hash)")
    if check_file:
        check_path_rel(check_file)
        if not check_sha256 or not _SHA_RE.match(check_sha256.lower()):
            raise DdaError("--check-sha256 must be 64 lowercase hex digits")
    if not source:
        source = datetime.now(timezone.utc).strftime("%Y-%m-%d (UTC), who: (fill in)")
    lines = [f"# {title.strip() or 'Correction'}", "",
             f"Trigger keys: {', '.join(triggers)}", "",
             "## What the agent did", "",
             what_happened.strip() or "(fill in)", "",
             "## What was wrong", "",
             what_wrong.strip() or "(fill in)", "",
             "## Correct behavior", "",
             correct_behavior.strip() or "(fill in)", "",
             "## Deterministic check", ""]
    if check_file:
        lines += [f"file: {check_path_rel(check_file)}",
                  f"sha256: {check_sha256.lower()}", ""]
    else:
        lines += ["(none: this case carries a review question only)", ""]
    lines += ["## Review question", ""]
    if review_question.strip():
        lines += [f"Review question: {review_question.strip()}", ""]
    else:
        lines += ["(none)", ""]
    lines += ["## Source correction", "",
              f"Source correction: {source.strip()}", ""]
    return "\n".join(lines)


def do_new(workdir: Workdir, title: str, triggers_raw: str, what_happened: str = "",
           what_wrong: str = "", correct_behavior: str = "",
           check_file: str | None = None, check_sha256: str | None = None,
           review_question: str = "", source: str = "") -> dict:
    """Draft evals/corrections/NNN/case.md; returns {case, path, warnings}."""
    workdir.require_initialized()
    triggers = parse_triggers(triggers_raw)
    validate_triggers(triggers)
    case_markdown = render_case(title, triggers, what_happened, what_wrong,
                       correct_behavior, check_file, check_sha256,
                       review_question, source)
    case_id = next_case_id(workdir)
    case_path = workdir.root / CORRECTIONS_DIR / case_id / CASE_FILE
    case_path.parent.mkdir(parents=True, exist_ok=True)
    if case_path.exists():
        raise DdaError(f"case {case_id} already exists (re-run to allocate the next id)")
    case_path.write_text(case_markdown, encoding="utf-8")
    warnings: list[str] = []
    return {"case": case_id, "path": str(case_path), "triggers": triggers,
            "warnings": warnings,
            "case_hash": hashlib.sha256(case_markdown.encode("utf-8")).hexdigest()}


def require_lock(workdir: Workdir):
    """Raises unless the lock is valid, then returns the computed lock components."""
    workdir.require_initialized()
    lock_state, lock_detail, _ = lockstate.quick_status(workdir)
    if lock_state != "valid":
        raise DdaError(f"lock is not valid ({lock_state}: {lock_detail}); lock the spec first (§3.1)")
    try:
        return lockhash.compute(workdir)
    except DdaError as exc:
        raise DdaError(f"cannot match evals against an uncomputable spec: {exc}")


def do_match(workdir: Workdir) -> list[dict]:
    """Mechanical match (§9). The agent cannot drop a matched case."""
    from . import stage8 as _stage8
    require_lock(workdir)
    return _stage8.match_evals(workdir)


def do_run(workdir: Workdir) -> dict:
    """Run deterministic checks for matched cases.

    Returns {matched, results, failed_bound, failed_unbound}. Bound
    failures block (exit 1); unbound drafts are reported, never blocking.
    """
    from . import stage8 as _stage8
    from . import ledger as _ledger
    # A deleted approval or correction file unbinds the case (matching
    # returns no bound case) — but that must never read as a pass. Failing
    # closed here keeps the evals verdict consistent with verify-chain and
    # the gates (which fail through _preamble's chain check).
    chain_problems, _ = _ledger.verify_all(workdir)
    if chain_problems:
        raise DdaError("evidence chain failed to verify — stop and ask (§3.2 case 8):\n  - " + "\n  - ".join(chain_problems),
                       _ledger.EXIT_CHAIN)
    matched_cases = do_match(workdir)
    check_results = _stage8.run_eval_checks(workdir, matched_cases)
    matched_by_case = {m["case"]: m for m in matched_cases}
    failed_bound = [r for r in check_results
                    if r["status"] == "fail" and matched_by_case.get(r["case"], {}).get("bound")]
    failed_unbound = [r for r in check_results
                      if r["status"] == "fail" and not matched_by_case.get(r["case"], {}).get("bound")]
    return {"matched": matched_cases, "results": check_results,
            "failed_bound": failed_bound, "failed_unbound": failed_unbound,
            "ok": not failed_bound}


def declared_tag_answers(workdir: Workdir) -> dict[str, bool]:
    """Pattern-tag answers from `## Pattern tags`: every pattern tag is answered yes/no.

    Returns {tag: answered-yes}. A missing section answers nothing; a
    malformed section raises DdaError from the parser.
    """
    try:
        sections = lockhash.parse_sections(workdir.spec_path.read_text(encoding="utf-8"))
    except (OSError, DdaError):
        return {}
    return lockhash.parse_tag_answers(sections.get("Pattern tags", ""), PATTERN_TAGS)


def declared_tags(workdir: Workdir) -> list[str]:
    """Pattern tags the spec answers yes (matching fires only on yes)."""
    return sorted(t for t, yes in declared_tag_answers(workdir).items() if yes)


__all__ = ["PATTERN_TAGS", "parse_triggers", "split_trigger", "validate_triggers", "do_new",
           "do_match", "do_run", "declared_tags", "declared_tag_answers",
           "next_case_id", "CORRECTIONS_DIR", "CASE_FILE"]
