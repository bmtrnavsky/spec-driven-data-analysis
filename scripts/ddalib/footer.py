"""Provenance footer parsing and value checks (spec §8, §6.5).

A footer is the H2 section whose heading contains "Provenance". Each field
is one line, `- **Field:** value` or `Field: value`. `check()` returns a
list of problems; empty means every required field is present and every
field recomputable in this build matches the evidence files.

Recomputed now: lock hash, spec version, lock label, tier, amendments,
variants N (ledger spec versions + specs-tried variants), definition pins,
sources, and config-approval status with approver fingerprints (phase 4).
Phase 8 also recomputes data (profile snapshot hashes), kernel (replay env
hash), reproduce (locked variant + `dda verify`), and correction evals
(matched/passed counts) — but only when that evidence exists, so older
reports without a profile/verify keep verifying on presence alone.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import chain, ledger, lockhash, lockstate
from .layout import Workdir, read_text_lf


def review_summary(workdir: Workdir) -> str:
    """One-line review state for the footer skeleton: recorded goldfish calls
    (request ids + models) or recorded self re-reads, else none. Imported
    lazily by footer to avoid a cycle (review imports ledger only).

    Self re-reads are files, not lineage events, so presence here is a
    content read (non-blank body counts) — no filesystem stat, no mtimes.
    Round names accept the ``@N`` epoch suffix re-due after a post-data
    amendment, matching the gate's own round matching.
    """
    from . import review as _review
    try:
        summary = _review.review_summary(workdir)
    except Exception:
        return "none recorded"
    try:
        self_review_dir = workdir.analysis / "reviews" / "self"
        for stage, label in (("teardown", None), ("post-result", "post-result")):
            rounds = set()
            if self_review_dir.is_dir():
                for review_path in self_review_dir.glob(f"{stage}-round*.md"):
                    round_match = re.match(rf"^{stage}-round([0-9]+[a-z]?(?:@\d+)?)(?:-.*)?\.md$", review_path.name)
                    if not round_match:
                        continue
                    try:
                        body = review_path.read_text(encoding="utf-8")
                    except OSError:
                        continue
                    if body.strip():
                        rounds.add(round_match.group(1))
            if rounds:
                tag = f"post-result self re-reads" if label else "self re-reads"
                summary += f"; {tag}: rounds " + ",".join(sorted(rounds))
    except OSError:
        pass
    return summary

FULL_FIELDS = (
    "question", "tier", "spec version", "lock hash", "lock timestamp", "lock label", "amendments", "variants",
    "definitions", "data", "kernel", "reproduce", "review", "approvals", "correction evals", "hook faults",
    "caveats", "generated",
)
SHORT_FIELDS = ("lock hash", "lock label", "sources", "definitions", "variants", "review")
_PLACEHOLDER = re.compile(r"^(?:|-|—|\?|tbd|todo|n/?a\??|xxx|<[^>]*>)$", re.IGNORECASE)
_FIELD_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?([A-Za-z][A-Za-z /]+?)(?::\*\*|\*\*:|:)\s*(.*)$")
_PROVENANCE_HEADING_RE = re.compile(r"^#{2,3}\s+.*provenance", re.IGNORECASE)
_NEXT_SECTION_RE = re.compile(r"^#{1,2}\s")
_EOL_RE = re.compile(r"\r\n|\n|\r")


def _lines(text: str) -> list[tuple[int, int, str]]:
    """(start, end, content) per line; end includes the line's EOL. Content has
    no EOL, so ^-anchored section regexes match CRLF text while offsets stay raw."""
    line_spans, pos = [], 0
    while pos < len(text):
        eol_match = _EOL_RE.search(text, pos)
        stop = eol_match.start() if eol_match else len(text)
        end = eol_match.end() if eol_match else len(text)
        line_spans.append((pos, end, text[pos:stop]))
        pos = end
    return line_spans


def _provenance_span(text: str) -> tuple[int, int] | None:
    """(start, end) character offsets of the Provenance section: from its
    heading line up to the next Markdown H1/H2 heading line, or EOF."""
    lines = _lines(text)
    heading_index = next((k for k, (_, _, line) in enumerate(lines)
                  if _PROVENANCE_HEADING_RE.match(line)), None)
    if heading_index is None:
        return None
    for line_index in range(heading_index + 1, len(lines)):
        if _NEXT_SECTION_RE.match(lines[line_index][2]):
            return lines[heading_index][0], lines[line_index][0]
    return lines[heading_index][0], len(text)


def _eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def remove_footer(text: str) -> str:
    """Cut only the Provenance section (heading up to the next H1/H2 heading),
    leaving every byte before and after it untouched (EOLs included)."""
    span = _provenance_span(text)
    if span is None:
        return text
    span_start, span_end = span
    return text[:span_start] + text[span_end:]


def replace_footer(text: str, new_footer: str) -> str:
    """Replace only the Provenance section (heading up to the next H1/H2
    heading) with `new_footer`, leaving every byte before and after it in
    place byte-for-byte (EOLs included); the new footer takes the document's
    own line ending. Appends `new_footer` when no Provenance section exists."""
    eol = _eol(text)
    normalized_footer = new_footer.replace("\r\n", "\n").replace("\n", eol).rstrip("\r\n")
    span = _provenance_span(text)
    if span is None:
        trailing_eol_match = re.search(r"(\r\n|\n|\r)\Z", text)
        base = text[:trailing_eol_match.start()] if trailing_eol_match else text
        return (base + eol * 2 + normalized_footer + eol) if base else normalized_footer + eol
    span_start, span_end = span
    after = text[span_end:]
    separator = eol if not after else eol * 2
    return text[:span_start] + normalized_footer + separator + after


def extract(text: str) -> dict[str, str] | None:
    span = _provenance_span(text)
    if span is None:
        return None
    body = text[span[0]:span[1]].replace("\r\n", "\n").replace("\r", "\n")
    fields: dict[str, str] = {}
    for line in body.split("\n")[1:]:
        field_match = _FIELD_RE.match(line)
        if field_match:
            fields[field_match.group(1).strip().lower()] = field_match.group(2).strip()
    return fields


def _locked_variant(workdir: Workdir) -> str:
    try:
        from . import kernel as _kernel
        return _kernel.locked_variant_id(workdir) or ""
    except Exception:
        return ""


def _kernel_record(workdir: Workdir) -> dict | None:
    try:
        from . import kernel as _kernel
        return _kernel.reference_kernel_record(workdir)
    except Exception:
        return None


def _hook_faults(workdir: Workdir) -> list[str]:
    try:
        return ledger.hook_faults(workdir)
    except Exception:
        return []


def _chain_problems(workdir: Workdir) -> list[str]:
    try:
        problems, _ = ledger.verify_all(workdir, merge=False)
        return problems
    except Exception:
        return []


def _deviations(workdir: Workdir) -> list[dict]:
    try:
        from . import deviations as _deviations
        return _deviations.read(workdir)
    except Exception:
        return []


def _runslog_repairs(workdir: Workdir) -> list[dict]:
    try:
        return ledger.repaired_runslog_calls(workdir)
    except Exception:
        return []


def _plan_recorded(workdir: Workdir) -> bool:
    try:
        from . import approvals as _approvals
        return bool(_approvals.current_digest(workdir, "plan"))
    except Exception:
        return False


def expected(workdir: Workdir) -> dict | None:
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return None
    ledger_summary = ledger.ledger_summary(workdir)
    tried_variants = {record.get("variant") for record in chain.read_records(ledger.specs_tried(workdir))
             if record.get("type", "variant") == "variant" and record.get("variant")}
    from . import approvals as _approvals
    config_approval_status = _approvals.config_status(workdir)
    expected_fields = {
        "lock_hash": spec_lock_record["lock_hash"], "version": spec_lock_record["version"], "label": ledger_summary["effective_label"] or spec_lock_record["label"],
        "tier": spec_lock_record.get("tier"), "pins": sorted(spec_lock_record.get("pins") or []), "aliases": sorted(spec_lock_record.get("aliases") or []),
        "amendments": ledger_summary["amendments"], "post_data_amendments": ledger_summary["post_data_amendments"],
        "n_tried": len(tried_variants) + ledger_summary["versions"], "locked_at": spec_lock_record.get("locked_at"),
        "config_approval": config_approval_status.get("state"), "config_hash": config_approval_status.get("config_hash") or "",
        "approver_names": config_approval_status.get("approver_names") or [],
        "locked_variant": _locked_variant(workdir),
        "kernel_record": _kernel_record(workdir),
        "hook_faults": _hook_faults(workdir),
        "chain_problems": _chain_problems(workdir),
        "deviations": _deviations(workdir),
        "runslog_repairs": _runslog_repairs(workdir),
        "has_plan": bool(_plan_recorded(workdir)),
    }
    # Phase-8 evidence, when it exists (profile before results, verify after).
    try:
        from . import stage8 as _stage8
        profile = _stage8.load_profile(workdir)
        if isinstance(profile, dict) and profile.get("lock_hash") == spec_lock_record["lock_hash"]:
            expected_fields["profile"] = profile
        verify_record = _stage8.load_verify(workdir)
        if (isinstance(verify_record, dict) and verify_record.get("lock_hash") == spec_lock_record["lock_hash"]
                and verify_record.get("status") == "reproduced within tolerance"):
            expected_fields["verify"] = verify_record
        expected_fields["n_eval_cases"] = len(_stage8.match_evals(workdir))
    except Exception:
        pass
    return expected_fields


def _claimed_label(value: str) -> str | None:
    lowered_value = value.lower()
    matched_labels = [label for label in lockstate.LABELS if label in lowered_value]
    return max(matched_labels, key=len) if matched_labels else None


def _kernel_problems(value: str, kernel_record: dict | None) -> list[str]:
    """Value-check the Kernel row against the kernel record (§8, §10.1b)."""
    from . import kernel as _kernel
    lowered_value = value.lower()
    claims_enforced = "audit+wrapper-enforced" in lowered_value
    if not kernel_record:
        return (["footer kernel claims audit+wrapper-enforced but no verified kernel record backs it"]
                if claims_enforced else [])
    policy = _kernel.record_network_policy(kernel_record)
    problems: list[str] = []
    status_is_trusted = kernel_record.get("status_trusted") is True
    if policy == "audit+wrapper-enforced":
        if not claims_enforced:
            problems.append("footer kernel network policy wrong (expected 'audit+wrapper-enforced')")
    else:
        if claims_enforced or "detect-only" not in lowered_value:
            problems.append(f"footer kernel network policy wrong (expected {policy[:160]})")
        if status_is_trusted:
            for library_name, _detail in _kernel.wrapper_gaps(kernel_record.get("wrappers")):
                if library_name.lower() not in lowered_value:
                    problems.append(f"footer kernel network policy omits unenforced library {library_name!r}")
    env_hash = str(kernel_record.get("environment_hash") or "").lower()
    if env_hash and env_hash[:12] not in lowered_value:
        problems.append(f"footer kernel omits the environment hash (expected {env_hash[:12]})")
    seed = kernel_record.get("seed")
    if isinstance(seed, int) and not isinstance(seed, bool) and not re.search(rf"\bseed\s+{seed}\b", lowered_value):
        problems.append(f"footer kernel omits the seed (expected seed {seed})")
    audit_hook = kernel_record.get("audit_hook")
    if isinstance(audit_hook, str) and audit_hook and audit_hook.lower() not in lowered_value:
        problems.append(f"footer kernel omits the audit-hook status (expected {audit_hook[:60]!r})")
    wrappers = kernel_record.get("wrappers")
    if status_is_trusted and isinstance(wrappers, dict):
        for library_name in sorted(wrappers):
            if str(library_name).lower() not in lowered_value:
                problems.append(f"footer kernel omits wrapper status for {library_name!r}")
    return problems


def check(workdir: Workdir, report_text: str, short: bool = False) -> list[str]:
    expected_values = expected(workdir)
    if expected_values is None:
        return ["no lock: lock the spec (`dda lock`) before writing a report"]
    lock_state, lock_detail, _ = lockstate.quick_status(workdir)
    problems = []
    if lock_state != "valid":
        problems.append(f"lock is not valid ({lock_state}: {lock_detail}); re-lock before reporting")
    fields = extract(report_text)
    if fields is None:
        return problems + ["missing provenance footer (an H2 '## Provenance' section; see `dda footer`)"]
    required = list(SHORT_FIELDS if short else FULL_FIELDS)
    if not short and expected_values.get("has_plan"):
        required.append("deviations")  # required only once a plan yes exists
    problems.extend(_field_presence_problems(fields, required))
    problems.extend(_lock_field_problems(fields, expected_values, short))
    problems.extend(_record_field_problems(fields, expected_values, short))
    problems.extend(_review_field_problems(workdir, fields))
    problems.extend(_phase8_field_problems(fields, expected_values))
    return problems


def _field_presence_problems(fields: dict[str, str], required_fields: list[str]) -> list[str]:
    """Check required fields are present and no field keeps a placeholder; return the problems."""
    problems = []
    for field_name in required_fields:
        if field_name not in fields:
            problems.append(f"footer field missing: {field_name}")
        elif _PLACEHOLDER.match(fields[field_name].strip(" .`*")):
            problems.append(f"footer field empty: {field_name}")
    # Placeholders an author leaves behind (D3): a `<...>` token anywhere in a
    # field, or the hardcoded "K reported", never verify.
    for field_name, raw_value in fields.items():
        if re.search(r"<[^>]*>", raw_value):
            problems.append(f"footer field {field_name} keeps a <placeholder>: {raw_value.strip()[:60]}")
        if "K reported" in raw_value:
            problems.append(f"footer field {field_name} keeps the hardcoded 'K reported' placeholder")
    return problems


def _lock_field_problems(fields: dict[str, str], expected_values: dict, short: bool) -> list[str]:
    """Check lock hash, spec version, lock label, tier and amendments; return the problems."""
    problems = []
    field_value = lambda name: fields.get(name, "")  # noqa: E731
    if field_value("lock hash"):
        hex_tokens = re.findall(r"[0-9a-f]{8,64}", field_value("lock hash").lower())
        if not hex_tokens or not expected_values["lock_hash"].startswith(hex_tokens[0]):
            problems.append(f"footer lock hash wrong (expected {expected_values['lock_hash'][:12]})")
    if field_value("spec version") and not re.search(rf"\bv{expected_values['version']}\b", field_value("spec version")):
        problems.append(f"footer spec version wrong (expected v{expected_values['version']})")
    if field_value("lock label") and _claimed_label(field_value("lock label")) != expected_values["label"]:
        problems.append(f"footer lock label wrong (expected '{expected_values['label']}')")
    if not short and field_value("tier") and expected_values["tier"] and expected_values["tier"] not in field_value("tier"):
        problems.append(f"footer tier wrong (expected {expected_values['tier']})")
    if field_value("amendments"):
        amendment_counts = [int(n) for n in re.findall(r"\d+", field_value("amendments"))]
        if len(amendment_counts) < 2 or amendment_counts[0] != expected_values["amendments"] or amendment_counts[1] != expected_values["post_data_amendments"]:
            problems.append(f"footer amendments wrong (expected {expected_values['amendments']} total, "
                            f"{expected_values['post_data_amendments']} post-data)")
    return problems


def _record_field_problems(fields: dict[str, str], expected_values: dict, short: bool) -> list[str]:
    """Check variants, hook faults, chain status, deviations, pins and short-mode sources; return the problems."""
    problems = []
    field_value = lambda name: fields.get(name, "")  # noqa: E731
    if field_value("variants"):
        variant_counts = re.findall(r"\d+", field_value("variants"))
        if not variant_counts or int(variant_counts[0]) != expected_values["n_tried"]:
            problems.append(f"footer variants wrong (expected {expected_values['n_tried']} tried, incl. spec versions)")
        locked_variant = expected_values.get("locked_variant") or "none marked"
        if locked_variant.lower() not in field_value("variants").lower():
            problems.append(f"footer variants omits the marked locked variant "
                            f"(expected {locked_variant!r})")
    hook_faults = expected_values.get("hook_faults") or []
    if field_value("hook faults"):
        claimed_faults = field_value("hook faults").strip()
        if hook_faults and re.match(r"^(none|no)\b", claimed_faults, re.IGNORECASE):
            problems.append(f"footer hook faults says none but {len(hook_faults)} fault(s) are recorded: "
                            f"{hook_faults[0][:80]}")
        elif hook_faults:
            fault_counts = re.findall(r"\d+", claimed_faults)
            if not fault_counts or int(fault_counts[0]) != len(hook_faults):
                problems.append(f"footer hook faults wrong (expected {len(hook_faults)} recorded)")
    if field_value("chain status") and expected_values.get("chain_problems"):
        if "verified" in field_value("chain status").lower():
            problems.append(f"footer chain status says verified but {len(expected_values['chain_problems'])} "
                            f"problem(s) are recorded: {expected_values['chain_problems'][0][:80]}")
    plan_deviations = expected_values.get("deviations") or []
    if field_value("deviations"):
        deviation_counts = re.findall(r"\d+", field_value("deviations"))
        if not deviation_counts or int(deviation_counts[0]) != len(plan_deviations):
            problems.append(f"footer deviations wrong (expected {len(plan_deviations)} logged)")
    if field_value("definitions"):
        pins = sorted(set(re.findall(r"[a-z][a-z0-9_\-]*@[0-9][0-9A-Za-z.\-]*#[0-9a-f]+", field_value("definitions"))))
        if pins != expected_values["pins"]:
            problems.append(f"footer definition pins wrong (expected {', '.join(expected_values['pins']) or 'none'})")
    if short and field_value("sources"):
        named_aliases = sorted(a for a in expected_values["aliases"] if re.search(rf"(?<![\w-]){re.escape(a)}(?![\w-])", field_value("sources")))
        if named_aliases != expected_values["aliases"]:
            problems.append(f"footer sources wrong (expected {', '.join(expected_values['aliases'])})")
    return problems


def _review_field_problems(workdir: Workdir, fields: dict[str, str]) -> list[str]:
    """Check the review field names recorded goldfish calls or self re-reads; return the problems."""
    problems = []
    # Review names every recorded round's request id (§5.0 Recording): a
    # stale skeleton that names one id — or just the word "round" — must
    # not verify once more calls exist.
    try:
        from . import review as _review
        goldfish_calls = [call_record for call_record in _review.existing_calls(workdir, "teardown")
                         + _review.existing_calls(workdir, "post-result")
                         if call_record.get("provider_request_id")]
    except Exception:
        goldfish_calls = []
    if goldfish_calls:
        review_text = (fields.get("review", "") or "").lower()
        missing_request_ids = [str(call_record.get("provider_request_id"))
                   for call_record in goldfish_calls
                   if str(call_record.get("provider_request_id") or "").lower() not in review_text]
        if missing_request_ids:
            problems.append("footer review omits recorded goldfish request id(s) "
                            f"{', '.join(missing_request_ids[:4])} "
                            f"({len(goldfish_calls)} call(s) in reviews/goldfish/): "
                            "name every round's request id and model (§5.0 Recording)")
    else:
        try:
            self_review_dir = workdir.analysis / "reviews" / "self"
            has_self_reviews = bool(self_review_dir.is_dir() and (any(self_review_dir.glob("teardown-round*.md"))
                                                  or any(self_review_dir.glob("post-result-round*.md"))))
        except OSError:
            has_self_reviews = False
        if has_self_reviews and "self" not in (fields.get("review", "") or "").lower():
            problems.append("footer review omits recorded self re-reads "
                            "(reviews/self/): say who reviewed (§5.0)")
    return problems


def _phase8_field_problems(fields: dict[str, str], expected_values: dict) -> list[str]:
    """Check data, kernel, reproduce and correction evals against recorded evidence; return the problems."""
    problems = []
    field_value = lambda name: fields.get(name, "")  # noqa: E731
    # Phase-8 recomputes: data names every profiled alias + snapshot hash;
    # kernel names a replay env hash; reproduce names the locked variant and
    # `dda verify`; correction evals names the matched count.
    profile = expected_values.get("profile")
    if profile and field_value("data"):
        data_field_lower = field_value("data").lower()
        for alias in sorted((profile.get("aliases") or {})):
            alias_profile = (profile["aliases"] or {})[alias]
            if alias.lower() not in data_field_lower:
                problems.append(f"footer data omits profiled source {alias!r}")
            if alias_profile.get("kind") == "snapshot" and alias_profile.get("combined"):
                if str(alias_profile["combined"])[:12].lower() not in data_field_lower:
                    problems.append(f"footer data omits snapshot hash for {alias!r} "
                                    f"(expected {str(alias_profile['combined'])[:12]})")
    verify_record = expected_values.get("verify")
    if verify_record and field_value("kernel"):
        replay_env_hashes = {(replay.get("env_hash") or "")[:12].lower() for replay in verify_record.get("replays", []) if replay.get("env_hash")}
        if replay_env_hashes and not any(e in field_value("kernel").lower() for e in replay_env_hashes):
            problems.append(f"footer kernel omits the replay environment hash "
                            f"(expected one of {', '.join(sorted(replay_env_hashes))})")
    if field_value("kernel"):
        problems.extend(_kernel_problems(field_value("kernel"), expected_values.get("kernel_record")))
    if verify_record and field_value("reproduce"):
        reproduce_field_lower = field_value("reproduce").lower()
        if str(verify_record.get("variant", "")).lower() not in reproduce_field_lower:
            problems.append(f"footer reproduce omits the locked variant {verify_record.get('variant')!r}")
        if "dda verify" not in reproduce_field_lower:
            problems.append("footer reproduce omits the `dda verify` replay command")
    if expected_values.get("n_eval_cases") and field_value("correction evals"):
        eval_count_match = re.search(r"(\d+)\s+matched", field_value("correction evals"))
        if not eval_count_match or int(eval_count_match.group(1)) != expected_values["n_eval_cases"]:
            problems.append(f"footer correction evals wrong (expected {expected_values['n_eval_cases']} matched)")
    return problems


def _skeleton_question(workdir: Workdir) -> str:
    """Question default for a fresh skeleton: the locked spec's Question section."""
    try:
        sections = lockhash.parse_sections(read_text_lf(workdir.spec_path))
        question_text = " ".join(sections.get("Question", "").split())
        if question_text:
            return question_text if len(question_text) <= 300 else question_text[:297] + "..."
    except Exception:
        pass
    return "see report body"


def skeleton(workdir: Workdir, short: bool = False) -> str:
    expected_values = expected(workdir)
    if expected_values is None:
        return ""
    data_default = "aggregates only; no row values quoted"
    kernel_default = "see report body"
    reproduce_default = "see report body"
    evals_default = "none"

    def _kernel_bits(kernel_record: dict) -> str:
        from . import kernel as _kernel
        status_is_trusted = kernel_record.get("status_trusted") is True
        wrappers = kernel_record.get("wrappers")
        wrappers_text = (", ".join(f"{k} {v}" for k, v in sorted(wrappers.items()))
                    if status_is_trusted and isinstance(wrappers, dict) else str(wrappers))
        return (f"env {str(kernel_record.get('environment_hash') or '')[:12]}; seed {kernel_record.get('seed')}; "
                f"audit hook {kernel_record.get('audit_hook')}; "
                f"network policy: {_kernel.record_network_policy(kernel_record)}; wrappers: {wrappers_text}")

    kernel_record = expected_values.get("kernel_record")
    profile = expected_values.get("profile")
    if profile and not short:
        source_summaries = []
        for alias in sorted((profile.get("aliases") or {})):
            alias_profile = (profile["aliases"] or {})[alias]
            if alias_profile.get("kind") == "live-only":
                source_summaries.append(f"{alias}: live-only fingerprint (no materialized snapshot)")
            else:
                files = ", ".join(f"{file_entry['rel']} sha256 {str(file_entry.get('sha256'))[:12]}"
                                  for file_entry in sorted((alias_profile.get("files") or {}).values(),
                                                  key=lambda entry: entry.get("rel") or ""))
                source_summaries.append(f"{alias}@{alias_profile.get('asof')}: combined {str(alias_profile.get('combined'))[:12]} ({files})")
        data_default = "aggregates only (no rows/samples). " + "; ".join(source_summaries)
    verify_record = expected_values.get("verify")
    if verify_record and not short:
        replay_env_hashes = sorted({(replay.get("env_hash") or "")[:12] for replay in verify_record.get("replays", []) if replay.get("env_hash")})
        kernel_default = (f"fresh-kernel double replay of locked variant {verify_record.get('variant')!r} "
                          f"(env {', '.join(replay_env_hashes)}; {verify_record.get('stdout_note', '')}; "
                          f"{_kernel_bits(kernel_record) if kernel_record else 'see report body'})".rstrip())
        reproduce_default = (f"locked variant `{verify_record.get('variant')}` — rerun `dda verify` "
                             "in this workdir (fresh kernel against the profile snapshot)")
        evals_default = f"{verify_record.get('evals_matched', 0)} matched, {verify_record.get('evals_passed', 0)} passed (see verify.md)"
    elif expected_values.get("n_eval_cases") and not short:
        evals_default = f"{expected_values['n_eval_cases']} matched (run `dda verify` to execute checks)"
    if kernel_record and not short and not verify_record:
        kernel_default = _kernel_bits(kernel_record)
    try:
        from . import approvals as _approvals_channels
        recorded_approvals = [f"{approval_record['kind']} {(approval_record.get('digest') or '')[:12]}: chat yes from "
                    f"{approval_record.get('who') or 'unrecorded'} at {approval_record.get('when') or 'time unrecorded'}"
                    for approval_record in _approvals_channels.recorded_approvals(workdir)]
    except Exception:
        recorded_approvals = []
    yes_summary = "; ".join(recorded_approvals) if recorded_approvals else "none recorded"
    hook_faults = expected_values.get("hook_faults") or []
    runslog_repairs = expected_values.get("runslog_repairs") or []
    chain_problems = expected_values.get("chain_problems") or []
    locked_variant = expected_values.get("locked_variant") or "none marked"
    hook_faults_text = (f"{len(hook_faults)} recorded — {'; '.join(hook_faults[:2])}" if hook_faults
                        else "none recorded")
    if runslog_repairs:
        # A repaired dangling `seen` is no longer a fault, but the footer must
        # still disclose it (§6.8 repair path).
        hook_faults_text += (f"; {len(runslog_repairs)} repaired ("
                             + "; ".join(f"{repair.get('call')}: {str((repair.get('repaired') or {}).get('why') or '')[:60]}"
                                         for repair in runslog_repairs[:2]) + ")")
    field_values = {
        "tier": expected_values["tier"] or "", "spec version": f"v{expected_values['version']}", "lock hash": expected_values["lock_hash"][:12],
        "lock timestamp": expected_values["locked_at"] or "", "lock label": expected_values["label"],
        "amendments": f"{expected_values['amendments']} ({expected_values['post_data_amendments']} post-data)",
        "variants": f"{expected_values['n_tried']} tried (incl. spec versions), locked variant {locked_variant}",
        "definitions": ", ".join(expected_values["pins"]) or "none", "sources": ", ".join(expected_values["aliases"]),
        "review": (f"config approval: {expected_values['config_approval'] or 'unknown'} "
                   f"({(expected_values['config_hash'] or '')[:12]}); "
                   f"goldfish: {review_summary(workdir)}"),
        "approvals": (f"config {(expected_values['config_hash'] or '')[:12]}: {expected_values['config_approval'] or 'unknown'}; "
                      f"chat yes on record — {yes_summary}"),
        # Author-filled fields: fillable non-empty defaults so a fresh skeleton
        # verifies; the author replaces them with the report's real content.
        "question": _skeleton_question(workdir),
        "data": data_default,
        "kernel": kernel_default,
        "reproduce": reproduce_default,
        "correction evals": evals_default,
        "hook faults": hook_faults_text,
        "chain status": ("verified" if not chain_problems
                         else f"{len(chain_problems)} problem(s) — {chain_problems[0][:120]}"),
        "deviations": f"{len(expected_values.get('deviations') or [])} logged",
        "caveats": "see report body",
        "generated": expected_values["locked_at"] or "unknown",
    }
    fields = list(SHORT_FIELDS if short else FULL_FIELDS)
    if not short:
        caveats_index = fields.index("caveats")
        fields[caveats_index:caveats_index] = ["chain status", "deviations"]
    return "## Provenance\n\n" + "\n".join(f"- **{f.capitalize()}:** {field_values.get(f, '')}" for f in fields) + "\n"


def is_short_target(path: Path | str) -> bool:
    return str(path).replace("\\", "/").lower().endswith("/.analysis/answer.md")


def is_short_footer(text: str) -> bool:
    """True when the Provenance section carries only glance fields, i.e. it is
    a stamp `dda report` (or `dda footer --short`) wrote, not an author's full
    footer. A stale stamp is re-stamped from evidence; a full one that fails
    `check` is still refused as forged."""
    fields = extract(text) or {}
    return bool(fields) and set(fields) <= set(SHORT_FIELDS)


__all__ = ["check", "extract", "remove_footer", "replace_footer", "skeleton", "expected",
           "is_short_footer", "is_short_target", "FULL_FIELDS", "SHORT_FIELDS"]
