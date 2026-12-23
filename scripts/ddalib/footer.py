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


def review_summary(wd: Workdir) -> str:
    """One-line review state for the footer skeleton: recorded goldfish calls
    (request ids + models) or recorded self re-reads, else none. Imported
    lazily by footer to avoid a cycle (review imports ledger only).

    Self re-reads are files, not lineage events, so presence here is a
    content read (non-blank body counts) — no filesystem stat, no mtimes.
    Round names accept the ``@N`` epoch suffix re-due after a post-data
    amendment (M2), matching the gate's own round matching.
    """
    from . import review as _review
    try:
        summary = _review.review_summary(wd)
    except Exception:
        return "none recorded"
    try:
        selfdir = wd.analysis / "reviews" / "self"
        for stage, label in (("teardown", None), ("post-result", "post-result")):
            rounds = set()
            if selfdir.is_dir():
                for p in selfdir.glob(f"{stage}-round*.md"):
                    m = re.match(rf"^{stage}-round([0-9]+[a-z]?(?:@\d+)?)(?:-.*)?\.md$", p.name)
                    if not m:
                        continue
                    try:
                        body = p.read_text(encoding="utf-8")
                    except OSError:
                        continue
                    if body.strip():
                        rounds.add(m.group(1))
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
    out, pos = [], 0
    while pos < len(text):
        m = _EOL_RE.search(text, pos)
        stop = m.start() if m else len(text)
        end = m.end() if m else len(text)
        out.append((pos, end, text[pos:stop]))
        pos = end
    return out


def _provenance_span(text: str) -> tuple[int, int] | None:
    """(start, end) character offsets of the Provenance section: from its
    heading line up to the next Markdown H1/H2 heading line, or EOF."""
    lines = _lines(text)
    start = next((k for k, (_, _, line) in enumerate(lines)
                  if _PROVENANCE_HEADING_RE.match(line)), None)
    if start is None:
        return None
    for k in range(start + 1, len(lines)):
        if _NEXT_SECTION_RE.match(lines[k][2]):
            return lines[start][0], lines[k][0]
    return lines[start][0], len(text)


def _eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def remove_footer(text: str) -> str:
    """Cut only the Provenance section (heading up to the next H1/H2 heading),
    leaving every byte before and after it untouched (EOLs included)."""
    span = _provenance_span(text)
    if span is None:
        return text
    i, j = span
    before, after = text[:i], text[j:]
    if not before.strip():
        return after
    eol = _eol(text)
    if not after:
        return before.rstrip("\r\n") + eol
    return before.rstrip("\r\n") + eol * 2 + after


def replace_footer(text: str, new_footer: str) -> str:
    """Replace only the Provenance section (heading up to the next H1/H2
    heading) with `new_footer`, leaving every byte after it in place
    byte-for-byte; the new footer takes the document's own line ending.
    Appends `new_footer` when no Provenance section exists."""
    eol = _eol(text)
    new = new_footer.replace("\r\n", "\n").replace("\n", eol).rstrip("\r\n")
    span = _provenance_span(text)
    if span is None:
        base = text.rstrip("\r\n")
        return (base + eol * 2 + new + eol) if base else new + eol
    i, j = span
    before, after = text[:i].rstrip("\r\n"), text[j:]
    head = (before + eol * 2 + new + eol) if before else new + eol
    if not after:
        return head
    return head + eol + after


def extract(text: str) -> dict[str, str] | None:
    span = _provenance_span(text)
    if span is None:
        return None
    body = text[span[0]:span[1]].replace("\r\n", "\n").replace("\r", "\n")
    fields: dict[str, str] = {}
    for line in body.split("\n")[1:]:
        m = _FIELD_RE.match(line)
        if m:
            fields[m.group(1).strip().lower()] = m.group(2).strip()
    return fields


def _locked_variant(wd: Workdir) -> str:
    try:
        from . import kernel as _kernel
        return _kernel.locked_variant_id(wd) or ""
    except Exception:
        return ""


def _kernel_record(wd: Workdir) -> dict | None:
    try:
        from . import kernel as _kernel
        return _kernel.reference_kernel_record(wd)
    except Exception:
        return None


def _hook_faults(wd: Workdir) -> list[str]:
    try:
        return ledger.hook_faults(wd)
    except Exception:
        return []


def _chain_problems(wd: Workdir) -> list[str]:
    try:
        problems, _ = ledger.verify_all(wd, merge=False)
        return problems
    except Exception:
        return []


def _deviations(wd: Workdir) -> list[dict]:
    try:
        from . import deviations as _deviations
        return _deviations.read(wd)
    except Exception:
        return []


def _runslog_repairs(wd: Workdir) -> list[dict]:
    try:
        return ledger.repaired_runslog_calls(wd)
    except Exception:
        return []


def _plan_recorded(wd: Workdir) -> bool:
    try:
        from . import approvals as _approvals
        return bool(_approvals.current_digest(wd, "plan"))
    except Exception:
        return False


def expected(wd: Workdir) -> dict | None:
    lock = lockstate.read_lock(wd)
    if not lock:
        return None
    summ = ledger.ledger_summary(wd)
    tried = {r.get("variant") for r in chain.read_records(ledger.specs_tried(wd))
             if r.get("type", "variant") == "variant" and r.get("variant")}
    from . import approvals as _approvals
    cfg_status = _approvals.config_status(wd)
    exp = {
        "lock_hash": lock["lock_hash"], "version": lock["version"], "label": summ["effective_label"] or lock["label"],
        "tier": lock.get("tier"), "pins": sorted(lock.get("pins") or []), "aliases": sorted(lock.get("aliases") or []),
        "amendments": summ["amendments"], "post_data_amendments": summ["post_data_amendments"],
        "n_tried": len(tried) + summ["versions"], "locked_at": lock.get("locked_at"),
        "config_approval": cfg_status.get("state"), "config_hash": cfg_status.get("config_hash") or "",
        "approver_names": cfg_status.get("approver_names") or [],
        "locked_variant": _locked_variant(wd),
        "kernel_record": _kernel_record(wd),
        "hook_faults": _hook_faults(wd),
        "chain_problems": _chain_problems(wd),
        "deviations": _deviations(wd),
        "runslog_repairs": _runslog_repairs(wd),
        "has_plan": bool(_plan_recorded(wd)),
    }
    # Phase-8 evidence, when it exists (profile before results, verify after).
    try:
        from . import stage8 as _stage8
        prof = _stage8.load_profile(wd)
        if isinstance(prof, dict) and prof.get("lock_hash") == lock["lock_hash"]:
            exp["profile"] = prof
        ver = _stage8.load_verify(wd)
        if (isinstance(ver, dict) and ver.get("lock_hash") == lock["lock_hash"]
                and ver.get("status") == "reproduced within tolerance"):
            exp["verify"] = ver
        exp["n_eval_cases"] = len(_stage8.match_evals(wd))
    except Exception:
        pass
    return exp


def _claimed_label(value: str) -> str | None:
    v = value.lower()
    found = [l for l in lockstate.LABELS if l in v]
    return max(found, key=len) if found else None


def _kernel_problems(value: str, rec: dict | None) -> list[str]:
    """Value-check the Kernel row against the kernel record (§8, §10.1b)."""
    from . import kernel as _kernel
    low = value.lower()
    claims_enforced = "audit+wrapper-enforced" in low
    if not rec:
        return (["footer kernel claims audit+wrapper-enforced but no verified kernel record backs it"]
                if claims_enforced else [])
    policy = _kernel.record_network_policy(rec)
    problems: list[str] = []
    trusted = rec.get("status_trusted") is True
    if policy == "audit+wrapper-enforced":
        if not claims_enforced:
            problems.append("footer kernel network policy wrong (expected 'audit+wrapper-enforced')")
    else:
        if claims_enforced or "detect-only" not in low:
            problems.append(f"footer kernel network policy wrong (expected {policy[:160]})")
        if trusted:
            for lib, _detail in _kernel.wrapper_gaps(rec.get("wrappers")):
                if lib.lower() not in low:
                    problems.append(f"footer kernel network policy omits unenforced library {lib!r}")
    env = str(rec.get("environment_hash") or "").lower()
    if env and env[:12] not in low:
        problems.append(f"footer kernel omits the environment hash (expected {env[:12]})")
    seed = rec.get("seed")
    if isinstance(seed, int) and not isinstance(seed, bool) and not re.search(rf"\bseed\s+{seed}\b", low):
        problems.append(f"footer kernel omits the seed (expected seed {seed})")
    hook = rec.get("audit_hook")
    if isinstance(hook, str) and hook and hook.lower() not in low:
        problems.append(f"footer kernel omits the audit-hook status (expected {hook[:60]!r})")
    wrappers = rec.get("wrappers")
    if trusted and isinstance(wrappers, dict):
        for lib in sorted(wrappers):
            if str(lib).lower() not in low:
                problems.append(f"footer kernel omits wrapper status for {lib!r}")
    return problems


def check(wd: Workdir, text: str, short: bool = False) -> list[str]:
    exp = expected(wd)
    if exp is None:
        return ["no lock: lock the spec (`dda lock`) before writing a report"]
    state, detail, _ = lockstate.quick_status(wd)
    problems = []
    if state != "valid":
        problems.append(f"lock is not valid ({state}: {detail}); re-lock before reporting")
    fields = extract(text)
    if fields is None:
        return problems + ["missing provenance footer (an H2 '## Provenance' section; see `dda footer`)"]
    required = list(SHORT_FIELDS if short else FULL_FIELDS)
    if not short and exp.get("has_plan"):
        required.append("deviations")  # required only once a plan yes exists
    for f in required:
        if f not in fields:
            problems.append(f"footer field missing: {f}")
        elif _PLACEHOLDER.match(fields[f].strip(" .`*")):
            problems.append(f"footer field empty: {f}")
    # Placeholders an author leaves behind (D3): a `<...>` token anywhere in a
    # field, or the hardcoded "K reported", never verify.
    for f, val in fields.items():
        if re.search(r"<[^>]*>", val):
            problems.append(f"footer field {f} keeps a <placeholder>: {val.strip()[:60]}")
        if "K reported" in val:
            problems.append(f"footer field {f} keeps the hardcoded 'K reported' placeholder")
    g = lambda k: fields.get(k, "")  # noqa: E731
    if g("lock hash"):
        hx = re.findall(r"[0-9a-f]{8,64}", g("lock hash").lower())
        if not hx or not exp["lock_hash"].startswith(hx[0]):
            problems.append(f"footer lock hash wrong (expected {exp['lock_hash'][:12]})")
    if g("spec version") and not re.search(rf"\bv{exp['version']}\b", g("spec version")):
        problems.append(f"footer spec version wrong (expected v{exp['version']})")
    if g("lock label") and _claimed_label(g("lock label")) != exp["label"]:
        problems.append(f"footer lock label wrong (expected '{exp['label']}')")
    if not short and g("tier") and exp["tier"] and exp["tier"] not in g("tier"):
        problems.append(f"footer tier wrong (expected {exp['tier']})")
    if g("amendments"):
        nums = [int(n) for n in re.findall(r"\d+", g("amendments"))]
        if len(nums) < 2 or nums[0] != exp["amendments"] or nums[1] != exp["post_data_amendments"]:
            problems.append(f"footer amendments wrong (expected {exp['amendments']} total, "
                            f"{exp['post_data_amendments']} post-data)")
    if g("variants"):
        nums = re.findall(r"\d+", g("variants"))
        if not nums or int(nums[0]) != exp["n_tried"]:
            problems.append(f"footer variants wrong (expected {exp['n_tried']} tried, incl. spec versions)")
        lockvar = exp.get("locked_variant") or "none marked"
        if lockvar.lower() not in g("variants").lower():
            problems.append(f"footer variants omits the marked locked variant "
                            f"(expected {lockvar!r})")
    faults = exp.get("hook_faults") or []
    if g("hook faults"):
        claimed = g("hook faults").strip()
        if faults and re.match(r"^(none|no)\b", claimed, re.IGNORECASE):
            problems.append(f"footer hook faults says none but {len(faults)} fault(s) are recorded: "
                            f"{faults[0][:80]}")
        elif faults:
            nums = re.findall(r"\d+", claimed)
            if not nums or int(nums[0]) != len(faults):
                problems.append(f"footer hook faults wrong (expected {len(faults)} recorded)")
    if g("chain status") and exp.get("chain_problems"):
        if "verified" in g("chain status").lower():
            problems.append(f"footer chain status says verified but {len(exp['chain_problems'])} "
                            f"problem(s) are recorded: {exp['chain_problems'][0][:80]}")
    plan_devs = exp.get("deviations") or []
    if g("deviations"):
        nums = re.findall(r"\d+", g("deviations"))
        if not nums or int(nums[0]) != len(plan_devs):
            problems.append(f"footer deviations wrong (expected {len(plan_devs)} logged)")
    if g("definitions"):
        pins = sorted(set(re.findall(r"[a-z][a-z0-9_\-]*@[0-9][0-9A-Za-z.\-]*#[0-9a-f]+", g("definitions"))))
        if pins != exp["pins"]:
            problems.append(f"footer definition pins wrong (expected {', '.join(exp['pins']) or 'none'})")
    if short and g("sources"):
        named = sorted(a for a in exp["aliases"] if re.search(rf"(?<![\w-]){re.escape(a)}(?![\w-])", g("sources")))
        if named != exp["aliases"]:
            problems.append(f"footer sources wrong (expected {', '.join(exp['aliases'])})")
    # Review names every recorded round's request id (§5.0 Recording): a
    # stale skeleton that names one id — or just the word "round" — must
    # not verify once more calls exist.
    try:
        from . import review as _review
        goldfish_recs = [r for r in _review.existing_calls(wd, "teardown")
                         + _review.existing_calls(wd, "post-result")
                         if r.get("provider_request_id")]
    except Exception:
        goldfish_recs = []
    if goldfish_recs:
        text = (fields.get("review", "") or "").lower()
        missing = [str(r.get("provider_request_id"))
                   for r in goldfish_recs
                   if str(r.get("provider_request_id") or "").lower() not in text]
        if missing:
            problems.append("footer review omits recorded goldfish request id(s) "
                            f"{', '.join(missing[:4])} "
                            f"({len(goldfish_recs)} call(s) in reviews/goldfish/): "
                            "name every round's request id and model (§5.0 Recording)")
    else:
        try:
            selfdir = wd.analysis / "reviews" / "self"
            has_self = bool(selfdir.is_dir() and (any(selfdir.glob("teardown-round*.md"))
                                                  or any(selfdir.glob("post-result-round*.md"))))
        except OSError:
            has_self = False
        if has_self and "self" not in (fields.get("review", "") or "").lower():
            problems.append("footer review omits recorded self re-reads "
                            "(reviews/self/): say who reviewed (§5.0)")
    # Phase-8 recomputes: data names every profiled alias + snapshot hash;
    # kernel names a replay env hash; reproduce names the locked variant and
    # `dda verify`; correction evals names the matched count.
    prof = exp.get("profile")
    if prof and g("data"):
        dl = g("data").lower()
        for alias in sorted((prof.get("aliases") or {})):
            r = (prof["aliases"] or {})[alias]
            if alias.lower() not in dl:
                problems.append(f"footer data omits profiled source {alias!r}")
            if r.get("kind") == "snapshot" and r.get("combined"):
                if str(r["combined"])[:12].lower() not in dl:
                    problems.append(f"footer data omits snapshot hash for {alias!r} "
                                    f"(expected {str(r['combined'])[:12]})")
    ver = exp.get("verify")
    if ver and g("kernel"):
        envs = {(rp.get("env_hash") or "")[:12].lower() for rp in ver.get("replays", []) if rp.get("env_hash")}
        if envs and not any(e in g("kernel").lower() for e in envs):
            problems.append(f"footer kernel omits the replay environment hash "
                            f"(expected one of {', '.join(sorted(envs))})")
    if g("kernel"):
        problems.extend(_kernel_problems(g("kernel"), exp.get("kernel_record")))
    if ver and g("reproduce"):
        rl = g("reproduce").lower()
        if str(ver.get("variant", "")).lower() not in rl:
            problems.append(f"footer reproduce omits the locked variant {ver.get('variant')!r}")
        if "dda verify" not in rl:
            problems.append("footer reproduce omits the `dda verify` replay command")
    if exp.get("n_eval_cases") and g("correction evals"):
        m = re.search(r"(\d+)\s+matched", g("correction evals"))
        if not m or int(m.group(1)) != exp["n_eval_cases"]:
            problems.append(f"footer correction evals wrong (expected {exp['n_eval_cases']} matched)")
    return problems


def _skeleton_question(wd: Workdir) -> str:
    """Question default for a fresh skeleton: the locked spec's Question section."""
    try:
        sections = lockhash.parse_sections(read_text_lf(wd.spec_path))
        q = " ".join(sections.get("Question", "").split())
        if q:
            return q if len(q) <= 300 else q[:297] + "..."
    except Exception:
        pass
    return "see report body"


def skeleton(wd: Workdir, short: bool = False) -> str:
    exp = expected(wd)
    if exp is None:
        return ""
    data_default = "aggregates only; no row values quoted"
    kernel_default = "see report body"
    reproduce_default = "see report body"
    evals_default = "none"

    def _kernel_bits(rec: dict) -> str:
        from . import kernel as _kernel
        trusted = rec.get("status_trusted") is True
        wrappers = rec.get("wrappers")
        wrap_txt = (", ".join(f"{k} {v}" for k, v in sorted(wrappers.items()))
                    if trusted and isinstance(wrappers, dict) else str(wrappers))
        return (f"env {str(rec.get('environment_hash') or '')[:12]}; seed {rec.get('seed')}; "
                f"audit hook {rec.get('audit_hook')}; "
                f"network policy: {_kernel.record_network_policy(rec)}; wrappers: {wrap_txt}")

    krec = exp.get("kernel_record")
    prof = exp.get("profile")
    if prof and not short:
        bits = []
        for alias in sorted((prof.get("aliases") or {})):
            r = (prof["aliases"] or {})[alias]
            if r.get("kind") == "live-only":
                bits.append(f"{alias}: live-only fingerprint (no materialized snapshot)")
            else:
                files = ", ".join(f"{f['rel']} sha256 {str(f.get('sha256'))[:12]}"
                                  for f in sorted((r.get("files") or {}).values(),
                                                  key=lambda f: f.get("rel") or ""))
                bits.append(f"{alias}@{r.get('asof')}: combined {str(r.get('combined'))[:12]} ({files})")
        data_default = "aggregates only (no rows/samples). " + "; ".join(bits)
    ver = exp.get("verify")
    if ver and not short:
        envs = sorted({(rp.get("env_hash") or "")[:12] for rp in ver.get("replays", []) if rp.get("env_hash")})
        kernel_default = (f"fresh-kernel double replay of locked variant {ver.get('variant')!r} "
                          f"(env {', '.join(envs)}; {ver.get('stdout_note', '')}; "
                          f"{_kernel_bits(krec) if krec else 'see report body'})".rstrip())
        reproduce_default = (f"locked variant `{ver.get('variant')}` — rerun `dda verify` "
                             "in this workdir (fresh kernel against the profile snapshot)")
        evals_default = f"{ver.get('evals_matched', 0)} matched, {ver.get('evals_passed', 0)} passed (see verify.md)"
    elif exp.get("n_eval_cases") and not short:
        evals_default = f"{exp['n_eval_cases']} matched (run `dda verify` to execute checks)"
    if krec and not short and not ver:
        kernel_default = _kernel_bits(krec)
    try:
        from . import approvals as _approvals_channels
        recorded = [f"{v['kind']} {(v.get('digest') or '')[:12]}: chat yes from "
                    f"{v.get('who') or 'unrecorded'} at {v.get('when') or 'time unrecorded'}"
                    for v in _approvals_channels.recorded_approvals(wd)]
    except Exception:
        recorded = []
    yes_summary = "; ".join(recorded) if recorded else "none recorded"
    faults = exp.get("hook_faults") or []
    repairs = exp.get("runslog_repairs") or []
    chain_problems = exp.get("chain_problems") or []
    locked_var = exp.get("locked_variant") or "none marked"
    hook_faults_text = (f"{len(faults)} recorded — {'; '.join(faults[:2])}" if faults
                        else "none recorded")
    if repairs:
        # A repaired dangling `seen` is no longer a fault, but the footer must
        # still disclose it (§6.8 repair path).
        hook_faults_text += (f"; {len(repairs)} repaired ("
                             + "; ".join(f"{r.get('call')}: {str((r.get('repaired') or {}).get('why') or '')[:60]}"
                                         for r in repairs[:2]) + ")")
    known = {
        "tier": exp["tier"] or "", "spec version": f"v{exp['version']}", "lock hash": exp["lock_hash"][:12],
        "lock timestamp": exp["locked_at"] or "", "lock label": exp["label"],
        "amendments": f"{exp['amendments']} ({exp['post_data_amendments']} post-data)",
        "variants": f"{exp['n_tried']} tried (incl. spec versions), locked variant {locked_var}",
        "definitions": ", ".join(exp["pins"]) or "none", "sources": ", ".join(exp["aliases"]),
        "review": (f"config approval: {exp['config_approval'] or 'unknown'} "
                   f"({(exp['config_hash'] or '')[:12]}); "
                   f"goldfish: {review_summary(wd)}"),
        "approvals": (f"config {(exp['config_hash'] or '')[:12]}: {exp['config_approval'] or 'unknown'}; "
                      f"chat yes on record — {yes_summary}"),
        # Author-filled fields: fillable non-empty defaults so a fresh skeleton
        # verifies; the author replaces them with the report's real content.
        "question": _skeleton_question(wd),
        "data": data_default,
        "kernel": kernel_default,
        "reproduce": reproduce_default,
        "correction evals": evals_default,
        "hook faults": hook_faults_text,
        "chain status": ("verified" if not chain_problems
                         else f"{len(chain_problems)} problem(s) — {chain_problems[0][:120]}"),
        "deviations": f"{len(exp.get('deviations') or [])} logged",
        "caveats": "see report body",
        "generated": exp["locked_at"] or "unknown",
    }
    fields = list(SHORT_FIELDS if short else FULL_FIELDS)
    if not short:
        i = fields.index("caveats")
        fields[i:i] = ["chain status", "deviations"]
    return "## Provenance\n\n" + "\n".join(f"- **{f.capitalize()}:** {known.get(f, '')}" for f in fields) + "\n"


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
