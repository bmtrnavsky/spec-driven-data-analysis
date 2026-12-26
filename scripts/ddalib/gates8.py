"""Gates G2, G5, G7 (SPEC §3, §14 item 8).

G2 (tier): rung and tier declared, PII/rung overrides, tier triggers from
§2.2, and human tier confirmation when required. G5 (profile): a snapshot
or fingerprint recorded per source (§10.3), schema compared with declared
expectations, snapshot integrity. G7 (verify/reproduce): the locked variant
reproduces from its saved script in a fresh kernel within the declared
tolerance against the snapshot, drift recorded, matched correction evals
pass, post-result goldfish rounds recorded (§5.2).
"""
from __future__ import annotations

import re
from pathlib import Path

from . import ledger, lockhash, lockstate, review
from . import stage8
from .layout import DdaError, Workdir, load_config

STAGE_POST_RESULT = "post-result"

TIER_RANK = {"EXPLORE": 0, "DECIDE": 1, "PUBLISH": 2}

DECISION_NONE_RE = re.compile(r"\s*none\s*(?:\u2014|-|–)?:?\s*explore\s*$", re.IGNORECASE)
TOPIC_TRIGGER_RE = re.compile(r"\b(money|trad(?:e|ing)|health(?:care|y)?|medical|patient(?:s)?|diagnos(?:is|es|tic)?|clinic(?:al)?|hospital(?:s)?|disease(?:s)?|drug(?:s)?|treatment(?:s)?)\b",
                              re.IGNORECASE)


def _preamble(workdir: Workdir) -> tuple[dict, object]:
    """Lock valid + chains verify. Returns (spec_lock_record, lock_components), or (None, error)."""
    workdir.require_initialized()
    lock_state, lock_detail, spec_lock_record = lockstate.quick_status(workdir)
    if lock_state != "valid":
        return None, DdaError(f"lock is not valid ({lock_state}: {lock_detail})")
    chain_problems, _ = ledger.verify_all(workdir)
    if chain_problems:
        return None, DdaError("evidence chain failed to verify — stop and ask (§3.2 case 8):\n  - "
                              + "\n  - ".join(chain_problems), ledger.EXIT_CHAIN)
    try:
        lock_components = lockhash.compute(workdir)
    except DdaError as exc:
        return None, DdaError(f"spec does not compute: {exc}")
    if not spec_lock_record or spec_lock_record.get("lock_hash") != lock_components.lock_hash:
        return None, DdaError("workdir changed since lock (spec, config, or definitions); "
                              "re-lock or amend before gating (§3.1)")
    return (spec_lock_record, lock_components), None


# ---------- G2 ----------

def _sections(workdir: Workdir) -> dict:
    try:
        return lockhash.parse_sections(workdir.spec_path.read_text(encoding="utf-8"))
    except (OSError, DdaError):
        return {}


def tier_triggers(workdir: Workdir, lock_components) -> tuple[str, list[str]]:
    """Minimum tier from §2.2 triggers. Returns (min_tier, [reasons]).

    The floor is the max over (a) structured declarations
    (audience/destination/topics — fixed choices), (b) per-source floors
    from the human-owned config (min_tier, pii-implied DECIDE), and
    (c) the legacy free-text keyword scan, which may only RAISE the tier:
    no absence of keywords, and nothing the agent writes in the spec,
    can lower the floor.
    """
    sections = _sections(workdir)
    triggered_floors = []
    decision = (sections.get("Decision it informs", "") or sections.get("Decision", ""))
    if decision and not DECISION_NONE_RE.match(decision.strip()):
        triggered_floors.append(("DECIDE", "G0 names a decision (§2.2: a decision at stake is at least DECIDE)"))
    # Structured declarations: fixed choices from the locked spec.
    audience = getattr(lock_components, "audience", None)
    destination = getattr(lock_components, "destination", None)
    topics = getattr(lock_components, "topics", None)
    if audience in ("external", "regulator", "public"):
        triggered_floors.append(("PUBLISH", f"audience is {audience} (§2.2: PUBLISH is forced)"))
    if destination in ("external", "wordpress", "email", "vault"):
        triggered_floors.append(("PUBLISH", f"destination is {destination} (§2.2: a publish channel is the destination)"))
    if topics in ("money", "health", "trading", "pii"):
        triggered_floors.append(("DECIDE", f"topic is {topics} (§2.2)"))
    # Per-source floors from the human-owned config: the agent cannot
    # lower these — they do not depend on spec text at all.
    try:
        source_floors = lockhash.source_floors(load_config(workdir))
    except DdaError:
        source_floors = {}
    for alias in lock_components.aliases:
        source_floor = source_floors.get(alias, "EXPLORE")
        if source_floor != "EXPLORE":
            triggered_floors.append((source_floor, f"source {alias} floor is {source_floor} (config min_tier)"))
    try:
        data_roots = (load_config(workdir).get("data_roots") or {})
    except DdaError:
        data_roots = {}
    trigger_scan_text = " ".join([sections.get(k, "") for k in ("Question", "Audience")]
                                 + [sections.get("Decision it informs", "") or sections.get("Decision", "")])
    if TOPIC_TRIGGER_RE.search(trigger_scan_text):
        triggered_floors.append(("DECIDE", "topic tags include money/trading/health (§2.2)"))
    try:
        data_roots = (load_config(workdir).get("data_roots") or {})
    except DdaError:
        data_roots = {}
    for alias in lock_components.aliases:
        source_config = data_roots.get(alias) or {}
        if source_config.get("pii") or source_config.get("pii_columns"):
            triggered_floors.append(("DECIDE", f"alias {alias!r} is flagged PII/regulated (§2.2)"))
            break
    if not triggered_floors:
        return "EXPLORE", []
    highest_tier_rank = max(TIER_RANK[tier] for tier, _ in triggered_floors)
    highest_tier = [tier for tier in ("EXPLORE", "DECIDE", "PUBLISH") if TIER_RANK[tier] == highest_tier_rank][0]
    return highest_tier, [reason for tier, reason in triggered_floors if tier == highest_tier]


def _tier_confirmation(workdir: Workdir, tier: str, kinds: tuple[str, ...] | None = None):
    """Human tier confirmation via the one requirements table."""
    from . import requirements as _requirements
    tier_approved, notes, info = _requirements.require(workdir, "G2", kinds=kinds)
    if tier_approved:
        return True, "; ".join(notes) if notes else "tier approval holds", info
    return False, "; ".join(notes), info


def tier_rules(workdir: Workdir, lock_components) -> tuple[bool, str, dict]:
    """The §2.2 tier rules that hold before any approval is recorded.

    `dda plan`'s preflight and G2 both run these: tier and rung declared,
    PUBLISH is never glance, PII or regulated data steps up a rung, and the
    declared tier meets the triggered minimum.
    """
    tier, rung = lock_components.tier, lock_components.rung
    if not tier or not rung:
        return False, "rung and tier must both be declared in the spec (§2.1)", {}
    if rung == "glance" and tier == "PUBLISH":
        return False, "PUBLISH is never glance (§2.1)", {}
    try:
        data_roots = (load_config(workdir).get("data_roots") or {})
    except DdaError:
        data_roots = {}
    has_pii_source = any((data_roots.get(alias) or {}).get("pii") or (data_roots.get(alias) or {}).get("pii_columns")
                         for alias in lock_components.aliases)
    if has_pii_source and rung == "glance":
        return False, "PII or regulated data steps up one rung: glance is not allowed (§2.1)", {}
    min_tier, trigger_reasons = tier_triggers(workdir, lock_components)
    if TIER_RANK[tier] < TIER_RANK[min_tier]:
        return False, (f"declared tier {tier} is below the triggered minimum {min_tier}: "
                       + "; ".join(trigger_reasons)), {"triggers": trigger_reasons}
    return True, "", {"tier": tier, "rung": rung, "min_tier": min_tier, "triggers": trigger_reasons}


def gate_g2(workdir: Workdir) -> tuple[bool, str, dict]:
    preamble_result, preamble_error = _preamble(workdir)
    if preamble_error is not None:
        return False, str(preamble_error), {}
    _spec_lock_record, lock_components = preamble_result
    tier, rung = lock_components.tier, lock_components.rung
    rules_passed, reason, rules_info = tier_rules(workdir, lock_components)
    if not rules_passed:
        return False, reason, rules_info
    min_tier, trigger_reasons = rules_info["min_tier"], rules_info["triggers"]
    notes = []
    if tier != "EXPLORE" or trigger_reasons:
        tier_confirmed, confirmation_reason, confirmation_info = _tier_confirmation(workdir, tier)
        if not tier_confirmed:
            return False, confirmation_reason, {"min_tier": min_tier, "triggers": trigger_reasons,
                                                "major": confirmation_info.get("major")
                                                or f"no approval covers tier {tier}"}
        notes.append(confirmation_reason)
    else:
        from . import requirements as _rq2
        if _rq2.lowered(workdir):
            # Tier lowered mid-run with no triggers: the amendment approval
            # is still required (§2.2).
            amendment_confirmed, confirmation_reason, confirmation_info = _tier_confirmation(workdir, tier, kinds=("amendment",))
            if not amendment_confirmed:
                return False, confirmation_reason, {"min_tier": min_tier, "tier_lowered": True,
                                                    "major": confirmation_info.get("major")
                                                    or "the tier was lowered below a previously locked tier"}
            notes.append(confirmation_reason)
        else:
            notes.append("EXPLORE with no triggers: tier agent-confirmed (§2.2)")
    if TIER_RANK[tier] > TIER_RANK[min_tier]:
        notes.append(f"declared {tier} is above the triggered minimum {min_tier} (allowed)")
    message = f"G2 pass: rung {rung}, tier {tier}" + (" (" + "; ".join(notes) + ")" if notes else "")
    return True, message, {"tier": tier, "rung": rung, "min_tier": min_tier,
                           "triggers": trigger_reasons, "notes": notes}


# ---------- G5 ----------

def gate_g5(workdir: Workdir) -> tuple[bool, str, dict]:
    preamble_result, preamble_error = _preamble(workdir)
    if preamble_error is not None:
        return False, str(preamble_error), {}
    _spec_lock_record, lock_components = preamble_result
    profile = stage8.load_profile(workdir)
    if profile is None:
        message = "no profile: run `dda profile` to snapshot every source before analysis (§10.3)"
        return False, message, {}
    if profile.get("lock_hash") != lock_components.lock_hash:
        message = ("the profile predates the current lock (spec changed or amended): "
                   "re-run `dda profile` (G5)")
        return False, message, {}
    problems = []
    notes = []
    for alias in lock_components.aliases:
        alias_profile = (profile.get("aliases") or {}).get(alias)
        if alias_profile is None:
            problems.append(f"alias {alias!r} has no snapshot or fingerprint: re-run `dda profile`")
            continue
        if alias_profile.get("kind") == "live-only":
            descriptor = alias_profile.get("descriptor") or {}
            locator_parts = [f"{k}={','.join(v) if isinstance(v, list) else v}"
                             for k, v in descriptor.items() if v and k != "note"]
            notes.append(f"{alias}: fingerprint (live-only: {'; '.join(locator_parts) or 'no locators'})")
            continue
        snapshot_dir = workdir.root / (alias_profile.get("snapshot_dir") or "")
        for live_path, file_record in (alias_profile.get("files") or {}).items():
            snapshot_path = snapshot_dir / (file_record.get("rel") or "")
            if not snapshot_path.is_file():
                problems.append(f"alias {alias!r}: snapshot copy missing: "
                                f"{alias_profile.get('snapshot_dir')}/{file_record.get('rel')}")
                continue
            if stage8.sha256_file(snapshot_path) != file_record.get("sha256"):
                problems.append(f"alias {alias!r}: snapshot copy changed since profile: "
                                f"{file_record.get('rel')} (raw data is immutable — stop and ask, §3.2 case 8)")
        # Schema vs declared expectations: the profile baseline is the
        # declaration; a mismatch rides an amendment (enforced by `dda profile`).
        try:
            current_schema = {live_path: stage8.schema_of(stage8.header_sig(Path(live_path) if Path(live_path).is_absolute()
                                                                           else workdir.root / live_path))
                              for live_path in (alias_profile.get("files") or {})}
        except DdaError as exc:
            problems.append(f"alias {alias!r}: cannot re-read live schema: {exc}")
            continue
        profile_schema = {live_path: stage8.schema_of(file_record) for live_path, file_record in (alias_profile.get("files") or {}).items()}
        if current_schema != profile_schema:
            problems.append(f"alias {alias!r}: schema changed since profile "
                            "(columns added, removed, renamed, or retyped) — file it as an "
                            "amendment (`dda lock --amend`), then re-profile")
        else:
            notes.append(f"{alias}: schema matches profile, snapshot intact")
    if problems:
        message = "G5 fails:\n  - " + "\n  - ".join(problems)
        return False, message, {"profile_asof": profile.get("asof")}
    message = f"G5 pass: {len(lock_components.aliases)} source(s) snapshotted/fingerprinted at {profile.get('asof')}"
    if notes:
        message += " (" + "; ".join(notes) + ")"
    return True, message, {"profile_asof": profile.get("asof"), "notes": notes}


# ---------- G7 ----------

def _self_gate(workdir: Workdir, stage: str, rounds: list[str]) -> tuple[bool, str, dict]:
    from .gates7 import _self_rounds
    missing_rounds = [r for r in rounds if r not in _self_rounds(workdir, stage)]
    if missing_rounds:
        return False, (f"no self re-read for round(s) {', '.join(missing_rounds)} "
                       f"(reviews/self/{stage}-round<N>.md, §5.3)"), {"due": rounds}
    return True, f"self cold re-reads recorded for rounds {','.join(rounds)}", {"due": rounds}


def _goldfish_gate(workdir: Workdir, lock_components, spec_hash: str) -> tuple[bool, str, dict]:
    """Post-result rounds: self re-reads, degradation, or bound goldfish calls (mirrors G3)."""
    from .gates7 import _self_rounds, goldfish_calls_gate
    stage = STAGE_POST_RESULT
    try:
        rounds, need_goldfish = review.rounds_for(stage, lock_components.tier, lock_components.rung)
    except DdaError as exc:
        return False, f"bad tier/rung for post-result rounds: {exc}", {}
    notes = [f"tier {lock_components.tier}, rung {lock_components.rung}, rounds {','.join(rounds)}"]
    # Lineage-wide: every epoch counts toward the cap and the pass.
    calls = review.existing_calls(workdir, stage)
    if not need_goldfish:
        self_rereads_passed, self_gate_message, _ = _self_gate(workdir, stage, rounds)
        return (True, f"{'; '.join(notes)}; {self_gate_message}", {"due": rounds}) if self_rereads_passed else (False, self_gate_message, {"due": rounds})
    if not calls and not review.provider_available(workdir):
        if lock_components.tier == "PUBLISH":
            return False, ("no provider key reachable and PUBLISH cannot degrade to self "
                           "re-reads: the analysis parks (§5.0 Fallback)"), {"due": rounds}
        self_rereads_passed, self_gate_message, _ = _self_gate(workdir, stage, rounds)
        if not self_rereads_passed:
            return False, (f"no goldfish provider key reachable and {self_gate_message} "
                           "(footer must carry the caveat, §5.0)"), {"due": rounds}
        return True, f"{'; '.join(notes)}; no provider key: degraded to self re-reads with footer caveat (§5.0)", {"due": rounds}
    call_problems, call_notes = goldfish_calls_gate(workdir, stage, calls, rounds)
    notes.extend(call_notes)
    if call_problems:
        return False, "; ".join(call_problems[:6]), {"due": rounds}
    return True, "; ".join(notes), {"due": rounds}


def gate_g7(workdir: Workdir) -> tuple[bool, str, dict]:
    from . import kernel as _kernel
    preamble_result, preamble_error = _preamble(workdir)
    if preamble_error is not None:
        return False, str(preamble_error), {}
    _spec_lock_record, lock_components = preamble_result
    variant_id = _kernel.locked_variant_id(workdir)
    if not variant_id:
        message = "no locked variant: mark the reported variant first (`dda variant --locked <id>`, §4.3)"
        return False, message, {}
    g5_passed, g5_message, _ = gate_g5(workdir)
    if not g5_passed:
        message = f"G7 fails: profile gate fails:\n{g5_message}"
        return False, message, {}
    profile = stage8.load_profile(workdir) or {}
    verify_record = stage8.load_verify(workdir)
    if verify_record is None:
        message = "no verify evidence: run `dda verify` (replay the locked script against the snapshot, §10.3)"
        return False, message, {}
    for key in ("lock_hash", "variant", "body_hash"):
        expected_value = {"lock_hash": lock_components.lock_hash, "variant": variant_id,
                          "body_hash": _kernel.frozen_hash(workdir, variant_id)}[key]
        if verify_record.get(key) != expected_value:
            message = (f"verify evidence is stale ({key} mismatch): re-run `dda verify` "
                       "after re-locking, re-profiling, or re-freezing")
            return False, message, {}
    if (verify_record.get("status") or "") != "reproduced within tolerance":
        live_only_note = verify_record.get("live_only_note")
        if live_only_note and lock_components.tier != "PUBLISH":
            caveat_message = f"G7 pass with caveat below PUBLISH: {live_only_note}"
            return True, caveat_message, {"caveat": live_only_note}
        message = f"G7 fails: replay did not reproduce: {verify_record.get('status')}"
        return False, message, {}
    # Replays really happened: run entries under this lock+body, overlay-bound.
    matching_run_entries = [run_entry for run_entry in _kernel.run_entries(workdir, variant_id)
                            if run_entry.get("type") == "run" and run_entry.get("lock_hash") == lock_components.lock_hash
                            and run_entry.get("body_hash") == verify_record.get("body_hash")]
    successful_replays = [run_entry for run_entry in matching_run_entries if run_entry.get("replay") and run_entry.get("returncode") == 0]
    if len(successful_replays) < 2:
        message = ("verify evidence names replays with no matching successful run entries "
f"({len(successful_replays)} found, need 2): the specs-tried ledger is the binding record (§4.5)")
        return False, message, {}
    # Profile-before-results (§10.3), lineage-ordered: the snapshot must
    # predate analysis. Sticky: once any non-replay data run precedes the
    # profile the verify replays against, the lineage carries the
    # profile-after-results label — a later amendment and re-profile cannot
    # clear it (chain seq only; no timestamps, no mtimes).
    from . import lineage as _lineage
    lineage_info = _lineage.lineage(workdir)
    if lineage_info["results_seen_before_profile"]:
        message = (f"G7 fails: results were seen before the profile the verify replays against "
                   f"(profile-after-results lineage {str(lineage_info['lineage_id'] or '')[:12]}: first data run "
                   f"at lineage seq {lineage_info['first_run_seq']} precedes profile seq {lineage_info['results_profile_seq']} "
                   f"(lock {str(lineage_info['results_profile_lock_hash'] or '')[:12]})): run `dda profile` before "
                   "`dda run`, then re-run `dda verify` (§10.3)")
        return False, message, {"lineage_id": lineage_info["lineage_id"]}
    # Overlay binding: the replay overlay must equal the profile snapshot map.
    # Older builds wrote paths lowercased and a bare drive root as `c:`; accept
    # that exact form too, never a general case-insensitive match (two Linux
    # folders can differ only by case).
    from .layout import canonical_key, legacy_canonical_key
    expected_overlay: dict[str, str] = {}
    legacy_overlay: dict[str, str] = {}
    for alias in lock_components.aliases:
        alias_profile = (profile.get("aliases") or {}).get(alias) or {}
        if alias_profile.get("kind") == "snapshot":
            snapshot_dir = workdir.root / (alias_profile.get("snapshot_dir") or "")
            for live_path, file_record in (alias_profile.get("files") or {}).items():
                snapshot_path = str(snapshot_dir / (file_record.get("rel") or ""))
                expected_overlay[canonical_key(str(live_path))] = stage8._canon(workdir, snapshot_path)
                legacy_overlay[legacy_canonical_key(str(live_path))] = legacy_canonical_key(snapshot_path)
            for live_root, snapshot_root in (alias_profile.get("roots") or {}).items():
                expected_overlay.setdefault(canonical_key(str(live_root)),
                                            stage8._canon(workdir, str(snapshot_root)))
                legacy_overlay.setdefault(legacy_canonical_key(str(live_root)),
                                          legacy_canonical_key(str(snapshot_root)))
    for replay_entry in successful_replays:
        if (replay_entry.get("snapshot_overlay") or {}) not in (expected_overlay, legacy_overlay):
            message = ("a replay ran against a different snapshot map than the profile records "
                       "(overlay mismatch): re-run `dda verify` against the current profile")
            return False, message, {}
    # Matched correction evals: bound cases with failing checks stop DECIDE+.
    matched_evals = stage8.match_evals(workdir)
    if len(matched_evals) != verify_record.get("evals_matched"):
        message = (f"correction-eval match changed since verify ({verify_record.get('evals_matched')} then, "
                   f"{len(matched_evals)} now): re-run `dda verify` (§9)")
        return False, message, {}
    for eval_match in matched_evals:
        if not eval_match.get("bound"):
            continue
        if eval_match.get("case_hash") != next((eval_entry.get("case_hash") for eval_entry in verify_record.get("evals", [])
                                                if eval_entry.get("case") == eval_match["case"]), None):
            message = f"correction case {eval_match['case']!r} changed since verify: re-run `dda verify` (§9)"
            return False, message, {}
        eval_status = next((eval_entry.get("status") for eval_entry in verify_record.get("evals", []) if eval_entry.get("case") == eval_match["case"]), "?")
        if eval_status == "fail":
            message = (f"G7 fails: matched correction eval {eval_match['case']!r} fails "
                       "(stop and ask, §3.2 case 5)")
            return False, message, {}
    goldfish_passed, review_message, review_info = _goldfish_gate(workdir, lock_components, lock_components.spec_hash)
    if not goldfish_passed:
        message = f"G7 fails: {review_message}"
        return False, message, review_info
    message = (f"G7 pass: locked variant {variant_id!r} reproduces within `{verify_record.get('tolerance_text')}`; "
               + review_message)
    return True, message, {"tolerance": verify_record.get("tolerance_text")}


__all__ = ["gate_g2", "gate_g5", "gate_g7", "tier_triggers", "TIER_RANK"]
