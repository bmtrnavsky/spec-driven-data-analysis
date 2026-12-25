"""Phase 7 gate: G3 teardown review (SPEC §3 row 3, §5, §14 item 7).

G3: tier-scaled rounds recorded from `dda review run` calls (§5.0); at
DECIDE, a human spec approval for this spec hash (verified, or unverified
and disclosed); at PUBLISH, verified only (§4.5).
"""
from __future__ import annotations

from . import lockhash
from .layout import DdaError, Workdir
from .review import (
    existing_calls,
    normalize_stage,
    provider_available,
    rounds_for,
    self_response_path,
    stub_call_allowed,
)

STAGE = "teardown"


def _self_rounds(workdir: Workdir, stage: str) -> set[str]:
    recorded_rounds = set()
    self_reviews_dir = workdir.analysis / "reviews" / "self"
    if not self_reviews_dir.is_dir():
        return recorded_rounds
    import re
    for review_path in self_reviews_dir.glob(f"{stage}-round*.md"):
        round_match = re.match(rf"^{re.escape(stage)}-round([0-9]+[a-z]?(?:@\d+)?)(?:-.*)?\.md$", review_path.name)
        try:
            if round_match and review_path.stat().st_size > 0:
                recorded_rounds.add(round_match.group(1))
        except OSError:
            continue
    return recorded_rounds


def goldfish_calls_gate(workdir: Workdir, stage: str,
                        calls: list[dict], rounds: list[str]
                        ) -> tuple[list[str], list[str]]:
    """Shared goldfish binding checks for a review stage (§5.0 Recording).

    Lineage-wide (M2): `calls` spans every spec version in the lineage, the
    at-most-once re-run cap counts across epochs (an amendment never resets
    it), and each packet must bind the calling record's own spec. Every
    call must match a runs.log entry (no forged records), end on a pass,
    and have earlier-round objections — including failures from earlier
    epochs, which stay visible — answered in the matching self response
    file. `rounds` may name epoch rounds (``1@N``) re-due after a post-data
    amendment. Used by G3 (teardown) and G7 (post-result).
    """
    from . import chain as _chain
    from . import ledger as _ledger
    from . import lineage as _lineage
    from .review import packets_dir as _packets_dir
    import json as _json
    problems: list[str] = []
    notes: list[str] = []
    try:
        runs_log_records = _chain.read_records(_ledger.runs_log(workdir))
    except Exception:
        runs_log_records = []
    logged_goldfish_entries = [record for record in runs_log_records
                   if record.get("kind") == "goldfish" and record.get("stage") == stage]

    def _bound(call: dict) -> bool:
        for log_entry in logged_goldfish_entries:
            try:
                # `review_seq` is the per-stage call counter. `chain.append`
                # overwrites a caller `seq` with the global chain position,
                # so fall back to the chain position only for entries written
                # before `review_seq` existed (their positions coincided).
                entry_seq = log_entry.get("review_seq", log_entry.get("seq"))
                same_seq = int(entry_seq or -1) == int(call.get("seq") or -2)
            except (TypeError, ValueError):
                same_seq = False
            if (str(log_entry.get("round") or "") == str(call.get("round") or "")
                    and same_seq
                    and str(log_entry.get("packet_hash") or "") == str(call.get("packet_hash") or "")
                    and str(log_entry.get("request") or "") == str(call.get("provider_request_id") or "")):
                return True
        return False

    packet_validity_cache: dict[tuple[str, str], bool] = {}

    def _packet_ok(call: dict) -> bool:
        packet_hash = str(call.get("packet_hash") or "")
        cache_key = (packet_hash, str(call.get("spec_hash") or ""))
        if cache_key in packet_validity_cache:
            return packet_validity_cache[cache_key]
        packet_is_valid = False
        if packet_hash:
            manifest_path = _packets_dir(workdir) / packet_hash / "manifest.json"
            try:
                manifest = _json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                manifest = None
            packet_is_valid = (isinstance(manifest, dict) and manifest.get("packet_hash") == packet_hash
                  and manifest.get("stage") == stage
                  and manifest.get("spec_hash") == call.get("spec_hash"))
        packet_validity_cache[cache_key] = packet_is_valid
        return packet_is_valid

    calls_by_round: dict[str, list[dict]] = {}
    for call in calls:
        calls_by_round.setdefault(str(call.get("round")), []).append(call)
    for round_calls in calls_by_round.values():
        round_calls.sort(key=lambda c: int(c.get("seq") or 0))

    for round_id in rounds:
        base_round_id = _lineage.base_round(round_id)
        round_calls = calls_by_round.get(round_id, [])
        if not round_calls:
            problems.append(f"no goldfish call for round {round_id} "
                            f"(`dda review run {stage} --round {round_id}`, §5.0)")
            continue
        for call in round_calls:
            # The stub transport fakes a provider response. Outside a test run
            # it is a fabricated review and cannot satisfy a goldfish round:
            # DDA_TEST_MODE is an env var any session can export, so the gate
            # must refuse the stub itself, not merely record it (§4.5).
            if not stub_call_allowed(call):
                problems.append(f"round {round_id}: call {call.get('provider_request_id')} is the "
                                f"test stub, not an independent review — it cannot "
                                f"satisfy a goldfish round (§5.0)")
                continue
            if not _bound(call):
                problems.append(f"round {round_id}: call seq {call.get('seq')} (req "
                                f"{call.get('provider_request_id')}) has no matching "
                                f"runs.log entry — forged or unlogged review records "
                                f"do not count (§5.0 Recording)")
            elif not _packet_ok(call):
                problems.append(f"round {round_id}: packet {str(call.get('packet_hash') or '')[:12]} "
                                f"missing or manifest mismatch — re-run "
                                f"`dda packet {stage}` before review (§5.0)")
        if len(round_calls) > 2:
            problems.append(f"round {round_id} ran {len(round_calls)} times in this lineage — goldfish "
                            "shopping: at most one re-run per round, across amendments (§5.0)")
            continue
        if round_calls[-1].get("verdict") != "pass":
            problems.append(f"round {round_id}: latest call {round_calls[-1].get('provider_request_id')} "
                            f"is {round_calls[-1].get('verdict')} — fix the spec and re-run only "
                            "that round, at most once")
            continue
        # Earlier failures stay visible and must be answered: same-base-round
        # objections from any epoch — including sibling epoch rounds — need
        # a recorded answer in this round's self response file.
        earlier_failures = [call for call in round_calls[:-1] if call.get("verdict") != "pass"]
        for call in calls:
            if (call not in round_calls and _lineage.base_round(str(call.get("round"))) == base_round_id
                    and call.get("verdict") != "pass"):
                earlier_failures.append(call)
        response_path = self_response_path(workdir, stage, round_id)
        try:
            response_text = response_path.read_text(encoding="utf-8")
        except OSError:
            response_text = ""
        for failed_call in earlier_failures:
            request_id = str(failed_call.get("provider_request_id") or "")
            spec_label = f"spec {(str(failed_call.get('spec_hash')) or '')[:12]}"
            if not request_id or request_id not in response_text:
                problems.append(f"round {round_id}: earlier call {request_id or '?'} ({spec_label}) raised objections "
                                f"with no recorded answer in {response_path.relative_to(workdir.root).as_posix()}")
            else:
                notes.append(f"round {round_id}: earlier {request_id} ({spec_label}) objections answered")
    return problems, notes


def note_self_read_fallback(workdir: Workdir) -> None:
    """Record the teardown fallback once (§7.3): the report and footer say so.
    Called by `dda gate G3` — never from a read path."""
    from . import deviations as _deviations
    try:
        for deviation in _deviations.read(workdir):
            if deviation.get("type") == "call" and "self re-read" in str(deviation.get("what") or ""):
                return
        _deviations.append(workdir, "call", "teardown fell back to self re-reads",
                           "no reviewer key was reachable, so the review is a cold self "
                           "re-read (§5.0 Fallback)")
    except (DdaError, OSError):
        pass


def gate_g3(workdir: Workdir) -> tuple[bool, str, dict]:
    """Teardown gate: required rounds recorded, objections answered, and the
    human spec approval present at DECIDE+ (verified only at PUBLISH)."""
    workdir.require_initialized()
    try:
        lock_components = lockhash.compute(workdir)
    except DdaError as exc:
        return False, f"G3 fail: {exc}", {}
    from . import lineage as _lineage
    try:
        # Epoch rounds: a post-data amendment at DECIDE+ re-dues rounds 1
        # and 3 as new rounds 1@N / 3@N (M2).
        rounds, need_goldfish = _lineage.due_teardown_rounds(workdir, lock_components)
    except DdaError as exc:
        return False, f"G3 fail: {exc}", {}
    problems: list[str] = []
    notes: list[str] = [f"tier {lock_components.tier}, rung {lock_components.rung}, rounds {','.join(rounds)}"]
    major_message = ""
    # A degraded teardown is a typed fact, not a write: reading a footer runs
    # this gate, and evidence a read mutates is evidence it can contradict.
    # `dda gate G3` records the deviation (cli.cmd_gate).
    used_self_read_fallback = False
    # Lineage-wide (M2): every epoch counts toward the cap and the pass.
    calls = existing_calls(workdir, STAGE)
    has_goldfish_history = bool(calls)
    calls_by_round: dict[str, list[dict]] = {}
    for call in calls:
        calls_by_round.setdefault(str(call.get("round")), []).append(call)
    for round_calls in calls_by_round.values():
        round_calls.sort(key=lambda c: int(c.get("seq") or 0))

    if not need_goldfish:
        missing_rounds = [r for r in rounds if r not in _self_rounds(workdir, STAGE)]
        if missing_rounds:
            problems.append(f"no self re-read for round(s) {', '.join(missing_rounds)} "
                            f"(reviews/self/{STAGE}-round<N>.md, §5.3)")
        else:
            notes.append(f"self cold re-reads recorded for rounds {','.join(rounds)}")
    elif not has_goldfish_history and not provider_available(workdir):
        if lock_components.tier == "PUBLISH":
            problems.append("no provider key reachable and PUBLISH cannot degrade to self "
                            "re-reads: the analysis parks (§5.0 Fallback)")
            major_message = "PUBLISH needs a reachable reviewer key; the analysis parks at G3 (§5.0)"
        else:
            missing_rounds = [r for r in rounds if r not in _self_rounds(workdir, STAGE)]
            if missing_rounds:
                problems.append(f"no goldfish provider key reachable and no self re-read for "
                                f"round(s) {', '.join(missing_rounds)} (footer must carry the caveat, §5.0)")
            else:
                notes.append("no provider key: degraded to self re-reads with footer caveat (§5.0)")
                used_self_read_fallback = True
    else:
        gate_problems, gate_notes = goldfish_calls_gate(workdir, STAGE, calls, rounds)
        problems.extend(gate_problems)
        notes.extend(gate_notes)
        calls_by_round = {}
        for call in calls:
            calls_by_round.setdefault(str(call.get("round")), []).append(call)
        if lock_components.tier == "PUBLISH":
            round3_id = next((r for r in rounds if _lineage.base_round(r) == "3" and r != "3b"), "3")
            round3_latest = (calls_by_round.get(round3_id) or [{}])[-1]
            round3b_latest = (calls_by_round.get("3b") or [{}])[-1]
            if round3_latest.get("verdict") == "pass" and round3b_latest.get("verdict") == "pass":
                if round3_latest.get("model") != round3b_latest.get("model"):
                    notes.append("second goldfish on round 3 ran on a different model")
                else:
                    notes.append("second goldfish: same model — correlated blind spots possible (§5.0)")

    # Human spec approval at DECIDE+ (§3 row 3, §4.5): checked through the
    # one requirements table. A recorded chat yes for the exact spec
    # satisfies G3 at every tier, PUBLISH included; anything else fails
    # everywhere.
    if lock_components.tier in ("DECIDE", "PUBLISH"):
        from . import requirements as _requirements
        approval_holds, approval_notes, approval_info = _requirements.require(workdir, "G3")
        if approval_holds:
            notes.append(f"human approval holds ({'; '.join(approval_notes)})")
        else:
            problems.append("; ".join(approval_notes) + " (§3.2 case 2/9: parks at PUBLISH)")
            major_message = str((approval_info or {}).get("major") or "") or major_message
    if problems:
        info = {"rounds": rounds, "self_read_fallback": used_self_read_fallback}
        if major_message:
            info["major"] = major_message
        return False, "G3 fail: " + "; ".join(problems[:6]), info
    return True, "G3 pass: " + "; ".join(notes), {"rounds": rounds, "self_read_fallback": used_self_read_fallback}


__all__ = ["gate_g3", "goldfish_calls_gate", "note_self_read_fallback", "STAGE"]
