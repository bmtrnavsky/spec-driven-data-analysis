"""One requirements table: (gate, tier) -> [(kind, digest_fn)].

Gates call `require(wd, gate)` and nothing else — no gate may call
`verify_approval` or `config_status` directly. There is one human state,
RECORDED: your chat yes, recorded verbatim with who, when, and the exact
digest, which satisfies every gate at every tier, PUBLISH included. Every
other state (MISSING, UNCOMMITTED, STALE, MALFORMED) fails everywhere.
There is no unverified-but-passes tier any more: an approval either has a
recorded yes covering this content or it does not.
"""
from __future__ import annotations

from .layout import DdaError, Workdir

# (gate, tier) -> list of (kinds-any-of, when)
# `when(wd)` selects version-dependent requirements (G3 amendment vs spec).
_TABLE: dict[tuple[str, str], list[tuple[tuple[str, ...], object]]] = {}


def _version(workdir: Workdir) -> int:
    from . import ledger as _ledger
    try:
        ledger_lock_record = _ledger.last_lock_record(workdir)
        return int((ledger_lock_record or {}).get("version") or 0)
    except (DdaError, OSError, ValueError, TypeError):
        return 0


def _v1(workdir: Workdir) -> bool:
    return _version(workdir) <= 1


def _v2plus(workdir: Workdir) -> bool:
    return _version(workdir) > 1


def lowered(workdir: Workdir) -> bool:
    """True when the current tier sits below a previously locked tier."""
    from . import chain as _chain
    from . import ledger as _ledger
    try:
        lock_records = [record for record in _chain.read_records(_ledger.ledger_path(workdir))
                if record.get("type") in ("lock", "amendment")]
        current_lock_record = _ledger.last_lock_record(workdir)
        current_tier = str((current_lock_record or {}).get("tier") or "").upper()
    except (DdaError, OSError):
        return False
    tier_rank = {"EXPLORE": 0, "DECIDE": 1, "PUBLISH": 2}
    if current_tier not in tier_rank:
        return False
    prior_tiers = [str(record.get("tier") or "").upper() for record in lock_records[:-1] if str(record.get("tier") or "").upper() in tier_rank]
    return bool(prior_tiers) and max(tier_rank[t] for t in prior_tiers) > tier_rank[current_tier]


def _always(workdir: Workdir) -> bool:
    return True


_TABLE[("G2", "EXPLORE")] = [(("plan", "tier", "spec"), _always), (("plan", "amendment"), lowered)]
_TABLE[("G2", "DECIDE")] = [(("plan", "tier", "spec"), _always), (("plan", "amendment"), lowered)]
_TABLE[("G2", "PUBLISH")] = [(("plan", "tier", "spec"), _always), (("plan", "amendment"), lowered)]
_TABLE[("G3", "DECIDE")] = [(("plan", "spec", "amendment"), _always)]
_TABLE[("G3", "PUBLISH")] = [(("plan", "spec", "amendment"), _always)]
_TABLE[("G4", "EXPLORE")] = [(("plan", "config"), _always)]
_TABLE[("G4", "DECIDE")] = [(("plan", "config"), _always)]
_TABLE[("G4", "PUBLISH")] = [(("plan", "config"), _always)]
_TABLE[("G8", "PUBLISH")] = [(("signoff",), _always)]


# ---------- gate applicability: which gates the G0-G9 cascade runs at each tier ----------
#
# Which gates the G0-G9 cascade runs at each tier. A gate not listed for
# the workdir's tier is vacuously pass in the cascade — tier-awareness
# lives HERE, never in per-gate predicates.
#
# EXPLORE is curiosity/internal: the data path (teardown review G3,
# profile G5, verify G7) is not required, so an EXPLORE report gate
# verifies from the footer and the lock alone. DECIDE and PUBLISH run the
# full path. (The explicitly requested gate always evaluates its own
# condition — N/A only excuses cascade intermediates; see evaluate.py.)
_APPLICABLE: dict[str, frozenset[str]] = {
    "EXPLORE": frozenset({"G0", "G1", "G2", "G4", "G6", "G8", "G9"}),
    "DECIDE": frozenset({"G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9"}),
    "PUBLISH": frozenset({"G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9"}),
}


def applicable_gates(tier: str) -> frozenset[str]:
    """Gates the cascade runs at `tier` (unknown tiers run everything)."""
    return _APPLICABLE.get((tier or "").upper(), _APPLICABLE["PUBLISH"])


def is_applicable(workdir: Workdir, gate: str) -> bool:
    """True when `gate` runs in the cascade at the workdir's tier."""
    return gate.upper() in applicable_gates(tier_of(workdir))


def tier_of(workdir: Workdir) -> str:
    """Effective tier: the lock tier, else the spec Tier section."""
    from . import ledger as _ledger
    try:
        ledger_lock_record = _ledger.last_lock_record(workdir)
        if ledger_lock_record and str(ledger_lock_record.get("tier") or "").strip().upper() in ("EXPLORE", "DECIDE", "PUBLISH"):
            return str(ledger_lock_record["tier"]).strip().upper()
    except (DdaError, OSError):
        pass
    try:
        from . import lockhash
        from .layout import read_text_lf
        sections = lockhash.parse_sections(read_text_lf(workdir.spec_path))
        tier_text = lockhash.normalize_ws(sections.get("Tier", "")).upper()
        for candidate_tier in ("PUBLISH", "DECIDE", "EXPLORE"):
            if candidate_tier in tier_text:
                return candidate_tier
    except (DdaError, OSError):
        pass
    return "EXPLORE"


def _acceptable(state: str, tier: str) -> bool:
    from .approvals import HUMAN_STATES
    # RECORDED (a chat yes for exactly this digest) passes at every tier,
    # PUBLISH included. Nothing else passes — there is no weaker state.
    return state in HUMAN_STATES


def require(workdir: Workdir, gate: str, kinds: tuple[str, ...] | None = None) -> tuple[bool, list[str], dict]:
    """Check the requirements table for `gate` at the workdir's tier.

    Returns (ok, notes, info). The ONLY entry point gates use for approvals.
    `kinds` optionally limits evaluation to a subset of kinds (still from
    this table) — used for the always-on tier-lowering check on paths that
    need no tier confirmation.
    """
    from . import approvals as _approvals
    tier = tier_of(workdir)
    requirement_rows = _TABLE.get((gate.upper(), tier), [])
    notes: list[str] = []
    failures: list[str] = []
    info: dict = {"gate": gate.upper(), "tier": tier, "items": []}
    for allowed_kinds, when in requirement_rows:
        if callable(when) and not when(workdir):
            continue
        if kinds is not None and not any(k in kinds for k in allowed_kinds):
            continue
        row_items: list[dict] = []
        for kind in allowed_kinds:
            digest = _approvals.current_digest(workdir, kind)
            if digest is None:
                row_items.append({"kind": kind, "state": "missing", "ok": False,
                              "reason": f"no computable {kind} digest (nothing to approve yet)"})
                continue
            verdict = _approvals.verify_approval(workdir, kind, digest)
            approval_is_acceptable = _acceptable(verdict["state"], tier)
            row_items.append({"kind": kind, "digest": verdict.get("digest"), "state": verdict["state"],
                          "ok": approval_is_acceptable, "reason": verdict["reason"], "method": verdict.get("method"),
                          "method_label": _approvals.method_label(verdict)})
        info["items"].extend(row_items)
        representative_item = next((item for item in row_items if item["ok"]), row_items[0] if row_items else None)
        if representative_item is None:
            continue
        if representative_item["ok"]:
            notes.append(f"{representative_item['kind']} approval {representative_item['state']} "
                         f"({str(representative_item.get('digest') or '')[:12]}; {representative_item.get('method_label')})")
        else:
            failures.append(f"{representative_item['kind']}: {representative_item['reason']}")
    # EXPLORE G4 discloses a missing config instead of failing (legacy
    # behavior: unapproved configs are usable at EXPLORE, §4.5). Since 0.9.10
    # a plan yes also satisfies G4, so a missing plan is disclosed the same way.
    if failures and gate.upper() == "G4" and tier == "EXPLORE":
        if all(any(phrase in failure for phrase in ("no committed config approval", "no committed plan approval",
                                    "not computable")) for failure in failures):
            notes.append("unapproved config disclosed at EXPLORE")
            return True, notes, info
    if failures:
        # §7.2: no approval covers the current state — a bound-section edit, a
        # config change, or a lowered tier changed what the user approved.
        info["major"] = (f"no approval covers the current {gate.upper()} state: "
                         + "; ".join(failures)[:240])
        return False, failures, info
    return True, notes, info


__all__ = ["require", "tier_of", "lowered", "applicable_gates", "is_applicable"]
