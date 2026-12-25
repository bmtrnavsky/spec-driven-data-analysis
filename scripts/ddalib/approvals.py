"""Human approval records (spec §4.5) — one model: your chat yes.

An approval is your yes in chat, recorded verbatim. `dda approve <kind>`
computes the digest of the exact current content, writes one file
`.analysis/approvals/<kind>-<digest16>.json` holding the canonical payload,
the words you said, who said them, when they were said, and the digest, and
commits that file. That record is the approval, full stop.

There is no signature, no key, no password, no message id, and no approver
chain anywhere in DDA. The record shows what was said and when. It cannot
prove who typed it — that proof was given up by owner decision on
2026-11-25, and nothing here pretends otherwise. Kinds: tier, spec,
amendment, signoff, definition, correction, config.

The commit message carries machine-written
`Dda-Chain-Head: <rel> <seq> <hash>` trailers: git history pins chain
lengths so an older-prefix restore fails closed.

The digest is content-addressed and computed ONLY by dda
(`canonical_payload`): a config digest, a normalized-spec digest, an
amendment digest (prev lock hash + new spec hash + teardown review-history
digest), a canonical-case digest, a normalized-definition digest, and a
signoff release digest (report bytes incl. footer + lock hash + verify.md
hash + gate-verdict digest). The approval file embeds the canonical payload;
gates execute the approved copy read from git (`approved_payload`), never
the working copy.

`verify_approval` returns a typed `ApprovalState` — MISSING, UNCOMMITTED,
STALE, MALFORMED, RECORDED. Callers match the enum, never reason
substrings. RECORDED (a yes is on record for exactly this content) is the
only human state and satisfies every gate at every tier, PUBLISH included.
`do_approved` records (kind, digest, commit, who, when, yes) in
`approvals.index.jsonl`, which the footer reads.
"""
from __future__ import annotations

import enum
import hashlib
import json
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

from . import chain, lockhash
from .layout import DdaError, Workdir, load_config, read_text_lf

KINDS = ("plan", "tier", "spec", "amendment", "signoff", "definition", "correction", "config")

# Spec sections a plan yes does NOT bind (F1(a), plan §5): the preamble, Known
# risks, and Assumptions may be added to after the yes, because they do not
# change what the plan says the answer is. Every other section is bound.
FREE_SECTIONS = ("Known risks", "Assumptions")
FORMAT = "dda-approval-v3"
FORMAT_V2 = "dda-approval-v2"
FORMAT_V1 = "dda-approval-v1"
_DIGEST_RE = re.compile(r"^[0-9a-f]{4,64}$")
# Approval writes pin the digest: an explicit artifact must be the 16+
# hex prefix dda computed, never a bare token (probe-D2: `--artifact d`).
_DIGEST16_RE = re.compile(r"^[0-9a-f]{16,64}$")
# Trailer planting (probe-F): the approval note becomes the commit
# message, so a `Dda-...:` line in the note would forge commit trailers.
_TRAILER_PLANT_RE = re.compile(r"^Dda-[A-Za-z-]+:", re.M)
# A `when` is either now or a date/date-time the human states. Stored as
# given (whitespace-normalized), never guessed at.
_WHEN_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{4})?)?$")
METHOD_CHAT_YES = "chat-yes"


class ApprovalState(str, enum.Enum):
    """Typed approval verdict. Callers match members, never reason text."""

    MISSING = "missing"            # no committed approval for this digest
    UNCOMMITTED = "uncommitted"    # approval file exists but no commit on this branch
    STALE = "stale"                # record covers older state, or is corrupt
    MALFORMED = "malformed"        # record/commit does not have the required shape
    RECORDED = "recorded"          # a chat yes is on record for this exact digest


# The one human state. A recorded yes needs no further proof (§4.5).
HUMAN_STATES = frozenset({ApprovalState.RECORDED.value})


def is_human(state) -> bool:
    """True for a state that carries a recorded human yes."""
    return getattr(state, "value", state) in HUMAN_STATES


def method_label(verdict: dict) -> str:
    """How an approval was made, for `dda approved`, the index, and the footer.

    Only a RECORDED verdict describes a yes; anything else says plainly that
    no record covers the content, rather than dressing up an absence.
    """
    if not verdict.get("recorded"):
        return "no chat yes on record for this content"
    who = str(verdict.get("who") or "unrecorded")
    when = str(verdict.get("when") or "time unrecorded")
    return f"chat yes from {who} at {when}"


def approvals_dir(workdir: Workdir) -> Path:
    return workdir.analysis / "approvals"


def approval_rel(kind: str, artifact: str) -> str:
    return f".analysis/approvals/{kind}-{artifact}.json"


def approval_path(workdir: Workdir, kind: str, artifact: str) -> Path:
    return approvals_dir(workdir) / f"{kind}-{artifact}.json"


def check_kind_artifact(kind: str, artifact: str | None = None) -> None:
    if kind not in KINDS:
        raise DdaError(f"unknown approval kind {kind!r} (kinds: {', '.join(KINDS)})")
    if artifact is not None and (".." in artifact or "/" in artifact or "\\" in artifact):
        raise DdaError(f"bad artifact {artifact!r}: must be a digest, not a path")


def current_artifact(workdir: Workdir, kind: str) -> str | None:
    """Legacy helper: the artifact hash the current workdir state requires.

    Kept for v1-record coverage checks. New code uses `current_digest`.
    """
    if kind == "config":
        return lockhash.config_hash(workdir)
    if kind in ("spec", "amendment", "tier"):
        if not workdir.spec_path.is_file():
            return None
        return lockhash.sha256_hex(lockhash.normalized_spec(read_text_lf(workdir.spec_path)))
    return None


# ---------- typed digests: computed only by dda (M1) ----------

def _review_history_digest(workdir: Workdir) -> str:
    """Digest of the teardown-stage review history (goldfish calls + self re-reads).

    Scoped to teardown on purpose: an amendment approved at DECIDE must not
    go stale when post-result reviews land later.
    """
    from . import review as _review
    try:
        teardown_calls = _review.existing_calls(workdir, "teardown")
    except (DdaError, OSError):
        teardown_calls = []
    try:
        self_dir = workdir.analysis / "reviews" / "self"
        self_manifest = sorted(p.name for p in self_dir.iterdir() if p.is_file()) if self_dir.is_dir() else []
    except OSError:
        self_manifest = []
    canonical_json = json.dumps({"calls": teardown_calls, "self": self_manifest}, sort_keys=True, default=str)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _ledger_last_lock(workdir: Workdir) -> dict | None:
    from . import ledger as _ledger
    try:
        return _ledger.last_lock_record(workdir)
    except (DdaError, OSError):
        return None


def _amendment_payload(workdir: Workdir) -> tuple[str, str]:
    from . import ledger as _ledger
    try:
        lock_components = lockhash.compute(workdir)
    except DdaError as exc:
        raise DdaError(f"cannot digest the amendment: {exc}") from None
    prev_lock_hash = "genesis"
    try:
        lock_records = [r for r in chain.read_records(_ledger.ledger_path(workdir))
                if r.get("type") in ("lock", "amendment") and isinstance(r.get("version"), int)]
        current_version = (_ledger_last_lock(workdir) or {}).get("version")
        older_records = [r for r in lock_records if isinstance(current_version, int) and r["version"] < current_version]
        if older_records:
            prev_lock_hash = max(older_records, key=lambda r: r["version"]).get("lock_hash") or "genesis"
    except (DdaError, OSError):
        pass
    try:
        spec_lock_record = _ledger_last_lock(workdir)
        reason = str((spec_lock_record or {}).get("reason") or "")
    except (DdaError, OSError):
        reason = ""
    payload = json.dumps({
        "prev_lock_hash": prev_lock_hash,
        "spec_hash": lock_components.spec_hash,
        "reason": reason,
        "review_history_digest": _review_history_digest(workdir),
    }, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), payload


def _split_case_sections(text: str) -> dict[str, str]:
    """Split a correction case into {lowercased section title: body}.

    Unlike the spec parser, this accepts any ``##`` header (cases are not
    specs) and never raises on unknown sections — the digest binds content,
    not the section vocabulary.
    """
    sections: dict[str, list[str]] = {}
    current = "__preamble__"
    sections[current] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        header_match = re.match(r"^##\s+(.+?)\s*#*\s*$", line)
        if header_match:
            current = header_match.group(1).strip().rstrip(":").strip().lower()
            sections.setdefault(current, [])
            continue
        sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _case_trigger_list(sections: dict[str, str]) -> list[str]:
    """Trigger keys from the ``## Trigger keys`` section and any legacy
    inline ``Trigger keys: a, b`` line (pre-template cases)."""
    found: list[str] = []

    def _split_blob(blob: str) -> None:
        # Only key-list lines count: "-" bullets or an explicit
        # "Trigger keys:" line. Prose around them is ignored.
        for line in blob.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("trigger keys:"):
                stripped = stripped.split(":", 1)[1]
            elif stripped.startswith("-"):
                stripped = stripped[1:].strip()
            else:
                continue
            for trigger in re.split(r"[,;]", stripped):
                trigger = trigger.strip().strip("- \t")
                if trigger:
                    found.append(trigger)

    _split_blob(sections.get("trigger keys", ""))
    for line in sections.get("__preamble__", "").splitlines():
        if line.strip().lower().startswith("trigger keys:"):
            _split_blob(line)
    return sorted(set(found))


def _case_question(sections: dict[str, str]) -> str:
    question_section = sections.get("review question", "").strip()
    if question_section:
        body = "\n".join(
            ln for ln in question_section.splitlines()
            if not ln.strip().lower().startswith("review question:")
        ).strip()
        inline = next(
            (ln.split(":", 1)[1].strip() for ln in question_section.splitlines()
             if ln.strip().lower().startswith("review question:")), "")
        return body or inline
    for line in sections.get("__preamble__", "").splitlines():
        if line.strip().lower().startswith("review question:"):
            return line.split(":", 1)[1].strip()
    return ""


def _canonical_case(text: str) -> str:
    """Canonical correction payload: fixed sections in a fixed order.

    Only the bound sections count — Trigger keys (sorted), the verbatim
    Deterministic check block, Review question, Source correction. Edits
    inside them re-key the case (the edited copy is an unapproved draft;
    the approved copy binds). Both the current template (``##`` sections)
    and legacy inline ``Trigger keys:`` / ``Review question:`` lines
    canonicalize, so old approved cases keep verifying.
    """
    sections = _split_case_sections(text)
    triggers = _case_trigger_list(sections)
    parts = [
        "## Trigger keys\n" + "\n".join(f"- {t}" for t in triggers),
        "## Deterministic check\n" + sections.get("deterministic check", "").strip(),
        "## Review question\n" + lockhash.normalize_ws(_case_question(sections)),
        "## Source correction\n" + lockhash.normalize_ws(sections.get("source correction", "")),
    ]
    return "\n".join(parts) + "\n"


def canonical_case(text: str) -> str:
    """Canonical form of a correction case (also used by the matcher)."""
    return _canonical_case(text)


def _correction_payload(workdir: Workdir, selector: str) -> tuple[str, str]:
    case_path = workdir.root / "evals" / "corrections" / selector / "case.md"
    if not case_path.is_file():
        raise DdaError(f"no correction case {selector!r} at evals/corrections/{selector}/case.md")
    try:
        payload = _canonical_case(case_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DdaError(f"cannot read correction case {selector!r}: {exc}") from None
    if not _case_trigger_list(_split_case_sections(payload)):
        raise DdaError(f"correction case {selector!r} names no trigger keys")
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), payload


def _definition_payload(workdir: Workdir, selector: str) -> tuple[str, str]:
    try:
        definition_text = (workdir.definitions / f"{selector}.md").read_text(encoding="utf-8")
    except OSError:
        raise DdaError(f"no registry definition {selector!r} (definitions/{selector}.md)") from None
    payload = lockhash.normalize_ws(definition_text) + "\n"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), payload


def release_reports(workdir: Workdir) -> dict[str, str]:
    """Report scope hashed into the signoff digest (mirrors the G8 scope)."""
    report_hashes: dict[str, str] = {}
    answer_path = workdir.analysis / "answer.md"
    if answer_path.is_file():
        try:
            report_hashes[".analysis/answer.md"] = hashlib.sha256(answer_path.read_bytes()).hexdigest()
        except OSError:
            pass
    reports_dir = workdir.root / "reports"
    if reports_dir.is_dir():
        for report_path in sorted(reports_dir.rglob("*.md")):
            if not report_path.is_file():
                continue
            try:
                relpath = report_path.relative_to(workdir.root).as_posix()
            except ValueError:
                continue
            try:
                report_hashes[relpath] = hashlib.sha256(report_path.read_bytes()).hexdigest()
            except OSError:
                continue
    return report_hashes


def _signoff_payload(workdir: Workdir) -> tuple[str, str]:
    spec_lock_record = _ledger_last_lock(workdir)
    if not spec_lock_record:
        raise DdaError("no lock yet; run `dda lock` before approving a signoff")
    from . import evaluate as _evaluate
    verdicts = _evaluate.evaluate(workdir, through="G7")["verdicts"]
    verdict_hash = _evaluate.verdict_digest(verdicts)
    verify_file = workdir.analysis / "verify.md"
    try:
        verify_hash = hashlib.sha256(verify_file.read_bytes()).hexdigest() if verify_file.is_file() else ""
    except OSError:
        verify_hash = ""
    reports = release_reports(workdir)
    if not reports:
        raise DdaError("no report to sign off on (write .analysis/answer.md or reports/<slug>.md)")
    payload = json.dumps({
        "lock_hash": spec_lock_record.get("lock_hash"),
        "verify_hash": verify_hash,
        "verdict_digest": verdict_hash,
        "reports": reports,
    }, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), payload


def _plan_payload(workdir: Workdir) -> tuple[str, str]:
    """The plan packet's digest: bound spec sections + config + definitions.

    One yes covers the tier, the spec, the config, and the metric
    definitions, because all of them are inside this payload (plan §5). An
    edit to any bound section or to config.yaml changes the digest, so the
    old yes no longer covers it; an edit to a free section does not.
    """
    if not workdir.spec_path.is_file():
        raise DdaError("no spec.md; `dda plan` needs the spec first")
    sections = lockhash.parse_sections(read_text_lf(workdir.spec_path))
    bound = {name: lockhash.normalize_ws(body) for name, body in sections.items()
             if name != lockhash.PREAMBLE and name not in FREE_SECTIONS}
    definitions: dict[str, str] = {}
    for pin in sorted({m.group(0) for m in lockhash.PIN_RE.finditer(sections.get("Metrics", ""))}):
        _digest, text, _proposed = lockhash.resolve_pin_any(workdir, pin)
        definitions[pin] = text
    payload = json.dumps({"format": "dda-plan-v1",
                          "spec_bound": json.dumps(bound, sort_keys=True),
                          "config": read_text_lf(workdir.config_path),
                          "definitions": definitions}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), payload


def _merge_proposals(workdir: Workdir, short_digest: str) -> list[str]:
    """Copy every pinned proposal into the registry, committed on its own.

    Runs inside the human's `dda approve plan` (F3(a)), so defguard still
    stops the agent from writing definitions/. The content is copied
    verbatim, so the pins resolve identically afterwards and the plan digest
    does not move.
    """
    sections = lockhash.parse_sections(read_text_lf(workdir.spec_path))
    merged: list[str] = []
    for pin in sorted({m.group(0) for m in lockhash.PIN_RE.finditer(sections.get("Metrics", ""))}):
        _digest, _text, proposed = lockhash.resolve_pin_any(workdir, pin)
        if not proposed:
            continue
        name = lockhash.PIN_RE.fullmatch(pin).group(1)
        proposal_path = workdir.definitions / "proposals" / f"{name}.md"
        registry_path = workdir.definitions / f"{name}.md"
        if not proposal_path.is_file():
            raise DdaError(f"pin {pin} resolved to a proposal that has since disappeared "
                           f"({proposal_path}); re-run `dda plan`")
        registry_path.write_bytes(proposal_path.read_bytes())
        merged.append(registry_path.relative_to(workdir.root).as_posix())
    if not merged:
        return []
    from . import deviations as _deviations
    from . import ledger as _ledger
    try:
        deviation_record = _deviations.append(workdir, "call",
                                 f"merged {len(merged)} proposed definition(s) into the registry",
                                 f"`dda approve plan {short_digest}` merges the pins the plan resolved",
                                 commit=False)
        if deviation_record:
            merged = merged + [_deviations.log_path(workdir).relative_to(workdir.root).as_posix()]
    except (DdaError, OSError):
        pass  # the merge is the promise; the deviation is best effort
    add_proc = _git(workdir, "add", "--", *merged)
    if add_proc.returncode != 0:
        raise DdaError(f"staging the merged definitions failed ({(add_proc.stderr or add_proc.stdout).strip()[:200]})")
    trailers = _ledger.chain_head_trailers(workdir)
    commit_message = f"dda merge definitions for plan {short_digest}"
    if trailers:
        commit_message += "\n\n" + "\n".join(trailers)
    commit_proc = _git(workdir, *_commit_user(workdir), "-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false",
             "commit", "--no-verify", "-q", "-m", commit_message, "--", *merged)
    if commit_proc.returncode != 0:
        raise DdaError(f"committing the merged definitions failed ({(commit_proc.stderr or commit_proc.stdout).strip()[-300:]})")
    return merged


def canonical_payload(workdir: Workdir, kind: str, selector: str | None = None) -> tuple[str, str]:
    """The (digest, canonical payload) the current workdir state requires.

    The ONLY place digests are computed. Raises DdaError when the digest is
    not computable from current state.
    """
    check_kind_artifact(kind)
    if kind == "config":
        return lockhash.config_hash(workdir), read_text_lf(workdir.config_path)
    if kind in ("spec", "tier"):
        if not workdir.spec_path.is_file():
            raise DdaError(f"no spec.md; cannot digest {kind}")
        payload = lockhash.normalized_spec(read_text_lf(workdir.spec_path))
        return lockhash.sha256_hex(payload), payload
    if kind == "amendment":
        return _amendment_payload(workdir)
    if kind == "correction":
        if not selector:
            raise DdaError("`dda approve correction` needs a case selector (e.g. `dda approve correction 001`)")
        return _correction_payload(workdir, selector)
    if kind == "definition":
        if not selector:
            raise DdaError("`dda approve definition` needs a definition name")
        return _definition_payload(workdir, selector)
    if kind == "signoff":
        return _signoff_payload(workdir)
    if kind == "plan":
        return _plan_payload(workdir)
    raise DdaError(f"unknown approval kind {kind!r}")


def current_digest(workdir: Workdir, kind: str, selector: str | None = None) -> str | None:
    """Digest for the current state, or None when not computable."""
    try:
        return canonical_payload(workdir, kind, selector)[0]
    except (DdaError, OSError):
        return None


# ---------- git plumbing ----------

def _git(workdir: Workdir, *args, check=True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(workdir.root), *args],
                          capture_output=True, text=True, check=False)


def _git_ok(workdir: Workdir, *args) -> bool:
    return _git(workdir, *args, check=False).returncode == 0


# Two path spaces meet here. Every `rel` dda builds (approval_rel, the
# `.analysis/approvals/...` prefix checks) is WORKDIR-relative. Git reports
# `show --name-status` paths, and resolves `<rev>:<path>`, relative to the
# REPO ROOT. They coincide only when the workdir IS the repo root; a workdir
# nested in a bigger repo (`project/analysis/`) gets `analysis/.analysis/...`
# from git. `_only_added_file` therefore strips the workdir's repo prefix
# (`git rev-parse --show-prefix`, "" at the root) so callers only ever see
# workdir-relative paths, and blobs are read via `_show_blob`, which uses
# git's `<rev>:./<path>` form (resolved against `-C wd.root`, i.e. the
# workdir) instead of the root-relative `<rev>:<path>`.

def _repo_prefix(workdir: Workdir) -> str | None:
    """The workdir's path relative to the git repo root, POSIX with a
    trailing slash ("analysis/"), "" when the workdir is the root, None
    when not in a repo."""
    git_proc = _git(workdir, "rev-parse", "--show-prefix")
    if git_proc.returncode != 0:
        return None
    return git_proc.stdout.strip().replace("\\", "/")


def _show_blob(workdir: Workdir, sha: str, relpath: str) -> subprocess.CompletedProcess:
    """`git show <sha>:<rel>` for a WORKDIR-relative `rel` (see above)."""
    return _git(workdir, "show", f"{sha}:./{relpath}")


# ---------- dda approve ----------

def _approver_names(config: dict) -> list[str]:
    """Configured approver handles (display + `--who` default). No key material."""
    names: list[str] = []
    for entry in config.get("approvers") or []:
        if isinstance(entry, dict):
            name = str(entry.get("name") or "").strip()
            if name:
                names.append(name)
    return names


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _normalize_when(value: str | None) -> str:
    """The time the yes was said: `now`, or a stated date/date-time."""
    if value is None or not str(value).strip() or str(value).strip().lower() == "now":
        return _now()
    when = " ".join(str(value).split())
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}", when):
        when = when.replace(" ", "T", 1)
    if not _WHEN_RE.match(when):
        raise DdaError(f"--when must be a date (2026-11-22) or an ISO date-time, got {value!r}")
    return when


def _as_instant(value: str) -> tuple[datetime, bool]:
    """Parse a stored `when`/`recorded_at` value. Naive times are local."""
    raw = str(value).strip()
    date_only = bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw))
    try:
        timestamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise DdaError(f"cannot read approval time {value!r}") from None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return timestamp, date_only


def _reject_when_after_record(when_said: str, recorded_at: str) -> None:
    """A yes cannot be said after the record that captures it was written."""
    said, date_only = _as_instant(when_said)
    written, _ = _as_instant(recorded_at)
    said_after_record = said.date() > written.date() if date_only else said > written
    if said_after_record:
        raise DdaError(f"--when {when_said} is later than the record time {recorded_at}; "
                       "a chat yes cannot be recorded before it was said")


def approval_fields(approval_record: dict) -> dict:
    """Who said yes, when, and the words — from a record of any format.

    v3 records carry an `approval` block, the only shape that is a chat yes.
    Older records (signed, unsigned, Telegram, chat) predate the chat-yes
    format: `legacy` marks them, and `verify_approval` fails them closed as
    MALFORMED rather than reporting anything they did not say.
    """
    approval_block = approval_record.get("approval")
    if isinstance(approval_block, dict):
        return {"who": str(approval_block.get("who") or ""), "when": str(approval_block.get("when") or ""),
                "yes": str(approval_block.get("yes") or ""), "recorded_at": str(approval_block.get("recorded_at") or ""),
                "legacy": False}
    who = ""
    when = str(approval_record.get("created_at") or "")
    for channel_name in ("chat", "telegram"):
        channel_block = approval_record.get(channel_name)
        if isinstance(channel_block, dict) and channel_block.get("approver"):
            who = str(channel_block.get("approver"))
            when = str(channel_block.get("confirmed_at") or when)
            break
    if not who:
        names = [str(a.get("name")) for a in (approval_record.get("approvers") or [])
                 if isinstance(a, dict) and a.get("name")]
        who = names[0] if names else ""
    return {"who": who, "when": when, "yes": "", "recorded_at": str(approval_record.get("created_at") or ""),
            "legacy": True}


def _commit_user(workdir: Workdir) -> list[str]:
    if not _git(workdir, "config", "--get", "user.email").stdout.strip():
        return ["-c", "user.name=dda", "-c", "user.email=dda@localhost"]
    return []


def _retire_tracked_record(workdir: Workdir, relpath: str, reason: str) -> str | None:
    """Delete a tracked approval file in its own commit, so the next record
    can be added cleanly (`_only_added_file` keeps its one-added-file
    invariant). Returns the commit sha, or None when nothing was tracked."""
    if not _git(workdir, "ls-files", "--", relpath).stdout.strip():
        return None
    from . import ledger as _ledger
    commit_message = f"dda retire approval record {relpath}\n\n{reason}"
    trailers = _ledger.chain_head_trailers(workdir)
    if trailers:
        commit_message += "\n\n" + "\n".join(trailers)
    rm_proc = _git(workdir, "rm", "-q", "--", relpath)
    if rm_proc.returncode != 0:
        raise DdaError(f"cannot remove the old approval file {relpath} ({rm_proc.stderr.strip()[-200:]})")
    commit_proc = _git(workdir, *_commit_user(workdir), "-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false",
             "commit", "--no-verify", "-q", "-m", commit_message, "--", relpath)
    if commit_proc.returncode != 0:
        raise DdaError(f"committing the retirement of {relpath} failed ({commit_proc.stderr.strip()[-200:]})")
    return _git(workdir, "rev-parse", "HEAD").stdout.strip()


def do_approve(workdir: Workdir, kind: str, artifact: str | None = None,
               who: str | None = None, yes: str | None = None,
               when: str | None = None, message: str | None = None) -> dict:
    """Record your chat yes for the current content and commit the record.

    `yes` is the verbatim words you said and is required: it IS the approval.
    `who` defaults to the single configured approver. `when` is when the yes
    was said (default now); `recorded_at` is the write time. The record
    carries no signature, key, or message id.

    `artifact`, when given, is a selector (correction case id, definition
    name) or must equal the computed digest — free-form tokens are rejected.
    """
    workdir.require_initialized()
    check_kind_artifact(kind, artifact)
    words = str(yes or "").strip()
    if not words:
        raise DdaError("an approval IS the chat yes: pass the words you said, verbatim, "
                       'with --yes "..." (there is nothing else to record)')
    if message and _TRAILER_PLANT_RE.search(message):
        raise DdaError("approval notes must not contain `Dda-...:` lines: the note becomes the "
                       "commit message, so such a line would forge commit trailers")
    selector = artifact if kind in ("correction", "definition") else None
    digest, payload = canonical_payload(workdir, kind, selector)
    if artifact is not None and kind not in ("correction", "definition"):
        if not _DIGEST16_RE.match(artifact):
            raise DdaError(f"explicit artifact tokens are removed: `dda approve {kind}` computes "
                           f"the digest from current state (got {artifact[:32]!r}; pass the 16+ hex "
                           f"digest prefix dda prints, or nothing)")
        if not (artifact == digest or digest.startswith(artifact)):
            raise DdaError(f"explicit artifact tokens are removed: `dda approve {kind}` computes "
                           f"the digest from current state (current {digest[:16]}, got {artifact[:16]})")
    try:
        config = load_config(workdir)
    except DdaError as exc:
        raise DdaError(f"cannot approve with an invalid config.yaml: {exc}") from None
    approver_names = _approver_names(config)
    who_name = " ".join(str(who or "").split()) or (approver_names[0] if len(approver_names) == 1 else "")
    if not who_name:
        raise DdaError("say who said yes with --who NAME"
                       + (f" (configured approvers: {', '.join(approver_names)})" if approver_names else ""))
    if len(who_name) > 64 or not re.match(r"^[A-Za-z0-9_.\- ]+$", who_name):
        raise DdaError(f"--who must be a handle (letters, digits, _.- and spaces), got {who_name!r}")
    if approver_names:
        # `approvers:` is the list of who may say yes (§4.5). When it is
        # configured, a name outside it is not an approver, whatever the
        # record would say. Match case-insensitively, keep the configured
        # spelling so the footer and index name the configured handle.
        canonical_names = {n.casefold(): n for n in approver_names}
        matched_name = canonical_names.get(who_name.casefold())
        if matched_name is None:
            raise DdaError(f"--who {who_name!r} is not a configured approver "
                           f"(approvers: {', '.join(approver_names)}); add the name to config.yaml "
                           "under approvers: if that person may say yes (§4.5)")
        who_name = matched_name
    when_said = _normalize_when(when)
    recorded_at = _now()
    _reject_when_after_record(when_said, recorded_at)
    short_digest = digest[:16]
    relpath = approval_rel(kind, short_digest)
    record_path = approval_path(workdir, kind, short_digest)
    if _git(workdir, "rev-parse", "--show-toplevel").returncode != 0:
        raise DdaError(f"{workdir.root} is not a git repo; approvals must be committable")
    # F3(a): the plan yes also merges the definitions it pinned, in a commit
    # of its own, so the approval commit below still adds exactly one file.
    if kind == "plan":
        _merge_proposals(workdir, short_digest)
    # A record for this exact digest already committed: a v3 record with the
    # words is final (refuse a silent second yes); anything older (v1/v2,
    # signed/unsigned/channel) is retired in its own commit and replaced, so
    # this exact state ends up with a verbatim chat yes on file.
    if record_path.is_file():
        try:
            existing_record = json.loads(record_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            existing_record = None
        if isinstance(existing_record, dict) and _record_digest(existing_record) == digest:
            if existing_record.get("format") == FORMAT and str((existing_record.get("approval") or {}).get("yes") or "").strip():
                existing_commits = _git(workdir, "log", "--diff-filter=A", "--format=%H", "--", relpath).stdout.strip()
                raise DdaError(f"{relpath} already carries a recorded chat yes"
                               + (f" (commit {existing_commits.splitlines()[0][:12]})" if existing_commits else "")
                               + f"; `dda approved {kind}` shows it")
            _retire_tracked_record(workdir, relpath, f"pre chat-yes record for {kind} {short_digest} replaced")
    record = {
        "format": FORMAT,
        "kind": kind,
        "digest": digest,
        "artifact": digest,  # compat alias; filename and binding key is the digest
        "selector": selector,
        "payload": payload,
        "workdir_id": workdir.id,
        "config_hash": lockhash.config_hash(workdir),
        "spec_hash": current_artifact(workdir, "spec"),
        "approval": {"who": who_name, "when": when_said, "yes": words,
                     "recorded_at": recorded_at},
        "method": METHOD_CHAT_YES,
        "created_at": recorded_at,
        "note": message or "",
    }
    approvals_dir(workdir).mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    from . import ledger as _ledger
    # Pin chain lengths in the commit message so a later restore of an
    # older prefix fails closed against git history.
    trailers = _ledger.chain_head_trailers(workdir)
    commit_message = message or f"dda record approval {kind} {short_digest}: chat yes from {who_name} at {when_said}"
    if trailers:
        commit_message = commit_message + "\n\n" + "\n".join(trailers)
    _git(workdir, "add", "--", relpath)
    commit_proc = _git(workdir, *_commit_user(workdir), "-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false",
             "commit", "--no-verify", "-q", "-m", commit_message, "--", relpath)
    if commit_proc.returncode != 0:
        commit_error = (commit_proc.stderr or commit_proc.stdout).strip()[-400:]
        raise DdaError(f"committing the approval failed ({commit_error})")
    commit_sha = _git(workdir, "rev-parse", "HEAD").stdout.strip()
    # The commit must add exactly this one approval file: chain checkpoints
    # ride in the commit message, never the tree.
    if _only_added_file(workdir, commit_sha) != relpath:
        raise DdaError(f"approval commit {commit_sha[:12]} touches more than {relpath}; "
                       "an approval commit must add exactly one approval file (§4.5)")
    return {"kind": kind, "artifact": digest, "digest": digest, "file": relpath,
            "commit": commit_sha, "who": who_name, "when": when_said, "yes": words,
            "recorded_at": recorded_at, "method": METHOD_CHAT_YES}


def _only_added_file(workdir: Workdir, sha: str, prefix: str | None = None) -> str | None:
    """The single approval file added by commit `sha`, WORKDIR-relative, else None.

    Exact: the commit must add exactly one file and touch nothing else
    (chain checkpoints ride in the commit message as Dda-Chain-Head
    trailers, never the tree) — anything else disqualifies the commit.
    Git reports repo-root-relative paths; the workdir's repo prefix is
    stripped (pass `prefix` to reuse one `_repo_prefix` lookup across a
    loop). A file added outside this workdir is not ours: None.
    """
    if prefix is None:
        prefix = _repo_prefix(workdir)
        if prefix is None:
            return None
    show_proc = _git(workdir, "show", "--pretty=format:", "--name-status", sha)
    lines = [line for line in show_proc.stdout.splitlines() if line.strip()]
    added_paths = []
    for line in lines:
        added_match = re.match(r"^A\t(.*)$", line)
        if added_match:
            added_paths.append(added_match.group(1).replace("\\", "/"))
            continue
        return None
    if len(added_paths) != 1:
        return None
    added_path = added_paths[0]
    if prefix:
        if not added_path.startswith(prefix):
            return None
        added_path = added_path[len(prefix):]
    return added_path


# ---------- dda approved ----------

def _adding_commits(workdir: Workdir, relpath: str) -> list[str]:
    log_proc = _git(workdir, "log", "--diff-filter=A", "--format=%H", "--", relpath)
    if log_proc.returncode != 0:
        return []
    return [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()]


def _record_digest(approval_record: dict) -> str | None:
    digest = approval_record.get("digest") or approval_record.get("artifact")
    return digest if isinstance(digest, str) and digest else None


def _resolve_record(workdir: Workdir, kind: str, ref: str | None) -> tuple[dict | None, str | None, str | None]:
    """Find the approval record for `ref` among committed approval commits.

    Returns (record, commit_sha, rel). `ref` may be a digest, a digest
    prefix, a selector (correction case id, definition name), or a legacy
    v1 artifact token. Ref None means the current digest.
    """
    target_ref = ref or current_digest(workdir, kind)
    if target_ref is None:
        return None, None, None
    log_proc = _git(workdir, "log", "--reverse", "--topo-order", "--diff-filter=A", "--format=%H", "--",
             ".analysis/approvals")
    commit_shas = [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()] if log_proc.returncode == 0 else []
    candidates: list[tuple[dict, str, str]] = []
    prefix = _repo_prefix(workdir)
    for commit_sha in commit_shas:
        added_relpath = _only_added_file(workdir, commit_sha, prefix)
        if not added_relpath or not added_relpath.startswith(f".analysis/approvals/{kind}-"):
            continue
        try:
            candidate_record = json.loads(_show_blob(workdir, commit_sha, added_relpath).stdout)
        except (ValueError, subprocess.SubprocessError):
            continue
        if not isinstance(candidate_record, dict) or candidate_record.get("kind") != kind:
            continue
        candidate_digest = _record_digest(candidate_record)
        if not candidate_digest:
            continue
        if candidate_digest == target_ref or candidate_digest.startswith(target_ref) or target_ref.startswith(candidate_digest):
            candidates.append((candidate_record, commit_sha, added_relpath))
        elif kind in ("correction", "definition") and candidate_record.get("selector") == target_ref:
            candidates.append((candidate_record, commit_sha, added_relpath))
    if not candidates:
        return None, None, None
    # Newest commit wins (re-approvals supersede).
    candidates.sort(key=lambda c: commit_shas.index(c[1]))
    return candidates[-1]


def verify_approval(workdir: Workdir, kind: str, artifact: str | None = None) -> dict:
    """Check whether a recorded yes covers the current state. Typed verdict.

    `state` is an `ApprovalState` value. `recorded` is True only for
    RECORDED. `who`, `when`, and `yes` come from the committed record: the
    record shows what was said and when, and makes no claim about who typed
    it. Payload/digest comparison uses the committed copy read from git,
    never the worktree file.
    """
    workdir.require_initialized()
    check_kind_artifact(kind, artifact)
    base = {"kind": kind, "artifact": artifact, "recorded": False,
            "state": ApprovalState.MISSING.value}

    def fail(state: ApprovalState, reason: str, **extra) -> dict:
        return {**base, "state": state.value, "reason": reason, **extra}

    approval_record, commit_sha, relpath = _resolve_record(workdir, kind, artifact)
    if approval_record is None:
        if kind in ("correction", "definition") and artifact and not _DIGEST_RE.match(artifact):
            hint = (f'`dda approve {kind} {artifact} --yes "..."`, then '
                    f"`dda approved {kind} {artifact}`")
        else:
            hint = f'`dda approve {kind} --yes "..."`, then `dda approved {kind}`'
        return fail(ApprovalState.MISSING,
                    f"no committed {kind} approval covers {artifact or 'current state'}; {hint}")
    assert commit_sha is not None and relpath is not None
    fields = approval_fields(approval_record)
    extra = {"commit": commit_sha, "digest": _record_digest(approval_record), "who": fields["who"],
             "when": fields["when"], "yes": fields["yes"], "recorded_at": fields["recorded_at"],
             "legacy": fields["legacy"], "method": approval_record.get("method")}
    if fields["legacy"]:
        # A record with no `approval` block (v1/v2: signed, unsigned,
        # Telegram, chat) holds no verbatim yes. It is not a chat-yes
        # approval: it never prints as one, never passes a gate, and is
        # never RECORDED — re-record it under v3 or fail closed (§4.5).
        return fail(ApprovalState.MALFORMED,
                    f"{relpath} is a pre chat-yes record with no approval block (who, when, and the "
                    f"exact words): it is not an approval under §4.5. Re-record it with "
                    f'`dda approve {kind} ... --yes "<your words>"`', **extra)
    if not _git_ok(workdir, "merge-base", "--is-ancestor", commit_sha, "HEAD"):
        return fail(ApprovalState.UNCOMMITTED,
                    f"{relpath} is committed as {commit_sha[:12]} but that commit is not on this branch "
                    "(approvals must be git commits on this branch, §4.5)", **extra)
    record_path = workdir.root / relpath
    if not record_path.is_file():
        return fail(ApprovalState.MISSING,
                    f"{relpath} was approved in {commit_sha[:12]} but is deleted from the workdir; "
                    "restore it or re-approve", **extra)
    try:
        committed_text = _show_blob(workdir, commit_sha, relpath).stdout
        worktree_text = record_path.read_text(encoding="utf-8")
    except OSError as exc:
        return fail(ApprovalState.MISSING, f"{relpath} is unreadable ({exc})", **extra)
    digest = _record_digest(approval_record)
    if worktree_text != committed_text:
        return fail(ApprovalState.UNCOMMITTED,
                    f"{relpath} has uncommitted changes after {commit_sha[:12]}; the committed copy governs "
                    "(commit the change or restore the file)", **extra)
    if _only_added_file(workdir, commit_sha) != relpath:
        return fail(ApprovalState.MALFORMED,
                    f"{relpath} is committed as {commit_sha[:12]} but that commit touches more than {relpath}; "
                    "an approval commit adds exactly one approval file", **extra)
    # Coverage: the approved digest must equal the current digest. Only a
    # v3 record carries an embedded payload; a record without one cannot
    # bind content and fails closed (re-record under v3).
    expected_digest = current_digest(workdir, kind, approval_record.get("selector"))
    if expected_digest is None:
        # Verified read: the coverage digest is recomputed from workdir
        # evidence (reports, review history, gate verdicts). When that
        # evidence does not verify (deleted/stashed chains, torn files),
        # the approval cannot move toward valid on an unproven current
        # state — hold STALE so re-approval is required. A merely
        # uncomputable digest over healthy evidence keeps the legacy
        # fall-through below.
        from . import ledger as _ledger
        try:
            chain_problems, _merged = _ledger.verify_all(workdir, merge=False)
        except (DdaError, OSError):
            chain_problems = ["evidence chains unreadable"]
        if chain_problems:
            return fail(ApprovalState.STALE,
                        f"cannot recompute the current {kind} digest: evidence chains do not verify "
                        f"({chain_problems[0][:120]}); restore the workdir before re-approval", **extra)
    if approval_record.get("format") != FORMAT or not isinstance(approval_record.get("payload"), str) or not approval_record["payload"]:
        return fail(ApprovalState.MALFORMED,
                    f"{relpath} is not a {FORMAT} record with an embedded payload; re-record the "
                    f'chat yes with `dda approve {kind} ... --yes "..."`', **extra)
    if expected_digest is not None and digest != expected_digest:
        return fail(ApprovalState.STALE,
                    f"approval covers {(digest or '?')[:12]} but the current {kind} is "
                    f"{expected_digest[:12]} (an approval of an older version does not cover this one)",
                    **extra)
    if isinstance(approval_record.get("payload"), str) and approval_record["payload"]:
        # A record whose embedded payload does not hash to its own digest
        # is forged or corrupted (the digest was copied onto different
        # content): it covers nothing. STALE forces re-approval, and this
        # check runs before any state reasoning so a forged payload can
        # never count.
        if hashlib.sha256(approval_record["payload"].encode("utf-8")).hexdigest() != digest:
            return fail(ApprovalState.STALE,
                        f"{relpath} embeds a payload that does not hash to its approval digest "
                        f"{(digest or '?')[:12]} (forged or corrupted; re-approve)", **extra)
    if not fields["who"] or not fields["when"] or not fields["yes"]:
        return fail(ApprovalState.MALFORMED,
                    f"{relpath} has no complete chat-yes record (who, when, and the exact words are "
                    "all required); re-record it", **extra)
    short_digest = (digest or "")[:12]
    reason = (f"recorded yes: {kind} {short_digest} — {fields['who']} at {fields['when']}: "
              f"\"{fields['yes']}\"")
    return {**base, **extra, "state": ApprovalState.RECORDED.value, "recorded": True,
            "signer": fields["who"] or None, "reason": reason}


def approved_payload(workdir: Workdir, kind: str, ref: str | None = None) -> tuple[dict, str]:
    """The approved (record, canonical payload) read from git.

    Gates execute this copy, never the working copy. Raises DdaError when
    no committed approval resolves.
    """
    workdir.require_initialized()
    check_kind_artifact(kind)
    resolved_record, commit_sha, relpath = _resolve_record(workdir, kind, ref)
    if resolved_record is None or commit_sha is None or relpath is None:
        raise DdaError(f"no committed {kind} approval covers {ref or 'current state'}")
    if not _git_ok(workdir, "merge-base", "--is-ancestor", commit_sha, "HEAD"):
        raise DdaError(f"{kind} approval {commit_sha[:12]} is not on this branch")
    try:
        committed_text = _show_blob(workdir, commit_sha, relpath).stdout
        record = json.loads(committed_text)
    except (ValueError, subprocess.SubprocessError) as exc:
        raise DdaError(f"{kind} approval {commit_sha[:12]} is not readable from git ({exc})") from None
    payload = record.get("payload")
    if not isinstance(payload, str) or not payload:
        raise DdaError(f"{kind} approval {commit_sha[:12]} embeds no canonical payload (v1 record; re-approve)")
    if approval_fields(record)["legacy"]:
        raise DdaError(f"{kind} approval {commit_sha[:12]} has no approval block (pre chat-yes record); "
                       "re-record it with --yes (§4.5)")
    return record, payload


def list_approvals(workdir: Workdir, kind: str) -> list[dict]:
    """Every committed approval commit of `kind`, oldest first.

    Each entry: {record, commit, rel}. Used to enumerate bound cases and
    definitions from git history rather than the working dir.
    """
    check_kind_artifact(kind)
    log_proc = _git(workdir, "log", "--reverse", "--topo-order", "--diff-filter=A", "--format=%H", "--",
             ".analysis/approvals")
    if log_proc.returncode != 0:
        return []
    approved_entries = []
    prefix = _repo_prefix(workdir)
    for commit_sha in [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()]:
        added_relpath = _only_added_file(workdir, commit_sha, prefix)
        if not added_relpath or not added_relpath.startswith(f".analysis/approvals/{kind}-"):
            continue
        if not _git_ok(workdir, "merge-base", "--is-ancestor", commit_sha, "HEAD"):
            continue
        try:
            approval_record = json.loads(_show_blob(workdir, commit_sha, added_relpath).stdout)
        except (ValueError, subprocess.SubprocessError):
            continue
        if isinstance(approval_record, dict) and approval_record.get("kind") == kind and _record_digest(approval_record):
            approved_entries.append({"record": approval_record, "commit": commit_sha, "rel": added_relpath})
    return approved_entries


def do_approved(workdir: Workdir, kind: str, artifact: str | None = None) -> dict:
    """Re-read a recorded yes and record the verdict in approvals.index.jsonl."""
    from . import ledger
    check_kind_artifact(kind)
    if artifact is None and kind in ("correction", "definition"):
        raise DdaError(f"`dda approved {kind}` needs a case/definition selector or digest")
    verdict = verify_approval(workdir, kind, artifact)
    index_record = {
        "type": "approval", "kind": kind, "artifact": verdict.get("digest") or artifact,
        "digest": verdict.get("digest"), "commit": verdict.get("commit"),
        "who": verdict.get("who"), "when": verdict.get("when"), "yes": verdict.get("yes"),
        "recorded": verdict["recorded"], "state": verdict["state"],
        "method": verdict.get("method"),
        "reason": verdict["reason"],
    }
    # N7: embed the canonical payload so a later history rewrite (`git
    # reset --hard`, rebase, filter-branch, update-ref) cannot drop the
    # binding — match_evals re-resolves index-known approvals from this
    # record even when the commit is no longer on the branch. Best effort:
    # a missing payload only loses the fast path (git object store next).
    try:
        _approval_record, _payload = approved_payload(workdir, kind, artifact)
        if isinstance(_payload, str) and _payload:
            index_record["payload"] = _payload
    except DdaError:
        pass
    chain.append(ledger.approvals_index(workdir), index_record)
    return verdict


def index_approvals(workdir: Workdir, kind: str) -> list[dict]:
    """Every `dda approved` verdict recorded in approvals.index.jsonl.

    The index is an untracked chain that survives `git reset --hard` and
    rebases (unlike `git log` ancestry), so evals matching consults it to
    keep history rewrites from unbinding cases (N7). Returns oldest first.
    """
    from . import ledger
    check_kind_artifact(kind)
    try:
        index_records = chain.read_records(ledger.approvals_index(workdir))
    except OSError:
        return []
    return [r for r in index_records
            if isinstance(r, dict) and r.get("type") == "approval" and r.get("kind") == kind]


def recorded_approvals(workdir: Workdir) -> list[dict]:
    """LIVE recorded-yes verdicts, one per kind that has one (re-checked now).

    Rebuilt from `verify_approval` per kind, never from the verdict index: a
    stale row (approval superseded, state drifted) must not keep rendering
    as approved. A kind whose check errors is skipped. The footer reads
    who/when from here (§4.5).
    """
    recorded: list[dict] = []
    for kind in KINDS:
        try:
            verdict = verify_approval(workdir, kind)
        except (DdaError, OSError):
            continue
        if verdict.get("state") == ApprovalState.RECORDED.value and verdict.get("recorded"):
            recorded.append(verdict)
    return recorded


def latest_record(workdir: Workdir, kind: str, artifact: str) -> dict | None:
    """Newest approvals.index.jsonl verdict for this kind+digest, else None."""
    from . import ledger
    matching_records = [record for record in chain.read_records(ledger.approvals_index(workdir))
            if record.get("type") == "approval" and record.get("kind") == kind
            and (record.get("digest") == artifact or record.get("artifact") == artifact)]
    return matching_records[-1] if matching_records else None


def config_status(workdir: Workdir) -> dict:
    """Status of the config approval for the current config hash.

    Never raises: unknown states come back as {state: ...} so G4 and the
    footer can report instead of crash. `state` is an ApprovalState value
    (plus "unknown" when the digest itself is not computable).
    """
    try:
        config_hash = lockhash.config_hash(workdir)
    except (DdaError, OSError) as exc:
        return {"state": "unknown", "detail": str(exc)}
    try:
        config = load_config(workdir)
    except DdaError as exc:
        return {"state": "unknown", "config_hash": config_hash, "detail": str(exc)}
    base = {"config_hash": config_hash, "approvers": config.get("approvers") or [],
            "approver_names": _approver_names(config)}
    verdict = verify_approval(workdir, "config", config_hash)
    state = verdict["state"]
    if state in HUMAN_STATES:
        return {**base, "state": state,
                "detail": f"commit {str(verdict.get('commit') or '')[:12]}; {method_label(verdict)}",
                "who": verdict.get("who"), "when": verdict.get("when"), "yes": verdict.get("yes"),
                "record": latest_record(workdir, "config", config_hash)}
    if state == ApprovalState.MISSING.value:
        return {**base, "state": state, "detail": "no config approval for this config hash"}
    return {**base, "state": state, "detail": verdict["reason"],
            "record": latest_record(workdir, "config", config_hash)}


__all__ = ["KINDS", "ApprovalState", "HUMAN_STATES", "is_human", "method_label",
           "METHOD_CHAT_YES", "approvals_dir", "approval_rel", "approval_path",
           "check_kind_artifact", "current_artifact", "current_digest", "canonical_payload",
           "canonical_case", "release_reports", "approved_payload", "list_approvals",
           "do_approve", "do_approved", "verify_approval", "latest_record",
           "config_status", "approval_fields", "recorded_approvals"]
