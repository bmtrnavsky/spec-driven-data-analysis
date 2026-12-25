"""Phase 5 gates: G0 intake, G8 report, G9 archive (SPEC §3 rows 0/8/9, §14 item 5)."""
from __future__ import annotations

import json
import re
import unicodedata

from .layout import DdaError, Workdir, read_text_lf
from . import lockhash, lockstate

# Intra-sentence punctuation that must NOT split: it occurs inside a single
# sentence (contractions, possessives, hyphenated words, numbers, percents,
# issue/PR references, quoted speech, item separators) and is excluded from
# the derived terminator set below.
_TERMINATOR_KEEP = frozenset([
    ",", "'", '"', "-", "#", "$", "%", "&", "*", "@", "\\",
    "、",  # IDEOGRAPHIC COMMA — comma-like item separator
])

_TERMINATOR_CLASS: str | None = None


def _terminator_class() -> str:
    """Regex character class of sentence terminators, derived from the Unicode
    character database instead of a hand-maintained list: every codepoint
    whose General_Category is Po (Other_Punctuation) or Pd
    (Dash_Punctuation) — the categories that carry sentence-terminal
    punctuation in every script (ASCII . ! ? ; :, CJK 。 ？ ！ ；, the
    DEVANAGARI DANDA ।, ARABIC ؟, FULLWIDTH ．, ‼ ⁇ ⁈ ⁉, …) — plus U+002F
    SOLIDUS, minus the intra-sentence punctuation in _TERMINATOR_KEEP. New
    Unicode sentence punctuation lands in Po/Pd by definition, so no
    per-codepoint patch is ever needed here. Built lazily and cached: the
    full-range category walk runs once per process."""
    global _TERMINATOR_CLASS
    if _TERMINATOR_CLASS is None:
        kept_punctuation = _TERMINATOR_KEEP
        terminator_chars = sorted(
            chr(code)
            for code in range(0x110000)
            if (chr(code) == "/" or unicodedata.category(chr(code)) in ("Po", "Pd"))
            and chr(code) not in kept_punctuation
        )
        _TERMINATOR_CLASS = "[" + "".join(re.escape(c) for c in terminator_chars) + "]+"
    return _TERMINATOR_CLASS
_INVISIBLE_RE = re.compile(
    "[\u00ad\u034f\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\u206a\u206b\u206c\u206d\u206e\u206f"
    "\ufeff]"
)

# Abbreviations whose period must not split a sentence (case-insensitive;
# \b keeps "1st."-style numerics and mid-word matches unmasked).
_ABBREV_RE = re.compile(
    r"\b(?:Mr|Mrs|Ms|Dr|Prof|Rev|Gen|Col|Maj|Sgt|Lt|Capt|St|Jr|Sr|vs|etc)\."
    r"|\b[eE]\.[gG]\.|\b[iI]\.[eE]\.",
    re.IGNORECASE,
)


def _sentence_fragments(question: str) -> list[str]:
    """Split on sentence boundaries (Unicode-derived terminator set).

    Every terminator run splits, even with no following space and even
    before a lowercase letter (``Rise?Ship it``, ``Rise?ship it`` are two
    sentences). The question is NFKC-normalized first (fullwidth stops and
    punctuation fold to ASCII), then decimal points, clock times, and
    letter/letter slashes (``v2.5``, ``12:30``, ``A/B``) are masked so they
    do not count as new sentences, as are common abbreviations (``Mr.``,
    ``Mrs.``, ``Dr.``, ``e.g.``, ...). Zero-width and other invisible
    characters are stripped first so they cannot hide a boundary.
    """
    normalized = unicodedata.normalize("NFKC", " ".join(question.split()))
    normalized = _INVISIBLE_RE.sub("", normalized)
    normalized = _ABBREV_RE.sub(lambda m: m.group(0).replace(".", "\x00"), normalized)
    masked = re.sub(r"(?<=\d)[.:/](?=\d)", "\x00", normalized)
    masked = re.sub(r"(?<=[A-Za-z0-9])/(?=[A-Za-z0-9])", "\x01", masked)
    raw_fragments = re.split(_terminator_class(), masked)
    fragments = []
    for fragment in raw_fragments:
        fragment = fragment.replace("\x00", ".").replace("\x01", "/")
        if fragment.strip():
            fragments.append(fragment)
    return fragments


def gate_g0(workdir: Workdir) -> tuple[bool, str, dict]:
    """Intake gate: question stated as one sentence; decision it informs named."""
    workdir.require_initialized()
    spec_text = read_text_lf(workdir.spec_path)
    sections = lockhash.parse_sections(spec_text)
    question = sections.get("Question", "").strip()
    decision = (sections.get("Decision it informs", "") or sections.get("Decision", "")).strip()
    if not question:
        return False, "G0 fail: no Question section in spec.md", {}
    if not decision:
        return False, "G0 fail: no Decision section in spec.md", {}
    if len(_sentence_fragments(question)) > 1:
        return False, "G0 fail: question is not one sentence", {}
    return True, "G0 pass: question and decision stated", {"question": question[:120]}


def gate_g8(workdir: Workdir, report: str | None = None) -> tuple[bool, str, dict]:
    """Report gate: footer values recompute; labels present; sign-off at PUBLISH."""
    from . import footer as _footer
    from pathlib import Path as _Path
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return False, "G8 fail: no spec.lock (run `dda lock` first)", {}
    lock_state, lock_detail, _ = lockstate.quick_status(workdir)
    if lock_state != "valid":
        return False, "G8 fail: lock not valid (%s: %s)" % (lock_state, lock_detail), {}
    if report is not None:
        report_relpath = _Path(report)
        if report_relpath.is_absolute() or ".." in report_relpath.parts:
            return False, "G8 fail: --report must be a workdir-relative path without '..'", {}
        report_path = workdir.root / report_relpath
        try:
            resolved_root = workdir.root.resolve()
            report_path.resolve().relative_to(resolved_root)
        except (OSError, ValueError):
            return False, "G8 fail: --report escapes the workdir", {}
        if not report_path.is_file():
            return False, "G8 fail: --report %s does not exist" % report, {}
        report_paths = [report_path]
        reports_dir = workdir.root / "reports"
        unchecked_report_count = 0
        if reports_dir.is_dir():
            try:
                resolved_report = report_path.resolve()
            except OSError:
                resolved_report = report_path
            unchecked_report_count = sum(1 for candidate_report in reports_dir.rglob("*.md") if candidate_report.resolve() != resolved_report)
        if unchecked_report_count:
            # A selective pass that leaves other reports unchecked is a
            # bypass, not a gate: a footerless sibling would go unverified
            # while the verdict says pass. Fail and name the scope.
            return False, (f"G8 fail: --report {report} checks one report while "
                           f"{unchecked_report_count} other report(s) go unchecked "
                           f"(run default-scope `dda gate G8` to check all)"), {}
        scope_note = " (scope: --report %s)" % report
    else:
        scope_note = ""
        report_paths = []
        answer_path = workdir.analysis / "answer.md"
        if answer_path.is_file():
            if _footer.extract(read_text_lf(answer_path)) is None:
                return False, ("G8 fail: .analysis/answer.md present without a verifiable "
                                "provenance footer (run `dda report` to stamp it)"), {}
            report_paths.append(answer_path)
        reports_dir = workdir.root / "reports"
        if reports_dir.exists():
            # Recursive: a nested reports/**/*.md never checked is a report
            # that never verifies (§11 smuggling surface).
            report_paths.extend(sorted(reports_dir.rglob("*.md")))
        if not report_paths:
            return False, "G8 fail: no report (write .analysis/answer.md or reports/<slug>.md)", {}
    footer_problems: list[str] = []
    for report_path in report_paths:
        is_short_report = _footer.is_short_target(report_path.resolve())
        for problem in _footer.check(workdir, read_text_lf(report_path), short=is_short_report):
            footer_problems.append("%s: %s" % (report_path.name, problem))
            if len(footer_problems) >= 6:
                break
        if len(footer_problems) >= 6:
            break
    if footer_problems:
        return False, "G8 fail: footer does not verify: " + "; ".join(footer_problems[:6]) + scope_note, {}
    tier = (spec_lock_record.get("tier") or "EXPLORE").upper()
    if tier == "PUBLISH":
        # PUBLISH needs a verified human SIGNOFF for the release digest
        # (report bytes incl. footer + lock hash + verify.md hash +
        # gate-verdict digest), checked through the one requirements table
        # and the single evaluator — never a config approval for a different
        # artifact. The evaluator additionally forces G8 to fail whenever
        # any earlier gate fails.
        from . import requirements as _requirements
        signoff_holds, signoff_notes, _info = _requirements.require(workdir, "G8")
        if not signoff_holds:
            return False, "G8 fail: PUBLISH needs a verified human sign-off for this report: " + \
                "; ".join(signoff_notes), {
                    "major": "PUBLISH needs the user's own sign-off (`dda approve signoff`); "
                             "a plan yes never covers publishing (§7.1)"}
    report_names = ", ".join(path.name for path in report_paths)
    return True, "G8 pass: report(s) %s footer verifies%s" % (report_names, scope_note), {}


# ---------- committed-file allowlist (M5) ----------
#
# G9 checks every committed file against an allowlist: work-product paths
# must be agent-writable (the same default-deny table `evidenceguard`
# enforces), and dda's own files match by exact path with their sha256
# recorded in a manifest carried on the G9 verdict (plus targeted checks:
# spec.lock against the ledger head, approvals through verify_approval).
# Anything else committed — a stray script, an extra data file the safety
# scan cannot classify — fails G9 with the path named.

def _g9_governance_patterns(workdir) -> tuple[set[str], list]:
    """(exact governance relpaths, regex patterns) for dda's own files."""
    from . import lineage as _lineage
    exact_relpaths: set[str] = set()

    def add(path) -> None:
        try:
            exact_relpaths.add(path.relative_to(workdir.root).as_posix())
        except ValueError:
            pass

    from .ledger import audit_log, approvals_index, runs_log, specs_tried, workdir_chains
    add(workdir.config_path)
    add(workdir.lock_path)
    add(workdir.root / ".gitignore")
    add(workdir.analysis / "profile.json")
    add(workdir.analysis / "verify.json")
    add(workdir.analysis / "profile.md")
    add(workdir.analysis / "verify.md")
    add(audit_log(workdir))
    add(approvals_index(workdir))
    add(runs_log(workdir))
    add(specs_tried(workdir))
    add(_lineage.lineage_log(workdir))
    for chain_path in workdir_chains(workdir):
        add(chain_path)
    patterns = [
        re.compile(r"^\.analysis/specs/v\d+\.md$"),
        re.compile(r"^\.analysis/(milestones/[a-z0-9_\-]+/)?ledger\.md$"),
        re.compile(r"^\.analysis/reviews/goldfish/[^/]+$"),
        re.compile(r"^\.analysis/packets/[^/]+/manifest\.json$"),
        re.compile(r"^\.analysis/packets/[^/]+/.+$"),
        re.compile(r"^\.analysis/runs/(kernels/[^/]+\.json|blobs/[0-9a-f]{64})$"),
        re.compile(r"^\.analysis/approvals/[^/]+\.json$"),
        re.compile(r"^definitions/(?!proposals/)[^/]+\.md$"),
    ]
    return exact_relpaths, patterns


def _g9_allowlist_check(workdir) -> tuple[list[str], dict]:
    """Check every committed file against the M5 allowlist.

    Returns (problems, manifest) where manifest maps each committed
    control relpath to its sha256 (recorded on the G9 verdict).
    """
    from .ledger import _git, last_lock_record
    from . import approvals as _approvals
    from .matching import workdir_writable
    import hashlib as _hashlib
    tracked_relpaths = [t for t in _git(workdir.root, "ls-files", "-z").stdout.split("\0") if t]
    exact_relpaths, patterns = _g9_governance_patterns(workdir)
    try:
        ledger_lock_record = last_lock_record(workdir) or {}
    except DdaError:
        ledger_lock_record = {}
    problems: list[str] = []
    manifest: dict[str, str] = {}
    for raw_relpath in sorted(tracked_relpaths):
        relpath = raw_relpath.strip()
        if not relpath or relpath.startswith(".git/") or relpath == ".git":
            continue
        if relpath.rsplit("/", 1)[-1] == ".gitkeep":
            continue  # git scaffolding placeholders, committed by `git add -A`
        if workdir_writable(relpath):
            continue  # agent-writable work product (§6.2 allowlist)
        if relpath in exact_relpaths or any(p.match(relpath) for p in patterns):
            try:
                file_sha256 = _hashlib.sha256((workdir.root / relpath).read_bytes()).hexdigest()
            except OSError as exc:
                problems.append(f"{relpath} (tracked but unreadable: {exc})")
                continue
            manifest[relpath] = file_sha256
            if relpath == workdir.lock_path.relative_to(workdir.root).as_posix():
                expected_lock_hash = str(ledger_lock_record.get("lock_hash") or "")
                try:
                    file_lock_hash = json.loads((workdir.root / relpath).read_text(encoding="utf-8")).get("lock_hash")
                except (OSError, ValueError):
                    file_lock_hash = None
                if not expected_lock_hash or file_lock_hash != expected_lock_hash:
                    problems.append(f"{relpath} (lock_hash does not match the ledger head)")
            approval_match = re.fullmatch(r"\.analysis/approvals/([^/]+)\.json", relpath)
            if approval_match:
                approval_stem = approval_match.group(1)
                kind, _, artifact = approval_stem.partition("-")
                approval_verdict = _approvals.verify_approval(workdir, kind, artifact or None)
                approval_state = str(approval_verdict.get("state", "missing"))
                if approval_state != "recorded":
                    problems.append(f"{relpath} (approval {approval_state}: {approval_verdict.get('reason', '')[:80]})")
            continue
        problems.append(f"{relpath} (not on the committed-file allowlist, §11)")
    return problems, manifest


def gate_g9(workdir: Workdir) -> tuple[bool, str, dict]:
    """Archive gate: everything committed, chains verify, no data/secrets in git,
    every committed file on the allowlist (M5)."""
    from .ledger import git_safety_scan, verify_all, _git
    import hashlib as _hashlib
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        return False, "G9 fail: no spec.lock", {}
    chain_problems, _ = verify_all(workdir)
    if chain_problems:
        return False, "G9 fail: evidence chains broken: " + "; ".join(chain_problems[:3]), {}
    unsafe_paths = git_safety_scan(workdir)
    if unsafe_paths:
        return False, "G9 fail: data/secret files in git: " + "; ".join(unsafe_paths[:3]), {}
    allowlist_problems, manifest = _g9_allowlist_check(workdir)
    if allowlist_problems:
        return False, "G9 fail: committed file not allowlisted: " + "; ".join(allowlist_problems[:3]), {}
    # Scope to the workdir: porcelain status covers the whole repo, so a
    # workdir nested in a bigger project would fail on unrelated dirt.
    git_status_output = _git(workdir.root, "status", "--porcelain", "--", ".").stdout
    if git_status_output.strip():
        return False, "G9 fail: uncommitted changes present", {}
    manifest_digest = _hashlib.sha256(json.dumps(manifest, sort_keys=True).encode("utf-8")).hexdigest()
    return True, f"G9 pass: tree committed, chains verify, {len(manifest)} control file(s) manifest {manifest_digest[:12]}", {
        "allowlist_manifest": manifest,
        "manifest_digest": manifest_digest,
    }
