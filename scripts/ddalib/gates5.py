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
        keep = _TERMINATOR_KEEP
        chars = sorted(
            chr(code)
            for code in range(0x110000)
            if (chr(code) == "/" or unicodedata.category(chr(code)) in ("Po", "Pd"))
            and chr(code) not in keep
        )
        _TERMINATOR_CLASS = "[" + "".join(re.escape(c) for c in chars) + "]+"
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
    flat = unicodedata.normalize("NFKC", " ".join(question.split()))
    flat = _INVISIBLE_RE.sub("", flat)
    flat = _ABBREV_RE.sub(lambda m: m.group(0).replace(".", "\x00"), flat)
    masked = re.sub(r"(?<=\d)[.:/](?=\d)", "\x00", flat)
    masked = re.sub(r"(?<=[A-Za-z0-9])/(?=[A-Za-z0-9])", "\x01", masked)
    parts = re.split(_terminator_class(), masked)
    out = []
    for p in parts:
        p = p.replace("\x00", ".").replace("\x01", "/")
        if p.strip():
            out.append(p)
    return out


def gate_g0(wd: Workdir) -> tuple[bool, str, dict]:
    """Intake gate: question stated as one sentence; decision it informs named."""
    wd.require_initialized()
    text = read_text_lf(wd.spec_path)
    sections = lockhash.parse_sections(text)
    q = sections.get("Question", "").strip()
    d = (sections.get("Decision it informs", "") or sections.get("Decision", "")).strip()
    if not q:
        return False, "G0 fail: no Question section in spec.md", {}
    if not d:
        return False, "G0 fail: no Decision section in spec.md", {}
    if len(_sentence_fragments(q)) > 1:
        return False, "G0 fail: question is not one sentence", {}
    return True, "G0 pass: question and decision stated", {"question": q[:120]}


def gate_g8(wd: Workdir, report: str | None = None) -> tuple[bool, str, dict]:
    """Report gate: footer values recompute; labels present; sign-off at PUBLISH."""
    from . import footer as _footer
    from pathlib import Path as _Path
    wd.require_initialized()
    lock = lockstate.read_lock(wd)
    if not lock:
        return False, "G8 fail: no spec.lock (run `dda lock` first)", {}
    state, detail, _ = lockstate.quick_status(wd)
    if state != "valid":
        return False, "G8 fail: lock not valid (%s: %s)" % (state, detail), {}
    if report is not None:
        p = _Path(report)
        if p.is_absolute() or ".." in p.parts:
            return False, "G8 fail: --report must be a workdir-relative path without '..'", {}
        target = wd.root / p
        try:
            resolved_root = wd.root.resolve()
            target.resolve().relative_to(resolved_root)
        except (OSError, ValueError):
            return False, "G8 fail: --report escapes the workdir", {}
        if not target.is_file():
            return False, "G8 fail: --report %s does not exist" % report, {}
        targets = [target]
        repdir = wd.root / "reports"
        others = 0
        if repdir.is_dir():
            try:
                tres = target.resolve()
            except OSError:
                tres = target
            others = sum(1 for q in repdir.rglob("*.md") if q.resolve() != tres)
        if others:
            # A selective pass that leaves other reports unchecked is a
            # bypass, not a gate: a footerless sibling would go unverified
            # while the verdict says pass. Fail and name the scope.
            return False, (f"G8 fail: --report {report} checks one report while "
                           f"{others} other report(s) go unchecked "
                           f"(run default-scope `dda gate G8` to check all)"), {}
        scope_note = " (scope: --report %s)" % report
    else:
        scope_note = ""
        targets = []
        answer = wd.analysis / "answer.md"
        if answer.is_file():
            if _footer.extract(read_text_lf(answer)) is None:
                return False, ("G8 fail: .analysis/answer.md present without a verifiable "
                                "provenance footer (run `dda report` to stamp it)"), {}
            targets.append(answer)
        repdir = wd.root / "reports"
        if repdir.exists():
            # Recursive: a nested reports/**/*.md never checked is a report
            # that never verifies (§11 smuggling surface).
            targets.extend(sorted(repdir.rglob("*.md")))
        if not targets:
            return False, "G8 fail: no report (write .analysis/answer.md or reports/<slug>.md)", {}
    bad: list[str] = []
    for target in targets:
        short = _footer.is_short_target(target.resolve())
        for problem in _footer.check(wd, read_text_lf(target), short=short):
            bad.append("%s: %s" % (target.name, problem))
            if len(bad) >= 6:
                break
        if len(bad) >= 6:
            break
    if bad:
        return False, "G8 fail: footer does not verify: " + "; ".join(bad[:6]) + scope_note, {}
    tier = (lock.get("tier") or "EXPLORE").upper()
    if tier == "PUBLISH":
        # M1/M3: PUBLISH needs a verified human SIGNOFF for the release
        # digest (report bytes incl. footer + lock hash + verify.md hash +
        # gate-verdict digest) — never a config approval for a different
        # artifact. The evaluator additionally forces G8 to fail whenever
        # any earlier gate fails.
        from . import requirements as _requirements
        ok, req_notes, _info = _requirements.require(wd, "G8")
        if not ok:
            return False, "G8 fail: PUBLISH needs a verified human sign-off for this report: " + \
                "; ".join(req_notes), {
                    "major": "PUBLISH needs the user's own sign-off (`dda approve signoff`); "
                             "a plan yes never covers publishing (§7.1)"}
    names = ", ".join(t.name for t in targets)
    return True, "G8 pass: report(s) %s footer verifies%s" % (names, scope_note), {}


# ---------- committed-file allowlist (M5) ----------
#
# G9 checks every committed file against an allowlist: work-product paths
# must be agent-writable (the same default-deny table `evidenceguard`
# enforces), and dda's own files match by exact path with their sha256
# recorded in a manifest carried on the G9 verdict (plus targeted checks:
# spec.lock against the ledger head, approvals through verify_approval).
# Anything else committed — a stray script, an extra data file the safety
# scan cannot classify — fails G9 with the path named.

def _g9_governance_patterns(wd) -> tuple[set[str], list]:
    """(exact governance relpaths, regex patterns) for dda's own files."""
    from . import lineage as _lineage
    exact: set[str] = set()

    def add(p) -> None:
        try:
            exact.add(p.relative_to(wd.root).as_posix())
        except ValueError:
            pass

    from .ledger import audit_log, approvals_index, runs_log, specs_tried, workdir_chains
    add(wd.config_path)
    add(wd.lock_path)
    add(wd.root / ".gitignore")
    add(wd.analysis / "profile.json")
    add(wd.analysis / "verify.json")
    add(wd.analysis / "profile.md")
    add(wd.analysis / "verify.md")
    add(audit_log(wd))
    add(approvals_index(wd))
    add(runs_log(wd))
    add(specs_tried(wd))
    add(_lineage.lineage_log(wd))
    for chained in workdir_chains(wd):
        add(chained)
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
    return exact, patterns


def _g9_allowlist_check(wd) -> tuple[list[str], dict]:
    """Check every committed file against the M5 allowlist.

    Returns (problems, manifest) where manifest maps each committed
    control relpath to its sha256 (recorded on the G9 verdict).
    """
    from .ledger import _git, last_lock_record
    from . import approvals as _approvals
    from .matching import workdir_writable
    import hashlib as _hashlib
    tracked = [t for t in _git(wd.root, "ls-files", "-z").stdout.split("\0") if t]
    exact, patterns = _g9_governance_patterns(wd)
    try:
        last = last_lock_record(wd) or {}
    except DdaError:
        last = {}
    problems: list[str] = []
    manifest: dict[str, str] = {}
    for rel in sorted(tracked):
        norm = rel.strip()
        if not norm or norm.startswith(".git/") or norm == ".git":
            continue
        if norm.rsplit("/", 1)[-1] == ".gitkeep":
            continue  # git scaffolding placeholders, committed by `git add -A`
        if workdir_writable(norm):
            continue  # agent-writable work product (§6.2 allowlist)
        if norm in exact or any(p.match(norm) for p in patterns):
            try:
                digest = _hashlib.sha256((wd.root / norm).read_bytes()).hexdigest()
            except OSError as exc:
                problems.append(f"{norm} (tracked but unreadable: {exc})")
                continue
            manifest[norm] = digest
            if norm == wd.lock_path.relative_to(wd.root).as_posix():
                want = str(last.get("lock_hash") or "")
                try:
                    got = json.loads((wd.root / norm).read_text(encoding="utf-8")).get("lock_hash")
                except (OSError, ValueError):
                    got = None
                if not want or got != want:
                    problems.append(f"{norm} (lock_hash does not match the ledger head)")
            m_appr = re.fullmatch(r"\.analysis/approvals/([^/]+)\.json", norm)
            if m_appr:
                stem = m_appr.group(1)
                kind, _, artifact = stem.partition("-")
                verdict = _approvals.verify_approval(wd, kind, artifact or None)
                state = str(verdict.get("state", "missing"))
                if state != "recorded":
                    problems.append(f"{norm} (approval {state}: {verdict.get('reason', '')[:80]})")
            continue
        problems.append(f"{norm} (not on the committed-file allowlist, §11)")
    return problems, manifest


def gate_g9(wd: Workdir) -> tuple[bool, str, dict]:
    """Archive gate: everything committed, chains verify, no data/secrets in git,
    every committed file on the allowlist (M5)."""
    from .ledger import git_safety_scan, verify_all, _git
    import hashlib as _hashlib
    wd.require_initialized()
    lock = lockstate.read_lock(wd)
    if not lock:
        return False, "G9 fail: no spec.lock", {}
    problems, _ = verify_all(wd)
    if problems:
        return False, "G9 fail: evidence chains broken: " + "; ".join(problems[:3]), {}
    unsafe = git_safety_scan(wd)
    if unsafe:
        return False, "G9 fail: data/secret files in git: " + "; ".join(unsafe[:3]), {}
    allow_problems, manifest = _g9_allowlist_check(wd)
    if allow_problems:
        return False, "G9 fail: committed file not allowlisted: " + "; ".join(allow_problems[:3]), {}
    # Scope to the workdir: porcelain status covers the whole repo, so a
    # workdir nested in a bigger project would fail on unrelated dirt.
    dirty = _git(wd.root, "status", "--porcelain", "--", ".").stdout
    if dirty.strip():
        return False, "G9 fail: uncommitted changes present", {}
    digest = _hashlib.sha256(json.dumps(manifest, sort_keys=True).encode("utf-8")).hexdigest()
    return True, f"G9 pass: tree committed, chains verify, {len(manifest)} control file(s) manifest {digest[:12]}", {
        "allowlist_manifest": manifest,
        "manifest_digest": digest,
    }
