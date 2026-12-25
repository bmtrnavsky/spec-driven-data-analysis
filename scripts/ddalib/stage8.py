"""Phase 8: profile / verify (SPEC §14 item 8, §10.3) + correction-eval matching (§9).

`dda profile` snapshots every source *before* analysis results exist: file
sources are content-hashed and materialized under
`derived/snapshots/<alias>@<asof>/` (X: never committed); sources that
cannot be copied (hosts, URLs, connector patterns) get a fingerprint
record — descriptor plus as-of query, never row values. `profile.md`
carries aggregates only (names, types, counts, hashes).

`dda verify` replays the locked variant's saved script in a fresh kernel
against the snapshot (parent-owned overlay; SPEC §10.3), runs it twice,
and diffs outputs within the declared Reproduction tolerance. Source
drift is recorded in `verify.md`, not failed. Matched correction evals
(§9, phase-8 subset) run their deterministic checks. Post-result goldfish
rounds are a G7 gate check, not part of verify itself.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .layout import DdaError, Workdir, canonical_key, canonical_path, load_config
from . import lockhash
from . import lockstate

PROFILE_JSON = "profile.json"
VERIFY_JSON = "verify.json"
PROFILE_MD = "profile.md"
VERIFY_MD = "verify.md"

# Outputs/delta tracking covers these dirs; snapshots themselves are excluded.
_TRACK_DIRS = ("outputs", "derived")
_SNAPSHOTS_DIRNAME = "snapshots"


class ToleranceError(DdaError, ValueError):
    """A bad Reproduction tolerance: a user-facing DdaError that is also a ValueError."""

_CSV_SUFFIXES = {".csv", ".tsv", ".txt", ".tab"}


# ---------- small utilities ----------

def utc_asof() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source_file:
        for chunk in iter(lambda: source_file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canon(workdir: Workdir, raw_path: str) -> str:
    """Resolve links and normalize separators; keep letter case where the OS
    distinguishes it (POSIX snapshot/profile paths)."""
    from .layout import canonical_path
    path_str = str(raw_path)
    if not os.path.isabs(path_str):
        path_str = str(workdir.root / path_str)
    return canonical_path(path_str)


def _require_lock(workdir: Workdir):
    workdir.require_initialized()
    state, detail, spec_lock_record = lockstate.quick_status(workdir)
    if state != "valid":
        raise DdaError(f"lock is not valid ({state}: {detail}); lock the spec first (§3.1)")
    try:
        lock_components = lockhash.compute(workdir)
    except DdaError as exc:
        raise DdaError(f"cannot profile an uncomputable spec: {exc}")
    return spec_lock_record, lock_components


def _alias_paths(workdir: Workdir, locator: dict) -> list[Path]:
    resolved_paths = []
    for raw_path in locator.get("paths") or []:
        candidate_path = Path(raw_path if os.path.isabs(raw_path) else str(workdir.root / raw_path))
        if candidate_path.is_dir():
            resolved_paths.extend(sorted(e for e in candidate_path.iterdir() if e.is_file()))
        elif candidate_path.is_file():
            resolved_paths.append(candidate_path)
    return resolved_paths


def header_sig(path: Path) -> dict:
    """Aggregate file signature: size, sha256, and (for CSV) columns + row count.

    Column names and inferred types only — values are read for type
    inference but never returned.
    """
    from .kernel import _infer_types
    file_signature: dict = {"name": path.name, "bytes": None, "sha256": None,
                 "columns": None, "rows": None, "note": None}
    try:
        file_signature["bytes"] = path.stat().st_size
    except OSError as exc:
        file_signature["note"] = f"unreadable ({exc.strerror or exc})"
        return file_signature
    try:
        file_signature["sha256"] = sha256_file(path)
    except OSError as exc:
        file_signature["note"] = f"unreadable ({exc.strerror or exc})"
        return file_signature
    if path.suffix.lower() not in _CSV_SUFFIXES:
        file_signature["note"] = "non-tabular: content hash only (column listing needs a reader; see `dda run`)"
        return file_signature
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as text_file:
            sample = text_file.read(65536)
    except (OSError, UnicodeDecodeError):
        file_signature["note"] = "unreadable as text (size and hash only)"
        return file_signature
    lines = sample.splitlines()
    if not lines:
        file_signature.update(columns=[], rows=0)
        return file_signature
    try:
        dialect = csv.Sniffer().sniff(lines[0] + ("\n" + lines[1] if len(lines) > 1 else ""))
    except Exception:
        dialect = csv.excel
    try:
        rows = list(csv.reader(lines, dialect))
    except Exception:
        file_signature["note"] = "unparseable header (size and hash only)"
        return file_signature
    if not rows:
        file_signature.update(columns=[], rows=0)
        return file_signature
    header, data = rows[0], rows[1:1001]
    try:
        with open(path, "rb") as raw_file:
            newline_count = sum(chunk.count(b"\n") for chunk in iter(lambda: raw_file.read(65536), b""))
    except OSError:
        newline_count = len(lines)
    try:
        column_types = _infer_types(data, len(header))
    except Exception:
        column_types = ["string"] * len(header)
    file_signature["columns"] = [{"name": (n or "?")[:80], "type": t} for n, t in zip(header, column_types)]
    if len(header) != len(set(header)):
        file_signature["note"] = "duplicate column names present"
    file_signature["rows"] = max(newline_count - 1, 0)
    return file_signature


def schema_of(file_signature: dict):
    """The schema-relevant projection of a header signature."""
    columns = file_signature.get("columns")
    if columns is None:
        return None
    return [(c["name"], c["type"]) for c in columns]


# ---------- tolerance ----------

_TOL_RE = re.compile(r"^(relative|absolute)\s+([0-9]+(?:\.[0-9]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9]+(?:[eE][-+]?[0-9]+)?)\s*$")
_PER_PATH_RE = re.compile(r"^(\S+?)\s*:\s*(relative|absolute)\s+(\S+)\s*$")
# After the grammar token, prose is allowed: `exact — integer counts must
# match`, `relative 1e-6 (float columns drift)`. The kind and the number come
# only from the grammar, so prose can never loosen the tolerance (D2).
_TOL_PROSE = re.compile(r"\s+[—–\-:;,(\[]")
_NUM_RE = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")


def parse_tolerance(text: str) -> tuple[str, float | None]:
    """Global reproduction tolerance: ('exact', None) or (kind, eps).

    Only the grammar token counts: `exact`, or `relative`/`absolute <eps>`.
    Prose after a separator (`—`, `-`, `:`, `,`, `(`) is ignored, so a spec
    can explain the tolerance without changing it (D2).
    """
    lines = (text or "").strip().splitlines()
    first_line = lines[0].strip() if lines else ""
    grammar = _TOL_PROSE.split(first_line, 1)[0].strip().rstrip(".")
    if not grammar or grammar.lower() == "exact":
        return "exact", None
    tol_match = _TOL_RE.match(grammar)
    if not tol_match:
        raise ToleranceError(f"bad Reproduction tolerance {first_line!r}: want `exact`, "
                       f"`relative <eps>`, or `absolute <eps>` (one per-output line `path: <kind> <eps>` also allowed)")
    eps = float(tol_match.group(2))
    if not (eps > 0) or math.isnan(eps) or math.isinf(eps):
        raise ToleranceError(f"bad Reproduction tolerance {first_line!r}: eps must be a positive number")
    return tol_match.group(1), eps


def parse_tolerances(text: str) -> tuple[tuple[str, float | None], dict[str, tuple[str, float | None]]]:
    """Global tolerance plus per-output overrides (`outputs/x.csv: relative 1e-9`)."""
    per_path_tolerances: dict[str, tuple[str, float | None]] = {}
    first_global = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        override_match = _PER_PATH_RE.match(line)
        if override_match:
            eps = float(override_match.group(3))
            if not (eps > 0) or math.isnan(eps) or math.isinf(eps):
                raise ToleranceError(f"bad per-output tolerance {line!r}: eps must be a positive number")
            per_path_tolerances[override_match.group(1)] = (override_match.group(2), eps)
            continue
        if first_global is None:
            first_global = line
    if first_global is None:
        return ("exact", None), per_path_tolerances
    return parse_tolerance(first_global), per_path_tolerances


def tolerance_for(path: str, global_tolerance: tuple[str, float | None],
                  per_path_tolerances: dict[str, tuple[str, float | None]]):
    if path in per_path_tolerances:
        return per_path_tolerances[path]
    for key, override in per_path_tolerances.items():
        if path.endswith(key) or key.endswith(path):
            return override
    return global_tolerance


def compare_outputs(old: bytes, new: bytes, kind: str, eps: float | None,
                    path: str = "") -> tuple[bool, str]:
    """Diff two outputs within tolerance. Exact order; numeric tolerance only."""
    if kind == "exact" or eps is None:
        if old == new:
            return True, "byte-identical"
        return False, f"bytes differ ({len(old)} vs {len(new)} bytes)"
    try:
        old_text, new_text = old.decode("utf-8"), new.decode("utf-8")
    except UnicodeDecodeError:
        if old == new:
            return True, "byte-identical (non-text)"
        return False, "non-text bytes differ (tolerance applies to text outputs only)"
    old_nums = _NUM_RE.findall(old_text)
    new_nums = _NUM_RE.findall(new_text)
    skeleton = _NUM_RE.sub("\x00", old_text) == _NUM_RE.sub("\x00", new_text)
    if not skeleton:
        return False, "non-numeric content differs (tolerance covers numbers only)"
    if len(old_nums) != len(new_nums):
        return False, f"numeric count differs ({len(old_nums)} vs {len(new_nums)})"
    for old_num_str, new_num_str in zip(old_nums, new_nums):
        try:
            old_val, new_val = float(old_num_str), float(new_num_str)
        except ValueError:
            if old_num_str != new_num_str:
                return False, f"non-numeric token differs ({old_num_str!r} vs {new_num_str!r})"
            continue
        if kind == "relative":
            numbers_match = math.isclose(old_val, new_val, rel_tol=eps, abs_tol=0.0) or (old_val == 0 and new_val == 0)
        else:
            numbers_match = math.isclose(old_val, new_val, rel_tol=0.0, abs_tol=eps)
        if not numbers_match:
            return False, f"number {old_num_str} vs {new_num_str} outside {kind} {eps}"
    return True, f"{len(old_nums)} numbers within {kind} {eps}"


# ---------- profile ----------

def load_profile(workdir: Workdir) -> dict | None:
    profile_path = workdir.analysis / PROFILE_JSON
    if not profile_path.is_file():
        return None
    try:
        profile_record = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return profile_record if isinstance(profile_record, dict) else None


def _snapshot_alias(workdir: Workdir, alias: str, locator: dict, asof: str, snap_root: Path) -> dict:
    files = _alias_paths(workdir, locator)
    alias_profile: dict = {"kind": "snapshot", "asof": asof, "files": {}, "combined": None,
                 "snapshot_dir": None, "roots": {}}
    if not files:
        # Declared paths but nothing on disk (or no paths at all): if the
        # alias has no file locators either, this is a live-only source.
        if not (locator.get("paths") or []):
            alias_profile = {"kind": "live-only", "asof": asof,
                   "descriptor": {"hosts": sorted(locator.get("hosts") or []),
                                  "url_prefixes": sorted(locator.get("url_prefixes") or []),
                                  "tool_patterns": sorted(locator.get("tool_patterns") or []),
                                  "conn": locator.get("conn"),
                                  "pii": bool(locator.get("pii")),
                                  "note": "no materialized snapshot: replay runs against live data; "
                                          "a mismatch is reported as `irreproducible: live source drifted` (§10.3)"}}
            return alias_profile
        alias_profile["note"] = "declared paths resolve to no files from here"
    snapshot_dir = snap_root / f"{alias}@{asof}"
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    alias_profile["snapshot_dir"] = f"derived/snapshots/{alias}@{asof}"
    combined_hash = hashlib.sha256()
    used_names: set[str] = set()
    for source_path in files:
        snapshot_name = source_path.name
        suffix_num = 1
        while snapshot_name in used_names:
            suffix_num += 1
            snapshot_name = f"{source_path.stem}-{suffix_num}{source_path.suffix}"
        used_names.add(snapshot_name)
        dest_path = snapshot_dir / snapshot_name
        try:
            data = source_path.read_bytes()
        except OSError as exc:
            raise DdaError(f"cannot snapshot {source_path}: {exc}")
        dest_path.write_bytes(data)
        file_signature = header_sig(source_path)
        file_entry = {"rel": snapshot_name, "live": _canon(workdir, str(source_path)), "bytes": file_signature["bytes"],
                 "sha256": file_signature["sha256"], "columns": file_signature["columns"], "rows": file_signature["rows"],
                 "note": file_signature["note"]}
        alias_profile["files"][_canon(workdir, str(source_path))] = file_entry
        combined_hash.update((file_entry["live"] or "").encode() + b"\x00" + (file_signature["sha256"] or "").encode() + b"\x00")
        # Root-level overlay entry: the snapshot mirrors the live layout.
        live_root = _canon(workdir, str(source_path.parent))
        snap_dir_canon = _canon(workdir, str(snapshot_dir))
        alias_profile["roots"].setdefault(live_root, snap_dir_canon)
    alias_profile["combined"] = combined_hash.hexdigest()
    manifest = {"alias": alias, "asof": asof, "combined": alias_profile["combined"], "files": alias_profile["files"]}
    (snapshot_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    return alias_profile


def do_profile(workdir: Workdir) -> dict:
    """Snapshot/fingerprint every locked source. Returns the profile record."""
    spec_lock_record, lock_components = _require_lock(workdir)
    workdir_config = load_config(workdir)
    asof = utc_asof()
    snap_root = workdir.root / "derived" / "snapshots"
    snap_root.mkdir(parents=True, exist_ok=True)
    # Two sources that differ only by letter case collapse to one overlay key.
    seen_sources: dict[str, Path] = {}
    for alias in sorted(lock_components.aliases):
        locator = (workdir_config.get("data_roots") or {}).get(alias) or {}
        for source_path in _alias_paths(workdir, locator):
            key = canonical_key(str(source_path))
            previous_source = seen_sources.get(key)
            if previous_source is not None and canonical_path(previous_source) != canonical_path(source_path):
                raise DdaError(
                    f"dda profile refused: source files {previous_source} and {source_path} differ only by letter case; "
                    f"rename one so snapshot overlay keys are unique (§10.3)")
            seen_sources[key] = Path(str(source_path))
    aliases: dict[str, dict] = {}
    for alias in sorted(lock_components.aliases):
        locator = (workdir_config.get("data_roots") or {}).get(alias) or {}
        aliases[alias] = _snapshot_alias(workdir, alias, locator, asof, snap_root)
    new_schema = {a: {live: schema_of(f) for live, f in (r.get("files") or {}).items()}
                  for a, r in aliases.items()}
    previous_profile = load_profile(workdir)
    if previous_profile is not None and isinstance(previous_profile.get("aliases"), dict):
        old_schema = {a: {live: (schema_of(f) if isinstance(f, dict) else None)
                           for live, f in ((previous_profile["aliases"].get(a) or {}).get("files") or {}).items()}
                      for a in aliases}
        if new_schema != old_schema and spec_lock_record.get("version") == previous_profile.get("lock_version"):
            raise DdaError("schema changed since the last profile (columns added, removed, "
                           "renamed, or retyped) with no intervening amendment — file it as an "
                           "amendment first (`dda lock --amend \"...\"`), then re-run `dda profile` (G5)")
    profile_record = {"lock_hash": lock_components.lock_hash, "lock_version": spec_lock_record.get("version"),
           "asof": asof, "tier": lock_components.tier, "rung": lock_components.rung,
           "aliases": aliases}
    (workdir.analysis / PROFILE_JSON).write_text(json.dumps(profile_record, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    (workdir.analysis / PROFILE_MD).write_text(render_profile_md(workdir, profile_record), encoding="utf-8")
    from . import lineage as _lineage
    _lineage.stage_event(workdir, "profile", lock_hash=lock_components.lock_hash,
                         version=spec_lock_record.get("version"), asof=asof)
    return profile_record


def render_profile_md(workdir: Workdir, profile_record: dict) -> str:
    lines = ["# Profile", "",
             f"- lock hash: `{profile_record['lock_hash']}`",
             f"- as of: {profile_record['asof']} (UTC)", "",
             "Aggregates only: names, types, counts, content hashes. No row values, no samples (§3.3).",
             ""]
    for alias in sorted(profile_record["aliases"]):
        alias_profile = profile_record["aliases"][alias]
        lines.append(f"## {alias}")
        lines.append("")
        if alias_profile.get("kind") == "live-only":
            descriptor = alias_profile["descriptor"]
            lines.append("- fingerprint: live-only source (no materialized snapshot)")
            for field_name in ("hosts", "url_prefixes", "tool_patterns"):
                if descriptor.get(field_name):
                    lines.append(f"- {field_name}: {', '.join(descriptor[field_name])}")
            if descriptor.get("conn"):
                lines.append(f"- conn: {descriptor['conn']}")
            lines.append(f"- as-of query: {json.dumps(descriptor, sort_keys=True)}")
            lines.append("")
            continue
        lines.append(f"- snapshot: `derived/snapshots/{alias}@{alias_profile['asof']}/`")
        lines.append(f"- combined hash: `{alias_profile.get('combined')}`")
        for live in sorted(alias_profile.get("files") or {}):
            file_entry = alias_profile["files"][live]
            lines.append(f"- `{file_entry['rel']}`: {file_entry['bytes']} bytes, sha256 `{file_entry['sha256']}`")
            if file_entry.get("columns") is not None:
                column_summary = ", ".join(f"{c['name']}: {c['type']}" for c in file_entry["columns"])
                lines.append(f"  - columns: {column_summary}")
                lines.append(f"  - rows: ~{file_entry['rows']}")
            elif file_entry.get("note"):
                lines.append(f"  - {file_entry['note']}")
        if alias_profile.get("note"):
            lines.append(f"- note: {alias_profile['note']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------- correction-eval matching (phase-8 subset of §9) ----------

def _case_triggers(case_md: str) -> list[str]:
    """Trigger keys from a case body or an approved canonical payload.

    Reads ``-`` bullets under a ``## Trigger keys`` header (the canonical
    approved form) and legacy inline ``Trigger keys: a, b`` lines.
    """
    keys: list[str] = []
    in_block = False
    for line in case_md.splitlines():
        stripped_line = line.strip()
        if stripped_line.startswith("##"):
            in_block = stripped_line.lower().rstrip(":") == "## trigger keys"
            continue
        if in_block:
            if stripped_line.startswith("-"):
                stripped_line = stripped_line[1:].strip()
            else:
                continue
        elif not stripped_line.lower().startswith("trigger keys:"):
            continue
        else:
            stripped_line = stripped_line.split(":", 1)[1]
        keys.extend(t.strip().lower() for t in re.split(r"[,;]", stripped_line) if t.strip())
    return [k for k in keys if k]


def _eval_check(case_md: str) -> dict | None:
    """Parse the `## Deterministic check` block: `file:` + `sha256:` lines."""
    in_block = False
    file, expected_sha256 = None, None
    for line in case_md.splitlines():
        stripped_line = line.strip()
        if stripped_line.startswith("##"):
            in_block = stripped_line.lower() == "## deterministic check"
            continue
        if not in_block:
            continue
        file_match = re.match(r"^file:\s*(\S+)\s*$", stripped_line)
        if file_match:
            file = file_match.group(1)
            continue
        hash_match = re.match(r"^sha256:\s*([0-9a-fA-F]+)\s*$", stripped_line)
        if hash_match:
            expected_sha256 = hash_match.group(1).lower()
    if file and expected_sha256:
        return {"file": file, "sha256": expected_sha256}
    return None


def _typed_hits(triggers: list[str], aliases: set[str], defs: set[str],
                yes_tags: set[str]) -> list[str]:
    """Match typed trigger keys by set intersection.

    Each key is normalized to a typed triple: `alias:`/`def:`/`tag:`
    prefixes stay; a legacy untyped key normalizes to alias when it names
    a locked alias, else def when it names a definition, else tag when it
    is a closed-vocabulary pattern tag. A key matches when its typed
    value intersects the spec side (aliases, definition names, tags the
    spec answers yes). Unknown keys never match. Order-preserving, deduped.
    """
    from . import evals as _evals
    hits: list[str] = []
    for raw in triggers:
        key = (raw or "").strip().lower()
        if not key:
            continue
        split = _evals.split_trigger(key)
        if split is not None:
            kind, name = split
        elif key in aliases:
            kind, name = "alias", key
        elif key in defs:
            kind, name = "def", key
        elif key in _evals.PATTERN_TAGS:
            kind, name = "tag", key
        else:
            continue
        trigger_matches = ((kind == "alias" and name in aliases)
              or (kind == "def" and name in defs)
              or (kind == "tag" and name in yes_tags))
        if trigger_matches and key not in hits:
            hits.append(key)
    return hits


def _index_payload_fallback(workdir: Workdir, digest: str, commit: str | None) -> str | None:
    """Re-resolve a correction approval's canonical payload after a history rewrite.

    Tries, in order: the workdir approval file (`correction-<digest16>.json`,
    present unless the rewrite also wiped the tree), then the git object
    store (`git show <commit>:<path>` — the commit object survives
    `reset --hard`/rebase/update-ref until gc even when unreachable from
    HEAD). Returns the payload string or None.
    """
    import subprocess as _sp
    target_digest = digest or ""
    try:
        approvals_dir = workdir.analysis / "approvals"
        if approvals_dir.is_dir():
            for candidate_path in sorted(approvals_dir.glob("correction-*.json")):
                try:
                    approval_record = json.loads(candidate_path.read_text(encoding="utf-8"))
                except (ValueError, OSError):
                    continue
                if not isinstance(approval_record, dict) or approval_record.get("kind") != "correction":
                    continue
                record_digest = approval_record.get("digest") or approval_record.get("artifact")
                if isinstance(record_digest, str) and (record_digest == target_digest or target_digest.startswith(record_digest) or record_digest.startswith(target_digest)):
                    payload = approval_record.get("payload")
                    if isinstance(payload, str) and payload:
                        return payload
    except OSError:
        pass
    if commit:
        try:
            names_result = _sp.run(["git", "-C", str(workdir.root), "show", "--pretty=format:",
                             "--name-only", commit],
                            capture_output=True, text=True, check=False)
            changed_relpaths = [ln.strip() for ln in (names_result.stdout or "").splitlines() if ln.strip()]
            for relpath in changed_relpaths:
                if "/approvals/" not in relpath.replace("\\", "/"):
                    continue
                blob_result = _sp.run(["git", "-C", str(workdir.root), "show", f"{commit}:{relpath}"],
                               capture_output=True, text=True, check=False)
                if blob_result.returncode != 0 or not blob_result.stdout:
                    continue
                try:
                    approval_record = json.loads(blob_result.stdout)
                except ValueError:
                    continue
                if isinstance(approval_record, dict) and approval_record.get("kind") == "correction":
                    payload = approval_record.get("payload")
                    if isinstance(payload, str) and payload:
                        return payload
        except OSError:
            pass
    return None


def match_evals(wd: Workdir) -> list[dict]:
    """Mechanically match correction cases to the locked spec (§9).

    A case matches when a typed trigger key (`alias:`, `def:`, `tag:`)
    intersects the spec side: locked aliases, definition names from the
    metric pins, and pattern tags the spec answers yes. Binding needs a
    `correction` approval for the case directory (verified, or unverified
    below PUBLISH — the G3 rule). Full `correct`/`evals` UX arrives in
    build phase 9.
    """
    try:
        spec_lock_record, lock_components = _require_lock(wd)
    except DdaError:
        return []
    from . import approvals as _approvals
    from . import evals as _evals
    aliases = {a.lower() for a in lock_components.aliases}
    defs = {p.split("@", 1)[0].lower() for p in getattr(lock_components, "pins", [])}
    try:
        yes_tags = set(_evals.declared_tags(wd))
    except DdaError:
        yes_tags = set()
    base = wd.root / "evals" / "corrections"
    # No early return when the working dir is missing: bound cases are
    # enumerated from committed correction approvals (git history) below, so
    # `rm -rf evals/corrections` cannot drop them — binding survives the
    # deletion of the working copy by construction (only the unapproved-draft
    # scan depends on the working dir). Bound cases are never taken from the
    # working-dir scan: an edited working copy is an unapproved draft while
    # the approved copy still binds. The triggers, deterministic check, and
    # case hash all come from the embedded payload read from git.
    matched = []
    for entry in _approvals.list_approvals(wd, "correction"):
        approval_record = entry["record"]
        payload = approval_record.get("payload")
        if not isinstance(payload, str) or not payload:
            continue  # v1 record: no embedded payload, cannot bind (re-approve)
        if _approvals.approval_fields(approval_record)["legacy"]:
            continue  # pre chat-yes record: no approval block, cannot bind (re-approve)
        case_id = approval_record.get("selector") or entry["rel"]
        triggers = _case_triggers(payload)
        if not triggers:
            continue
        matched_triggers = _typed_hits(triggers, aliases, defs, yes_tags)
        if not matched_triggers:
            continue
        digest = approval_record.get("digest") or approval_record.get("artifact")
        verdict = _approvals.verify_approval(wd, "correction", digest)
        state = _approvals.ApprovalState(verdict.get("state", "missing"))
        state_enum = _approvals.ApprovalState
        # A correction binds only with a recorded chat yes for the exact
        # canonical case (§4.5). No weaker state exists: STALE means the case
        # changed after the yes, and an unbound case is reported, not applied.
        bound = state is state_enum.RECORDED
        matched.append({"case": case_id, "triggers": matched_triggers, "bound": bound,
                        "verified": bool(verdict.get("verified")),
                        "approval_reason": verdict.get("reason", ""),
                        "case_hash": digest,
                        "check": _eval_check(payload)})
    # History-rewrite fallback: `git reset --hard`, rebases,
    # filter-branch, and update-ref drop approval commits from branch
    # ancestry, so the git-history enumeration above goes blind — the case
    # would unbind and `evals run` would exit 0. approvals.index.jsonl is
    # an untracked chain that survives those rewrites: any index-known
    # correction digest still binds (fail closed), with its payload
    # re-resolved from the index record, the workdir approval file, or the
    # git object store (the commit object survives until gc even when it
    # is no longer reachable from HEAD).
    seen_digests = {m.get("case_hash") for m in matched}
    seen_digests.discard(None)
    for entry in _approvals.index_approvals(wd, "correction"):
        digest = entry.get("digest") or entry.get("artifact")
        if not isinstance(digest, str) or not digest or digest in seen_digests:
            continue
        payload = entry.get("payload") if isinstance(entry.get("payload"), str) else None
        case_id = entry.get("selector") or entry.get("case") or digest[:16]
        if not payload:
            payload = _index_payload_fallback(wd, digest, entry.get("commit"))
        if not payload:
            # The approval was recorded but its content is unrecoverable
            # (index pruned AND object gc'd): stay bound on the digest
            # alone — a recorded approval must never silently unbind.
            # Triggers are unknown, so conservatively match every trigger
            # family the spec side declares.
            matched.append({"case": case_id, "triggers": sorted(aliases | defs) or ["*"],
                            "bound": True, "verified": False,
                            "approval_reason": (
                                "correction approval recorded in approvals.index.jsonl "
                                f"({str(digest)[:12]}) is no longer on this branch and its "
                                "payload is unrecoverable (history rewrite + gc); "
                                "bound fail-closed — restore history or re-approve (§4.5)"),
                            "case_hash": digest, "check": None})
            seen_digests.add(digest)
            continue
        case_id = entry.get("selector") or case_id
        triggers = _case_triggers(payload)
        if not triggers:
            continue
        matched_triggers = _typed_hits(triggers, aliases, defs, yes_tags)
        if not matched_triggers:
            continue
        commit_sha = entry.get("commit")
        matched.append({"case": case_id, "triggers": matched_triggers, "bound": True,
                        "verified": False,
                        "approval_reason": (
                            "correction approval recorded in approvals.index.jsonl "
                            f"({str(digest)[:12]}{', commit ' + str(commit_sha)[:12] if commit_sha else ''}) "
                            "is no longer on this branch (history rewrite does not "
                            "unbind, §4.5); restore history or re-approve"),
                        "case_hash": digest,
                        "check": _eval_check(payload)})
        seen_digests.add(digest)
    # Working-dir drafts with no committed approval are still matched but
    # NEVER bound: an unapproved draft is reported (never blocking) while
    # the approved copy — enumerated above — still binds. Skips cases the
    # approval loop already covered so an edited working copy cannot
    # shadow its approved payload.
    matched_case_ids = {m["case"] for m in matched}
    drafts_base = sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []
    for case_dir in drafts_base:
        if case_dir.name in matched_case_ids:
            continue
        case_path = case_dir / "case.md"
        if not case_path.is_file():
            continue
        try:
            body = case_path.read_text(encoding="utf-8")
        except OSError:
            continue
        triggers = _case_triggers(body)
        if not triggers:
            continue
        matched_triggers = _typed_hits(triggers, aliases, defs, yes_tags)
        if not matched_triggers:
            continue
        verdict = _approvals.verify_approval(wd, "correction", case_dir.name)
        reason = str(verdict.get("reason", ""))
        state = _approvals.ApprovalState(verdict.get("state", "missing"))
        state_enum = _approvals.ApprovalState
        # Only a recorded chat yes for the exact canonical case binds (§4.5).
        bound = state is state_enum.RECORDED
        matched.append({"case": case_dir.name, "triggers": matched_triggers, "bound": bound,
                        "verified": bool(verdict.get("verified")),
                        "approval_reason": reason,
                        "case_hash": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                        "check": _eval_check(body)})
    return matched


def run_eval_checks(workdir: Workdir, matched: list[dict]) -> list[dict]:
    """Run deterministic checks for matched cases. Paths are confined to outputs/ and derived/."""
    results = []
    for matched_case in matched:
        check = matched_case.get("check")
        if not check:
            results.append({"case": matched_case["case"], "status": "no-check",
                            "note": "review questions only (flow to the goldfish packet in phase 9)"})
            continue
        check_relpath = check["file"].lstrip("/").replace("\\", "/")
        top_dir = check_relpath.split("/", 1)[0]
        if top_dir not in ("outputs", "derived") or ".." in check_relpath.split("/"):
            results.append({"case": matched_case["case"], "status": "fail",
                            "note": f"check path {check['file']!r} escapes outputs//derived/ — refused"})
            continue
        allowed_root = (workdir.root / top_dir).resolve()
        try:
            target = (workdir.root / check_relpath).resolve()
            target.relative_to(allowed_root)
        except (OSError, ValueError):
            results.append({"case": matched_case["case"], "status": "fail",
                            "note": f"check path {check['file']!r} resolves outside {top_dir}/ — refused"})
            continue
        if not target.is_file():
            results.append({"case": matched_case["case"], "status": "fail",
                            "note": f"check file {check['file']!r} is missing"})
            continue
        actual_sha256 = sha256_file(target)
        if actual_sha256 == check["sha256"]:
            results.append({"case": matched_case["case"], "status": "pass",
                            "note": f"{check['file']} sha256 matches"})
        else:
            results.append({"case": matched_case["case"], "status": "fail",
                            "note": f"{check['file']} sha256 {actual_sha256[:12]} != expected {check['sha256'][:12]}"})
    return results


# ---------- verify ----------

def load_verify(workdir: Workdir) -> dict | None:
    verify_path = workdir.analysis / VERIFY_JSON
    if not verify_path.is_file():
        return None
    try:
        verify_record = json.loads(verify_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return verify_record if isinstance(verify_record, dict) else None


def _variant_script_path(workdir: Workdir, variant_id: str) -> Path:
    from .kernel import RUN_SCRIPT_SUFFIXES
    for suffix in RUN_SCRIPT_SUFFIXES:
        script_path = workdir.analysis / "variants" / f"{variant_id}{suffix}"
        if script_path.is_file():
            return script_path
    raise DdaError(f"locked variant script is missing (variants/{variant_id}.py|.sql); "
                   "the saved script must exist to replay (§4.3)")


def _tracked_hashes(workdir: Workdir) -> dict[str, str]:
    """sha256 of every file under outputs/ and derived/ (minus snapshots)."""
    file_hashes: dict[str, str] = {}
    for dirname in _TRACK_DIRS:
        tracked_dir = workdir.root / dirname
        if not tracked_dir.is_dir():
            continue
        for file_path in sorted(tracked_dir.rglob("*")):
            if not file_path.is_file():
                continue
            try:
                relpath = file_path.relative_to(workdir.root).as_posix()
            except ValueError:
                continue
            if relpath == f"derived/{_SNAPSHOTS_DIRNAME}" or relpath.startswith(f"derived/{_SNAPSHOTS_DIRNAME}/"):
                continue
            try:
                file_hashes[relpath] = sha256_file(file_path)
            except OSError:
                continue
    return file_hashes


def _delta(before: dict[str, str], after: dict[str, str]) -> dict[str, str | None]:
    changed: dict[str, str | None] = {}
    for relpath, file_hash in after.items():
        if before.get(relpath) != file_hash:
            changed[relpath] = file_hash
    for relpath in before:
        if relpath not in after:
            changed[relpath] = None
    return changed


def render_verify_md(workdir: Workdir, verify_record: dict) -> str:
    lines = ["# Verify", "",
             f"- lock hash: `{verify_record['lock_hash']}`",
             f"- locked variant: `{verify_record['variant']}` (body `{verify_record['body_hash'][:12]}`)",
             f"- tolerance: `{verify_record['tolerance_text']}`",
             f"- status: {verify_record['status']}", ""]
    lines.append("## Snapshots and drift")
    lines.append("")
    for alias in sorted(verify_record["aliases"]):
        alias_verify_record = verify_record["aliases"][alias]
        if alias_verify_record.get("kind") == "live-only":
            lines.append(f"- {alias}: fingerprint (live-only, no materialized snapshot)")
        else:
            lines.append(f"- {alias}: snapshot `{alias_verify_record.get('snapshot_dir')}`, combined `{str(alias_verify_record.get('combined'))[:12]}`")
        drift = alias_verify_record.get("drift")
        if drift:
            lines.append(f"  - drift: {drift}")
        else:
            lines.append("  - drift: none since profile")
    lines.append("")
    lines.append("## Replays")
    lines.append("")
    for replay_record in verify_record.get("replays", []):
        lines.append(f"- run `{replay_record['run_id']}` (seed {replay_record['seed']}): exit {replay_record['returncode']}, "
                     f"{'against snapshot overlay' if replay_record.get('overlay') else 'against live data'}")
    if verify_record.get("agreement"):
        lines.append(f"- agreement: {verify_record['agreement']}")
    lines.append("")
    lines.append("## Correction evals")
    lines.append("")
    matched = verify_record.get("evals_matched", 0)
    passed = verify_record.get("evals_passed", 0)
    lines.append(f"- {matched} matched, {passed} passed")
    for eval_result in verify_record.get("evals", []):
        lines.append(f"- {eval_result['case']}: {eval_result['status']} — {eval_result['note']}")
    if verify_record.get("live_only_note"):
        lines.append("")
        lines.append(f"NOTE: {verify_record['live_only_note']}")
    lines.append("")
    lines.append(f"Reproduce: `dda verify` in this workdir (locked variant `{verify_record['variant']}`).")
    return "\n".join(lines).rstrip() + "\n"


def _verify_tolerances(workdir: Workdir) -> tuple[str, tuple[str, float | None], dict[str, tuple[str, float | None]]]:
    """Spec tolerance text plus the parsed global and per-output tolerances."""
    try:
        tol_text = lockhash.parse_sections(workdir.spec_path.read_text(encoding="utf-8")).get(
            "Reproduction tolerance", "")
    except (OSError, DdaError):
        tol_text = ""
    global_tolerance, per_path_tolerances = parse_tolerances(tol_text or "exact")
    return tol_text, global_tolerance, per_path_tolerances


def _live_only_alias_record(workdir: Workdir, alias: str, alias_profile: dict) -> dict:
    """Verify record for a live-only alias: drift when its locator changed since profile."""
    from .layout import load_config as _lc
    locator = (_lc(workdir).get("data_roots") or {}).get(alias) or {}
    current_descriptor = {"hosts": sorted(locator.get("hosts") or []),
                "url_prefixes": sorted(locator.get("url_prefixes") or []),
                "tool_patterns": sorted(locator.get("tool_patterns") or []),
                "conn": locator.get("conn"), "pii": bool(locator.get("pii"))}
    profile_descriptor = {k: v for k, v in (alias_profile.get("descriptor") or {}).items() if k in current_descriptor}
    changed = current_descriptor != profile_descriptor
    return {"kind": "live-only",
            "drift": ("locator changed since profile" if changed else None)}


def _snapshot_alias_record(workdir: Workdir, alias_profile: dict) -> dict:
    """Verify record for a snapshot alias: check the copies, then record live drift."""
    # Verify the snapshot copies themselves (G7 snapshot re-check).
    snapshot_dir = workdir.root / (alias_profile.get("snapshot_dir") or "")
    files = alias_profile.get("files") or {}
    for live, file_entry in files.items():
        snapshot_path = snapshot_dir / (file_entry.get("rel") or "")
        if not snapshot_path.is_file():
            raise DdaError(f"snapshot copy is missing: {alias_profile.get('snapshot_dir')}/{file_entry.get('rel')} "
                           f"(re-run `dda profile`, §10.3)")
        if sha256_file(snapshot_path) != file_entry.get("sha256"):
            raise DdaError(f"snapshot copy changed since profile: "
                           f"{alias_profile.get('snapshot_dir')}/{file_entry.get('rel')} "
                           f"(raw data is immutable; investigate before re-profiling, §3.2 case 8)")
    # Live drift: rehash the live files.
    drifts = []
    for live, file_entry in files.items():
        live_path = Path(live)
        if not live_path.is_absolute():
            live_path = workdir.root / live
        try:
            live_hash = sha256_file(live_path) if live_path.is_file() else None
        except OSError:
            live_hash = None
        if live_hash != file_entry.get("sha256"):
            drifts.append(file_entry.get("rel") or live)
    return {"kind": "snapshot", "snapshot_dir": alias_profile.get("snapshot_dir"),
            "combined": alias_profile.get("combined"),
            "drift": (f"live files changed since snapshot: {', '.join(sorted(drifts))}"
                      if drifts else None)}


def _merge_snapshot_overlays(workdir: Workdir, alias_profile: dict, overlay: dict[str, str],
                             overlay_sources: dict[str, str]) -> None:
    """Add one alias's live-to-snapshot file and root mappings to the replay overlay."""
    snapshot_dir = workdir.root / (alias_profile.get("snapshot_dir") or "")
    files = alias_profile.get("files") or {}
    for live in files:
        key = canonical_key(str(live))
        previous_source = overlay_sources.get(key)
        if previous_source is not None and canonical_path(previous_source) != canonical_path(str(live)):
            raise DdaError(
                f"dda verify refused: profile source files {previous_source} and {live} differ only by letter case; "
                f"rename one and re-run `dda profile` (§10.3)")
        overlay_sources[key] = str(live)
        snapshot_path = _canon(workdir, str(snapshot_dir / files[live]["rel"]))
        overlay[key] = snapshot_path
    for live_root, snap_root in (alias_profile.get("roots") or {}).items():
        overlay.setdefault(canonical_key(str(live_root)), _canon(workdir, str(snap_root)))


def _verify_alias_snapshots(workdir: Workdir, profile: dict, lock_components) -> tuple[dict[str, dict], dict[str, str]]:
    """Check every locked alias; return its verify records and the replay overlay."""
    alias_verify_records: dict[str, dict] = {}
    overlay: dict[str, str] = {}
    overlay_sources: dict[str, str] = {}
    for alias in sorted(lock_components.aliases):
        alias_profile = (profile.get("aliases") or {}).get(alias)
        if alias_profile is None:
            raise DdaError(f"profile has no entry for locked alias {alias!r}: re-run `dda profile`")
        if alias_profile.get("kind") == "live-only":
            alias_verify_records[alias] = _live_only_alias_record(workdir, alias, alias_profile)
            continue
        alias_verify_records[alias] = _snapshot_alias_record(workdir, alias_profile)
        _merge_snapshot_overlays(workdir, alias_profile, overlay, overlay_sources)
    return alias_verify_records, overlay


def _reference_run_entry(workdir: Workdir, variant_id: str, lock_hash: str, body_hash: str) -> dict | None:
    """Latest successful run of the locked body under this lock, or None."""
    from . import kernel as _kernel
    for run_entry in reversed(_kernel.run_entries(workdir, variant_id)):
        if (run_entry.get("type") == "run" and run_entry.get("lock_hash") == lock_hash
                and run_entry.get("body_hash") == body_hash and run_entry.get("returncode") == 0):
            return run_entry
    return None


def _replay_differences(temp_dir: Path, before: dict[str, str], mid: dict[str, str], after: dict[str, str],
                        global_tolerance: tuple[str, float | None],
                        per_path_tolerances: dict[str, tuple[str, float | None]]) -> tuple[str, list[str], str]:
    """Diff the two replays; return the stdout note, mismatches, and agreement text."""
    stdout_1 = (temp_dir / "r1" / "stdout.txt").read_bytes()
    stdout_2 = (temp_dir / "r2" / "stdout.txt").read_bytes()
    stdout_tol_kind, stdout_tol_eps = tolerance_for("stdout", global_tolerance, per_path_tolerances)
    stdout_matches, stdout_note = compare_outputs(stdout_1, stdout_2, stdout_tol_kind, stdout_tol_eps, "stdout")
    deltas = []
    for rel in sorted(set(_delta(before, mid)) | set(_delta(mid, after))):
        hash_1 = mid.get(rel)
        hash_2 = after.get(rel)
        deltas.append((rel, hash_1, hash_2))
    mismatches = []
    agreements = [f"stdout: {stdout_note}"]
    if not stdout_matches:
        mismatches.append(f"stdout differs beyond tolerance ({stdout_note})")
    for rel, hash_1, hash_2 in deltas:
        if hash_1 is None or hash_2 is None:
            mismatches.append(f"{rel}: present in one replay only")
            continue
        if hash_1 == hash_2:
            agreements.append(f"{rel}: byte-identical")
            continue
        # Both replays write the same path in place, so equal hashes mean
        # the replays agreed; different hashes mean they did not. (Numeric
        # tolerance across replays applies to captured stdout, above.)
        mismatches.append(f"{rel}: bytes differ between replays")
    # Per-replay distinct files (only in one delta side) were handled above.
    return stdout_note, mismatches, "; ".join(agreements)


def _verify_note_and_status(alias_verify_records: dict[str, dict], mismatches: list[str]) -> tuple[str | None, str]:
    """Live-source note (or None) and the overall verify status line."""
    live_only = [a for a, r in alias_verify_records.items() if r.get("kind") == "live-only"]
    live_note = None
    if live_only and mismatches:
        live_note = ("irreproducible: live source drifted — aliases "
                     + ", ".join(sorted(live_only)) + " have no materialized snapshot, "
                     "so the replay ran against live data (§10.3)")

    if live_note:
        status = "mismatch (live-only source)"
    elif mismatches:
        status = "mismatch: " + "; ".join(mismatches[:3])
    else:
        status = "reproduced within tolerance"
    return live_note, status


def _write_verify_artifacts(workdir: Workdir, verify_record: dict) -> None:
    """Write verify.json and verify.md for a verify record."""
    (workdir.analysis / VERIFY_JSON).write_text(json.dumps(verify_record, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
    (workdir.analysis / VERIFY_MD).write_text(render_verify_md(workdir, verify_record), encoding="utf-8")


def do_verify(workdir: Workdir) -> dict:
    """Replay the locked variant twice against the snapshot; record evidence.

    Writes `.analysis/verify.json` + `.analysis/verify.md` and returns the
    record. Exits are the caller's job: mismatches are evidence (G7 fails),
    replay crashes raise.
    """
    from . import kernel as _kernel
    spec_lock_record, lock_components = _require_lock(workdir)
    variant_id = _kernel.locked_variant_id(workdir)
    if not variant_id:
        raise DdaError("no locked variant: mark the reported variant first "
                       "(`dda variant --locked <id>`, §4.3)")
    script_path = _variant_script_path(workdir, variant_id)
    body = script_path.read_text(encoding="utf-8")
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    frozen = _kernel.frozen_hash(workdir, variant_id)
    if frozen and frozen != body_hash:
        raise DdaError(f"locked variant {variant_id!r} changed since its freeze "
                       f"({frozen[:12]} vs {body_hash[:12]}); a changed script is a new variant id (§4.3)")
    profile = load_profile(workdir)
    if profile is None:
        raise DdaError("no profile yet: run `dda profile` first (snapshots before results, §10.3)")
    if profile.get("lock_hash") != lock_components.lock_hash:
        raise DdaError("the profile predates the current lock (spec changed or amended): "
                       "re-run `dda profile` before `dda verify` (G5)")
    tol_text, global_tolerance, per_path_tolerances = _verify_tolerances(workdir)

    # Snapshot integrity + live drift, per alias.
    alias_verify_records, overlay = _verify_alias_snapshots(workdir, profile, lock_components)

    # Reference run: latest successful run of the locked body under this lock.
    reference_run = _reference_run_entry(workdir, variant_id, lock_components.lock_hash, body_hash)
    seed = int(reference_run["seed"]) if reference_run and reference_run.get("seed") is not None else None

    temp_dir = Path(tempfile.mkdtemp(prefix="dda-verify-"))
    try:
        before = _tracked_hashes(workdir)
        replays = []
        try:
            replay_1 = _kernel.do_run(workdir, variant_id, str(script_path), [], session="", seed=seed,
                                overlay=overlay or None, capture_dir=temp_dir / "r1")
        except DdaError as exc:
            verify_record = {"lock_hash": lock_components.lock_hash, "variant": variant_id, "body_hash": body_hash,
                   "tolerance_text": (tol_text or "exact").strip() or "exact", "aliases": alias_verify_records,
                   "replays": replays, "agreement": None, "status": f"error: replay crashed: {exc}",
                   "evals_matched": 0, "evals_passed": 0, "evals": [], "live_only_note": None}
            _write_verify_artifacts(workdir, verify_record)
            raise
        mid = _tracked_hashes(workdir)
        replay_2 = _kernel.do_run(workdir, variant_id, str(script_path), [], session="", seed=replay_1["seed"],
                            overlay=overlay or None, capture_dir=temp_dir / "r2")
        after = _tracked_hashes(workdir)

        # Diff: full stdout + outputs/derived deltas, replay1 vs replay2.
        stdout_note, mismatches, agreement = _replay_differences(
            temp_dir, before, mid, after, global_tolerance, per_path_tolerances)
        for replay_result, replay_label in ((replay_1, "r1"), (replay_2, "r2")):
            replays.append({"run_id": replay_result["run_id"], "seed": replay_result["seed"],
                            "returncode": replay_result["returncode"],
                            "overlay": bool(overlay),
                            "env_hash": replay_result.get("environment_hash")})

        matched = match_evals(workdir)
        check_results = run_eval_checks(workdir, matched)
        evals_passed = sum(1 for e in check_results if e["status"] in ("pass", "no-check"))
        evals_failed = [e for e in check_results if e["status"] == "fail"]
        live_note, status = _verify_note_and_status(alias_verify_records, mismatches)
        verify_record = {"lock_hash": lock_components.lock_hash, "variant": variant_id, "body_hash": body_hash,
               "tolerance_text": (tol_text or "exact").strip() or "exact",
               "tolerance": {"global": list(global_tolerance), "per_path": {k: list(v) for k, v in per_path_tolerances.items()}},
               "aliases": alias_verify_records, "replays": replays,
               "stdout_note": stdout_note,
               "agreement": agreement if not mismatches else None,
               "mismatches": mismatches,
               "status": status,
               "evals_matched": len(matched), "evals_passed": evals_passed,
               "evals": [{"case": m["case"], "bound": m["bound"], "verified": m["verified"],
                          "case_hash": m["case_hash"],
                          "status": (next((c["status"] for c in check_results if c["case"] == m["case"]), "?")),
                          "note": (next((c["note"] for c in check_results if c["case"] == m["case"]), ""))}
                         for m in matched],
               "live_only_note": live_note}
        _write_verify_artifacts(workdir, verify_record)
        from . import lineage as _lineage
        _lineage.stage_event(workdir, "verify", lock_hash=lock_components.lock_hash,
                             version=spec_lock_record.get("version"), variant=variant_id, status=status)
        return verify_record
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


__all__ = ["do_profile", "do_verify", "load_profile", "load_verify", "match_evals",
           "run_eval_checks", "parse_tolerance", "parse_tolerances", "tolerance_for",
           "compare_outputs", "render_profile_md", "render_verify_md", "header_sig",
           "PROFILE_JSON", "VERIFY_JSON", "PROFILE_MD", "VERIFY_MD"]
