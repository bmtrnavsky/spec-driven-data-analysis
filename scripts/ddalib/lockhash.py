"""Lock hashing (spec §4.2, §7).

lock_hash = SHA-256 over a canonical text built from:
  1. the normalized spec body (whitespace-normalized, H2 sections reordered
     into template order),
  2. sorted definition pins `name@version#contenthash` (each recomputed
     from definitions/ — a stale pin is an error, not a warning),
  3. the config.yaml hash (bytes with line endings normalized),
  4. sorted source aliases (each must exist in config).

Data contents are never part of the lock hash.
Everything here fails closed: an unknown or duplicate section, an
unresolvable pin, or an undeclared alias raises DdaError.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .layout import ALIAS_RE, RUNGS, TIERS, DdaError, Workdir, load_config, read_text_lf

LOCK_FORMAT = "dda-lock-v1"
PIN_HASH_LEN = 12

# Template order (spec §4.1). Matching is case-insensitive on the heading text.
SECTION_ORDER = (
    "Question",
    "Decision it informs",
    "Tier",
    "Rung",
    "Audience",
    "Destination",
    "Topics",
    "Population and time window",
    "Data sources",
    "Metrics",
    "Hypotheses",
    "Planned comparisons and cuts",
    "Method",
    "Exclusion and outlier rules",
    "Reproduction tolerance",
    "Thresholds that would change the decision",
    "Known risks",
    "Prior exposure",
    "Assumptions",
    "Out of scope",
    "Pattern tags",
)
_SECTION_KEYS = {s.lower(): s for s in SECTION_ORDER}
PREAMBLE = "__preamble__"

PIN_RE = re.compile(r"(?<![\w@#])([a-z][a-z0-9_\-]*)@([0-9][0-9A-Za-z.\-]*)#([0-9a-f]+)\b")
_H2_RE = re.compile(r"^##\s+(.+?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s*(```|~~~)")


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def normalize_ws(text: str) -> str:
    """LF endings, horizontal whitespace runs -> one space, trailing space stripped,
    blank-line runs collapsed to one, leading/trailing blank lines removed."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized_lines: list[str] = []
    prev_was_blank = False
    for line in text.split("\n"):
        line = re.sub(r"[ \t\f\v]+", " ", line).strip()
        if not line:
            if normalized_lines and not prev_was_blank:
                normalized_lines.append("")
            prev_was_blank = True
            continue
        prev_was_blank = False
        normalized_lines.append(line)
    while normalized_lines and normalized_lines[-1] == "":
        normalized_lines.pop()
    return "\n".join(normalized_lines)


def parse_sections(text: str) -> dict[str, str]:
    """Split a spec into {canonical section name: raw body}. Preamble kept under PREAMBLE."""
    sections: dict[str, list[str]] = {PREAMBLE: []}
    current_section = PREAMBLE
    in_fence = False
    for line_num, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if _FENCE_RE.match(line):
            in_fence = not in_fence
        heading_match = None if in_fence else _H2_RE.match(line)
        if heading_match:
            title = heading_match.group(1).strip().rstrip(":").strip()
            section_name = _SECTION_KEYS.get(re.sub(r"\s+", " ", title).lower())
            if section_name is None:
                raise DdaError(f"spec line {line_num}: unknown section '## {title}' (allowed: {', '.join(SECTION_ORDER)})")
            if section_name in sections:
                raise DdaError(f"spec line {line_num}: duplicate section '## {section_name}'")
            sections[section_name] = []
            current_section = section_name
            continue
        sections[current_section].append(line)
    if in_fence:
        raise DdaError("spec: unterminated code fence")
    return {k: "\n".join(v) for k, v in sections.items()}


def normalized_spec(text: str) -> str:
    sections = parse_sections(text)
    parts = [f"{PREAMBLE}\n{normalize_ws(sections[PREAMBLE])}"]
    for name in SECTION_ORDER:
        if name in sections:
            parts.append(f"## {name}\n{normalize_ws(sections[name])}")
    return "\n\n".join(parts) + "\n"


# ---- definitions / pins (§7) ----

@dataclass(frozen=True)
class Definition:
    name: str
    version: str
    content_hash: str

    @property
    def pin(self) -> str:
        return f"{self.name}@{self.version}#{self.content_hash}"


def _front_matter(text: str, path: Path) -> dict[str, str]:
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        raise DdaError(f"{path}: definition must start with a '---' front-matter block")
    front_matter: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            return front_matter
        field_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", line)
        if field_match:
            front_matter[field_match.group(1)] = field_match.group(2).strip().strip("'\"")
    raise DdaError(f"{path}: unterminated front-matter block")


def load_definition(workdir: Workdir, name: str) -> Definition:
    if not ALIAS_RE.match(name):
        raise DdaError(f"invalid definition name {name!r}")
    definition_path = workdir.definitions / f"{name}.md"
    if not definition_path.is_file():
        raise DdaError(f"definition {name!r} not found at {definition_path} (definitions are human-owned; propose in definitions/proposals/)")
    return _load_at(definition_path, name)[0]


def load_proposal(workdir: Workdir, name: str) -> tuple[Definition, str]:
    """(definition, normalized text) of a proposal in definitions/proposals/ (§7)."""
    if not ALIAS_RE.match(name):
        raise DdaError(f"invalid definition name {name!r}")
    proposal_path = workdir.definitions / "proposals" / f"{name}.md"
    if not proposal_path.is_file():
        raise DdaError(f"no proposal {name!r} at {proposal_path}")
    return _load_at(proposal_path, name)


def _load_at(path: Path, name: str) -> tuple[Definition, str]:
    text = read_text_lf(path)
    front_matter = _front_matter(text, path)
    if front_matter.get("name") != name:
        raise DdaError(f"{path}: front-matter name {front_matter.get('name')!r} != file name {name!r}")
    version = front_matter.get("version", "")
    if not re.match(r"^[0-9][0-9A-Za-z.\-]*$", version):
        raise DdaError(f"{path}: missing or invalid 'version' in front matter")
    normalized = normalize_ws(text)
    content_hash = sha256_hex(normalized)[:PIN_HASH_LEN]
    return Definition(name, version, content_hash), normalized


def resolve_pin_any(workdir: Workdir, pin_text: str) -> tuple[Definition, str, bool]:
    """(definition, normalized text, proposed) for a pin.

    The registry copy wins; otherwise a proposal may satisfy the pin before
    the plan yes (`dda approve plan` merges it). A pin that matches neither
    copy fails, exactly as `resolve_pin` does.
    """
    try:
        definition = resolve_pin(workdir, pin_text)
        return definition, normalize_ws(read_text_lf(workdir.definitions / f"{definition.name}.md")), False
    except DdaError as registry_error:
        pin_match = PIN_RE.fullmatch(pin_text)
        if not pin_match:
            raise
        name, version, pin_hash = pin_match.groups()
        try:
            proposal, proposal_text = load_proposal(workdir, name)
        except DdaError:
            raise registry_error from None
        if proposal.version != version:
            raise DdaError(f"pin {pin_text}: the proposal has version {proposal.version} (re-pin as {proposal.pin})")
        if proposal.content_hash != pin_hash:
            raise DdaError(f"pin {pin_text}: the proposal's content hash recomputes to "
                           f"{proposal.content_hash} — the proposal changed without a version bump, "
                           f"or the pin is stale")
        return proposal, proposal_text, True


def resolve_pin(workdir: Workdir, pin_text: str) -> Definition:
    pin_match = PIN_RE.fullmatch(pin_text)
    if not pin_match:
        raise DdaError(f"malformed pin {pin_text!r}; expected name@version#{'h' * PIN_HASH_LEN}")
    name, version, pin_hash = pin_match.groups()
    definition = load_definition(workdir, name)
    if definition.version != version:
        raise DdaError(f"pin {pin_text}: registry has version {definition.version} (re-pin as {definition.pin})")
    if definition.content_hash != pin_hash:
        raise DdaError(f"pin {pin_text}: content hash recomputes to {definition.content_hash} — "
                       f"definition changed without a version bump, or the pin is stale")
    return definition


# ---- structured declarations (M4): fixed-choice audience/destination/topics ----
#
# Free-text audience/destination/topics let the agent phrase its way under
# the tier floor ("internal-ish memo"). These sections are fixed choices:
# anything present must name exactly one vocabulary value (case-insensitive);
# a missing/empty section is unconstrained. Domains and per-source floors
# live in config.yaml data_roots (human-owned); the agent cannot lower them.

AUDIENCES = (
    "internal team",
    "data team",
    "company",
    "external",
    "regulator",
    "public",
)
DESTINATIONS = (
    "none",
    "internal",
    "vault",
    "wordpress",
    "email",
    "external",
)
TOPICS = (
    "none",
    "money",
    "health",
    "trading",
    "pii",
    "safety",
)

_TIER_FLOOR_BY_SOURCE_MIN = {"EXPLORE": 0, "DECIDE": 1, "PUBLISH": 2}


# Closed pattern-tag vocabulary (§9). Trigger keys that name a locked
# alias, pin, or definition name are always allowed; anything else must
# come from this list. (Lives here so both compute() and the matcher use
# one copy; evals.py re-exports it.)
PATTERN_TAGS = frozenset({
    "join", "grain", "denominator", "timezone", "window", "filter",
    "definition", "metric", "label", "cohort", "population",
    "time-window", "threshold", "exclusion", "outlier", "nulls",
    "duplicates", "rounding", "currency", "sampling", "attribution",
    "seasonality", "survivorship", "confounder", "simpson",
    "base-rate", "selection-bias", "leakage", "bias",
    "multiple-comparisons", "hypothesis",
})


def _choice(section_text: str, choices: tuple[str, ...], label: str) -> str | None:
    """Exactly one vocabulary value in `section_text` (case-insensitive), else None.

    Raises DdaError when the section is non-empty but names zero or more
    than one value — an unconstrained section must be empty, not vague.
    """
    normalized_text = section_text.strip().lower()
    if not normalized_text:
        return None
    matched_choices = [choice for choice in choices
                       if re.search(r"(?<![\w-])" + re.escape(choice) + r"(?![\w-])", normalized_text)]
    if len(matched_choices) > 1:
        raise DdaError(f"spec {label} names more than one fixed choice: {', '.join(matched_choices)} "
                       f"(choices: {', '.join(choices)})")
    if not matched_choices:
        raise DdaError(f"spec {label} must name one fixed choice ({', '.join(choices)}); "
                       f"got: {section_text.strip()[:80]!r}")
    return matched_choices[0]


def declared_audience(sections: dict[str, str]) -> str | None:
    """Fixed-choice audience from `## Audience` (None when unstated)."""
    return _choice(sections.get("Audience", ""), AUDIENCES, "audience")


def declared_destination(sections: dict[str, str]) -> str | None:
    """Fixed-choice destination from `## Destination` (None when unstated)."""
    return _choice(sections.get("Destination", ""), DESTINATIONS, "destination")


def declared_topics(sections: dict[str, str]) -> str | None:
    """Fixed-choice topic from `## Topics` (None when unstated)."""
    return _choice(sections.get("Topics", ""), TOPICS, "topics")


def source_floors(config: dict) -> dict[str, str]:
    """Per-source tier floor from config.yaml data_roots (human-owned).

    `min_tier` names the floor; `pii: true` (or non-empty `pii_columns`)
    implies at least DECIDE. The agent's spec text can never lower these:
    floors come only from the human-owned config.
    """
    floors: dict[str, str] = {}
    for alias, source_config in (config.get("data_roots") or {}).items():
        if not isinstance(source_config, dict):
            continue
        tier_floor = str(source_config.get("min_tier") or "EXPLORE").upper()
        if tier_floor not in _TIER_FLOOR_BY_SOURCE_MIN:
            raise DdaError(f"data_roots.{alias}.min_tier must be one of EXPLORE, DECIDE, PUBLISH")
        if source_config.get("pii") or source_config.get("pii_columns"):
            if _TIER_FLOOR_BY_SOURCE_MIN[tier_floor] < _TIER_FLOOR_BY_SOURCE_MIN["DECIDE"]:
                tier_floor = "DECIDE"
        floors[str(alias)] = tier_floor
    return floors

def parse_tag_answers(section_text: str, vocabulary: frozenset[str]) -> dict[str, bool]:
    """`## Pattern tags` answers: `{tag: True/False}`.

    Canonical form is one `tag: yes|no` line per tag; a bare tag line
    means yes (legacy). Anything else — unknown tags, `maybe`, prose —
    raises DdaError. The spec answers every tag it mentions yes/no, and
    matching only fires on yes.
    """
    answers: dict[str, bool] = {}
    for raw_line in (section_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        answer_match = re.match(r"^[-*+>•]?\s*([a-z0-9][a-z0-9_\-]*)\s*:\s*(yes|no)\s*$", line, re.IGNORECASE)
        if answer_match:
            tag, answer_value = answer_match.group(1).lower(), answer_match.group(2).lower()
            if tag not in vocabulary:
                raise DdaError(f"Pattern tags: {tag!r} is not a closed-vocabulary pattern tag")
            if tag in answers:
                raise DdaError(f"Pattern tags: {tag!r} answered twice")
            answers[tag] = answer_value == "yes"
            continue
        bare_match = re.match(r"^[-*+>•]?\s*([a-z0-9][a-z0-9_\-]*)\s*$", line)
        if bare_match and bare_match.group(1).lower() in vocabulary:
            tag = bare_match.group(1).lower()
            if tag in answers:
                raise DdaError(f"Pattern tags: {tag!r} answered twice")
            answers[tag] = True  # bare legacy line means yes
            continue
        raise DdaError(f"Pattern tags: answer every tag yes/no (e.g. `- join: yes`); "
                       f"cannot parse: {raw_line.strip()[:60]!r}")
    return answers


def extract_aliases(sections: dict[str, str]) -> list[str]:
    body = sections.get("Data sources", "")
    aliases = []
    for line in body.split("\n"):
        alias_match = re.match(r"^\s*[-*]\s+`?([^`\s]+)`?", line)
        if alias_match:
            aliases.append(alias_match.group(1).rstrip(":,"))
    return aliases


def _single(section_text: str, choices, label: str, *, case_insensitive: bool) -> str | None:
    search_text = section_text.lower() if case_insensitive else section_text
    matched_choices = []
    for choice in choices:
        needle = choice.lower() if case_insensitive else choice
        if re.search(r"(?<![\w-])" + re.escape(needle) + r"(?![\w-])", search_text):
            matched_choices.append(choice)
    if len(matched_choices) > 1:
        # "full analysis" contains no other rung word; "quick-cut" none either — any overlap is real ambiguity.
        raise DdaError(f"spec declares more than one {label}: {', '.join(matched_choices)}")
    return matched_choices[0] if matched_choices else None


@dataclass
class LockComponents:
    spec_hash: str
    config_hash: str
    pins: list[str]
    aliases: list[str]
    tier: str | None
    rung: str | None
    lock_hash: str
    canonical: str = field(repr=False, default="")
    audience: str | None = None
    destination: str | None = None
    topics: str | None = None
    source_floors: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "lock_hash": self.lock_hash,
            "spec_hash": self.spec_hash,
            "config_hash": self.config_hash,
            "pins": self.pins,
            "aliases": self.aliases,
            "tier": self.tier,
            "rung": self.rung,
            "audience": self.audience,
            "destination": self.destination,
            "topics": self.topics,
            "source_floors": self.source_floors,
        }


def config_hash(workdir: Workdir) -> str:
    return sha256_hex(read_text_lf(workdir.config_path))


def compute(workdir: Workdir, spec_text: str | None = None, allow_proposals: bool = False) -> LockComponents:
    """Compute the lock hash for `spec_text` (default: current spec.md) in workdir `wd`.

    `allow_proposals` resolves a pin from definitions/proposals/ as well as the
    registry. The pin text carries the hash, so the components (and the lock
    hash) are identical either way — this only lets `dda plan`'s preflight
    read the tier and aliases before the merge. `dda lock` never sets it, so
    nothing can be locked on a proposal.
    """
    workdir.require_initialized()
    config = load_config(workdir)
    if spec_text is None:
        if not workdir.spec_path.is_file():
            raise DdaError(f"missing {workdir.spec_path}")
        spec_text = read_text_lf(workdir.spec_path)
    sections = parse_sections(spec_text)
    normalized_spec_text = normalized_spec(spec_text)

    pin_texts = sorted({m.group(0) for m in PIN_RE.finditer(sections.get("Metrics", ""))})
    if allow_proposals:
        pins = sorted(resolve_pin_any(workdir, p)[0].pin for p in pin_texts)
    else:
        pins = sorted(resolve_pin(workdir, p).pin for p in pin_texts)

    aliases = sorted(set(extract_aliases(sections)))
    unknown_aliases = [a for a in aliases if a not in config["data_roots"]]
    if unknown_aliases:
        raise DdaError(f"spec names source aliases not declared in config.yaml data_roots: {', '.join(unknown_aliases)}")

    tier = _single(sections.get("Tier", ""), TIERS, "tier", case_insensitive=False)
    rung = _single(sections.get("Rung", ""), RUNGS, "rung", case_insensitive=True)

    # M4: structured declarations are fixed choices; a non-empty section
    # that names no valid choice fails here (before any gate), as do bad
    # pattern-tag answers. Floors come from the human-owned config only.
    audience = declared_audience(sections)
    destination = declared_destination(sections)
    topics = declared_topics(sections)
    parse_tag_answers(sections.get("Pattern tags", ""), PATTERN_TAGS)
    tier_floors = source_floors(config)

    spec_digest = sha256_hex(normalized_spec_text)
    config_digest = config_hash(workdir)
    canonical = "\n".join([
        LOCK_FORMAT,
        "[spec]", spec_digest,
        "[pins]", *pins,
        "[config]", config_digest,
        "[aliases]", *aliases,
        "",
    ])
    return LockComponents(spec_digest, config_digest, pins, aliases, tier, rung, sha256_hex(canonical), canonical,
                          audience=audience, destination=destination, topics=topics, source_floors=tier_floors)
