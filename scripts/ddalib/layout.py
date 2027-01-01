"""Workdir layout, dda home, and config loading (spec §4, §6.0)."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import yamlsub

__all__ = [
    "DdaError", "Workdir", "dda_home", "workdir_id", "workdir_matches", "canonical_key",
    "legacy_canonical_key", "load_config", "baseline_lock_key", "venv_dir", "venv_python",
    "LAYOUT_DIRS", "TEMPLATES_DIR", "ALIAS_RE", "TIERS", "RUNGS",
]

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = REPO_ROOT / "templates"
ALIAS_RE = re.compile(r"^[a-z][a-z0-9_\-]{0,63}$")
TIERS = ("EXPLORE", "DECIDE", "PUBLISH")
RUNGS = ("glance", "quick-cut", "full analysis", "study")

# Directories created by `dda init` (relative to the workdir). Spec §4.
LAYOUT_DIRS = (
    ".analysis",
    ".analysis/specs",
    ".analysis/runs/blobs",
    ".analysis/variants",
    ".analysis/approvals",
    ".analysis/reviews",
    ".analysis/milestones",
    "derived",
    "derived/snapshots",
    "outputs",
    "reports",
    "definitions",
    "definitions/proposals",
    "evals/corrections",
)

# Files seeded from templates by `dda init`: workdir path -> template name.
LAYOUT_FILES = {
    ".analysis/config.yaml": "config.yaml",
    ".analysis/spec.md": "spec.md",
    ".analysis/wayfinder.md": "wayfinder.md",
    ".gitignore": "gitignore",
}


class DdaError(Exception):
    """A user-facing failure. `code` is the process exit status."""

    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


def dda_home() -> Path:
    """`$DDA_HOME`, else `$HERMES_HOME/dda`, else `~/.hermes/dda` (spec §4.4, §6.0)."""
    if os.environ.get("DDA_HOME"):
        return Path(os.environ["DDA_HOME"])
    hermes_home = os.environ.get("HERMES_HOME") or str(Path.home() / ".hermes")
    return Path(hermes_home) / "dda"


def baseline_lock_key() -> str:
    """Short key for the pinned baseline lockfile: the venv's package set identity."""
    lockfile = REPO_ROOT / "scripts" / "ddalib" / "kernel-baseline.lock"
    try:
        return hashlib.sha256(lockfile.read_bytes()).hexdigest()[:12]
    except OSError as exc:
        raise DdaError(f"kernel baseline lockfile unreadable ({lockfile}): {exc}") from None


def venv_dir() -> Path:
    """Shared home venv, one folder per baseline lock: a lock bump never edits an older bot's venv."""
    return dda_home() / "venvs" / f"baseline-{baseline_lock_key()}"


def venv_python() -> Path:
    """Interpreter inside the home venv (does not check that it exists)."""
    return venv_dir() / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def canonical_path(path) -> str:
    """One spelling per folder, links resolved (so symlink, `/var` and Windows short
    names cannot give the same folder two identities)."""
    return os.path.normcase(os.path.realpath(str(path))).replace("\\", "/")


def legacy_canonical_path(path) -> str:
    """Pre-realpath spelling (abspath only) - for reading records written by older builds."""
    return os.path.normcase(os.path.abspath(str(path))).replace("\\", "/")


_BARE_DRIVE_RE = re.compile(r"^[a-z]:$", re.IGNORECASE)


def canonical_key(path) -> str:
    """Overlay/snapshot match key: resolve links (case kept), then lowercase."""
    text = str(path)
    if os.name == "nt" and _BARE_DRIVE_RE.match(text):
        text += "/"  # legacy bare drive key (`c:`) means the drive root, not the cwd on C:
    return canonical_path(text).lower()


def legacy_canonical_key(path) -> str:
    """Pre-case-preserving overlay/snapshot key: lowercase, no trailing slash.

    The exact spelling older builds wrote into profiles and replay records.
    """
    return canonical_key(path).rstrip("/") or "/"


def workdir_id(path) -> str:
    return hashlib.sha256(canonical_path(path).encode("utf-8")).hexdigest()[:16]


def legacy_workdir_id(path) -> str:
    """The workdir id an abspath-only build gave this path spelling."""
    return hashlib.sha256(legacy_canonical_path(path).encode("utf-8")).hexdigest()[:16]


def workdir_matches(workdir, recorded_workdir_id=None, path=None, record: dict | None = None) -> bool:
    """Does a stored record identify `workdir`? An old-format workdir_id is accepted
    when the recorded path resolves to the same folder as workdir.root. A current-format
    id for another folder stays different even if a link now points at workdir."""
    if record is not None:
        if recorded_workdir_id is None:
            recorded_workdir_id = record.get("workdir_id")
        if path is None:
            path = record.get("workdir") or record.get("path")
    if recorded_workdir_id is not None and recorded_workdir_id == workdir.id:
        return True
    if isinstance(path, str) and path:
        try:
            if canonical_path(path) != canonical_path(workdir.root):
                return False
            if recorded_workdir_id is None:
                return True
            return recorded_workdir_id == legacy_workdir_id(path)
        except (OSError, ValueError, TypeError):
            return False
    return False


@dataclass(frozen=True)
class Workdir:
    root: Path
    milestone: str | None = None

    @classmethod
    def at(cls, path, milestone: str | None = None) -> "Workdir":
        root = Path(os.path.abspath(str(path)))
        if milestone is not None and not ALIAS_RE.match(milestone):
            raise DdaError(f"invalid milestone name {milestone!r} (lowercase, digits, - and _)")
        return cls(root, milestone)

    @property
    def analysis(self) -> Path:
        return self.root / ".analysis"

    @property
    def scope(self) -> Path:
        """Directory holding spec/lock/ledger for the active scope (milestone or top level)."""
        if self.milestone:
            return self.analysis / "milestones" / self.milestone
        return self.analysis

    @property
    def config_path(self) -> Path:
        return self.analysis / "config.yaml"

    @property
    def spec_path(self) -> Path:
        return self.scope / "spec.md"

    @property
    def lock_path(self) -> Path:
        return self.scope / "spec.lock"

    @property
    def specs_dir(self) -> Path:
        return self.scope / "specs"

    @property
    def wayfinder_path(self) -> Path:
        return self.analysis / "wayfinder.md"

    @property
    def definitions(self) -> Path:
        return self.root / "definitions"

    @property
    def id(self) -> str:
        return workdir_id(self.root)

    def require_initialized(self) -> None:
        if not self.config_path.is_file():
            raise DdaError(f"{self.root} is not a dda workdir (no .analysis/config.yaml); run `dda init`")
        if self.milestone and not self.scope.is_dir():
            raise DdaError(f"milestone {self.milestone!r} does not exist under {self.analysis / 'milestones'}")


def load_config(workdir: Workdir) -> dict:
    """Parse and validate config.yaml. Fails closed on anything malformed."""
    try:
        config = yamlsub.load_file(workdir.config_path)
    except FileNotFoundError:
        raise DdaError(f"missing {workdir.config_path}") from None
    except yamlsub.YamlSubsetError as exc:
        raise DdaError(f"config.yaml: {exc}") from None
    if not isinstance(config, dict):
        raise DdaError("config.yaml: top level must be a mapping")
    errors = []
    if config.get("version") != 1:
        errors.append("version must be 1")
    default_tier = config.get("default_tier")
    if default_tier is not None and default_tier not in TIERS:
        errors.append(f"default_tier must be one of {', '.join(TIERS)}")
    data_roots = config.get("data_roots")
    if data_roots is None:
        data_roots = {}
    if not isinstance(data_roots, dict):
        errors.append("data_roots must be a mapping of alias -> locators")
        data_roots = {}
    for alias, root_config in data_roots.items():
        if not ALIAS_RE.match(alias):
            errors.append(f"data_roots.{alias}: alias must match {ALIAS_RE.pattern}")
        if not isinstance(root_config, dict):
            errors.append(f"data_roots.{alias}: must be a mapping")
            continue
        unknown_keys = set(root_config) - {"paths", "hosts", "url_prefixes", "tool_patterns", "pii", "pii_columns", "conn",
                               "domain", "min_tier"}
        if unknown_keys:
            errors.append(f"data_roots.{alias}: unknown keys {sorted(unknown_keys)}")
        # Human-owned per-source floor. `domain` documents the data
        # domain; `min_tier` is the tier floor the agent cannot go under
        # (G2 takes the max over floors and triggers; nothing in the spec
        # text can lower it). Changing a floor re-locks (config hash).
        domain = root_config.get("domain")
        if domain is not None and (not isinstance(domain, str) or not domain.strip()):
            errors.append(f"data_roots.{alias}.domain: must be a non-empty string")
        min_tier = root_config.get("min_tier")
        if min_tier is not None and (not isinstance(min_tier, str) or min_tier.upper() not in TIERS):
            errors.append(f"data_roots.{alias}.min_tier: must be one of {', '.join(TIERS)}")
        locator_count = 0
        for key in ("paths", "hosts", "url_prefixes", "tool_patterns", "pii_columns"):
            values = root_config.get(key, [])
            if values is None:
                values = []
            if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
                errors.append(f"data_roots.{alias}.{key}: must be a list of non-empty strings")
                continue
            if key != "pii_columns":
                locator_count += len(values)
        if locator_count == 0:
            errors.append(f"data_roots.{alias}: needs at least one of paths/hosts/url_prefixes/tool_patterns")
        for pattern in root_config.get("tool_patterns") or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"data_roots.{alias}.tool_patterns: bad regex {pattern!r}: {exc}")
        connection_ref = root_config.get("conn")
        if connection_ref is not None and not (isinstance(connection_ref, str) and re.match(r"^(env|vault):[A-Za-z_][A-Za-z0-9_]*$", connection_ref)):
            errors.append(f"data_roots.{alias}.conn: must be env:NAME or vault:NAME (never a literal secret)")
    publish_channels = config.get("publish_channels")
    if publish_channels is None:
        publish_channels = {}
    if not isinstance(publish_channels, dict):
        errors.append("publish_channels must be a mapping of name -> {tool_patterns, paths}")
        publish_channels = {}
    for channel_name, channel_config in publish_channels.items():
        if not isinstance(channel_config, dict):
            errors.append(f"publish_channels.{channel_name}: must be a mapping")
            continue
        unknown_keys = set(channel_config) - {"tool_patterns", "paths"}
        if unknown_keys:
            errors.append(f"publish_channels.{channel_name}: unknown keys {sorted(unknown_keys)}")
        for key in ("tool_patterns", "paths"):
            values = channel_config.get(key) or []
            if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
                errors.append(f"publish_channels.{channel_name}.{key}: must be a list of non-empty strings")
        for pattern in channel_config.get("tool_patterns") or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"publish_channels.{channel_name}.tool_patterns: bad regex {pattern!r}: {exc}")
    approvers = config.get("approvers")
    if approvers is None:
        approvers = []
    if not isinstance(approvers, list):
        errors.append("approvers must be a list of {name} entries")
        approvers = []
    else:
        # An approver is a NAME, nothing more (owner order, 2026-11-25):
        # DDA records the user's chat yes, so there is no key, fingerprint, or
        # channel id to configure. Legacy key fields from older configs are
        # accepted and ignored rather than erroring, so existing workdirs
        # keep loading; nothing reads them any more.
        for index, approver in enumerate(approvers):
            if not isinstance(approver, dict):
                errors.append(f"approvers[{index}]: must be a mapping")
                continue
            approver_name = approver.get("name")
            if not isinstance(approver_name, str) or not re.match(r"^[A-Za-z0-9_.\- ]{1,64}$", approver_name.strip()):
                errors.append(f"approvers[{index}].name: must be a non-empty handle (letters, digits, _.- and spaces)")
    max_tokens = config.get("goldfish_max_tokens", 150000)
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
        errors.append("goldfish_max_tokens must be a positive integer")
    goldfish_models = config.get("goldfish_models", [])
    if goldfish_models is None:
        goldfish_models = []
    if not isinstance(goldfish_models, list) or not all(isinstance(m, str) and m for m in goldfish_models):
        errors.append("goldfish_models must be a list of non-empty model ids")
    else:
        config["goldfish_models"] = goldfish_models
    # Provider endpoint and key are USER-level settings:
    # `~/.hermes/dda/goldfish.yaml` chooses the https endpoint and holds the
    # key (the key variable is fixed to DDA_GOLDFISH_API_KEY). That path is
    # pinned to the account's real home, so DDA_HOME cannot move it.
    # config.yaml is model-writable, so these two keys are dropped here and
    # can never choose which secret leaves or where its header goes.
    config.pop("goldfish_api_key_env", None)
    config.pop("goldfish_base_url", None)
    if errors:
        raise DdaError("config.yaml invalid:\n  - " + "\n  - ".join(errors))
    config["data_roots"] = data_roots
    config["publish_channels"] = publish_channels
    config["approvers"] = approvers
    return config


def read_text_lf(path: Path) -> str:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read().replace("\r\n", "\n").replace("\r", "\n")


def read_text_raw(path: Path) -> str:
    """Read text with line endings exactly as stored (no newline translation)."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()
