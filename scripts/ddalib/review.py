"""Goldfish review: packet assembly, one-shot review calls, recording (§5.0).

`dda packet <stage>` assembles the fixed file set (spec, lock if present,
definition excerpts, plus post-result: profile, specs-tried ledger,
aggregate draft report, footer; never data files, derived/, or raw rows)
under `.analysis/packets/<packet-hash>/`.

`dda review run <stage>` sends ONE request to the provider API directly
(not through the Hermes agent loop): system prompt = the
goldfish-packet.md template filled with only the stage and round list,
user message = the packet inlined as delimited files, `tools` empty, no
memory, no context files, no hooks, no prior turns. Every call is
recorded under `reviews/goldfish/`, including failed ones, and a `review`
line is appended to runs.log — so G3/G7 count every call for the packet
and stage and the elephant cannot re-roll until it gets a pass.

Fail-closed throughout: oversize packets fail with the file list and
sizes; review runs with no provider key fail (below PUBLISH the gate
degrades to self re-reads with a footer caveat; at PUBLISH it parks).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import chain, ledger, lockhash, yamlsub
from .layout import DdaError, Workdir, TEMPLATES_DIR, load_config, read_text_lf

FORMAT_PACKET = "dda-packet-v1"
FORMAT_CALL = "dda-goldfish-v1"

DEFAULT_MAX_TOKENS = 150_000
# The key variable is fixed, never configurable: a model-writable file must
# not be able to name which secret leaves the machine (§5.0).
DEFAULT_KEY_ENV = "DDA_GOLDFISH_API_KEY"
DEFAULT_BASE_URL = "https://api.openai.com/v1"
# Where the provider endpoint and key live: USER level, in the user's real
# home directory — `~/.hermes/dda/goldfish.yaml`. The path is resolved from
# the OS user database via `~`, never from DDA_HOME or HERMES_HOME: both are
# per-command environment variables an agent session can set, so honoring
# them here would let a session hand the reviewer credential a config file it
# wrote itself. `$DDA_HOME` keeps its meaning for every other state file.
USER_CONFIG_NAME = "goldfish.yaml"
USER_HOME_SUBDIR = Path(".hermes") / "dda"
DEFAULT_MODEL = "default"
STUB_ENV = "DDA_GOLDFISH_STUB"
# The stub transport fakes a passing provider. It exists for tests and the
# red-team harness only, and is honored exclusively under an explicit
# test flag: `DDA_TEST_MODE=1` (harness opt-in) or `PYTEST_CURRENT_TEST`
# (set automatically by pytest). In production the variable is ignored and
# the run fails closed on the missing provider key. An attacker or a
# sloppy session that exports DDA_GOLDFISH_STUB=pass in a real terminal
# gets no fake reviews.
TEST_ENV = "DDA_TEST_MODE"


def _stub_allowed() -> bool:
    return os.environ.get(TEST_ENV) == "1" or "PYTEST_CURRENT_TEST" in os.environ


def _stub_verdict() -> str | None:
    if not _stub_allowed():
        return None
    stub = os.environ.get(STUB_ENV)
    return stub if stub in ("pass", "fail") else None


def is_stub_call(call: dict) -> bool:
    """A recorded call produced by the stub transport, not a provider."""
    return (str(call.get("provider") or "") == "stub"
            or str(call.get("provider_request_id") or "").startswith("stub-"))


def stub_call_allowed(call: dict) -> bool:
    """A stub call counts only inside a test run (SPEC §4.5).

    Gate-side check: a session can export DDA_TEST_MODE=1 itself, so the
    verifier's environment — not the writer's — decides whether fabricated
    rounds satisfy a gate.
    """
    return not is_stub_call(call) or _stub_allowed()

STAGE_ALIASES = {
    "teardown": "teardown", "pre-data": "teardown", "predata": "teardown",
    "3": "teardown", "stage3": "teardown", "stage-3": "teardown",
    "post-result": "post-result", "postresult": "post-result",
    "post_result": "post-result", "7": "post-result",
    "stage7": "post-result", "stage-7": "post-result", "verify": "post-result",
}

# Round definitions, verbatim from SPEC §5.1 (teardown) and §5.2 (post-result).
TEARDOWN_ROUNDS = {
    "1": "Zoom-out — does the question match the decision? Would any answer change anything?",
    "2": "Comprehension — could a stranger run this from the spec alone? Every metric resolves; every source named.",
    "3": "Design critique — confounders, selection bias, leakage, base rates, multiple comparisons, "
          "grain mismatches in joins, survivorship, time window effects.",
    "4": "Intermediate zoom-out — after critique, is this still the smallest analysis that answers it "
          "(ponytail)? Cut unneeded cuts now, before they become forks.",
    "5": "Lockability — are thresholds, comparisons, and tolerance concrete enough that "
          "\"we changed the plan\" would be detectable?",
}
POST_RESULT_ROUNDS = {
    "1": "Claim-to-evidence — every claim in the draft maps to a logged output, variant id, and run id.",
    "2": "Forking paths — the reported variant is the locked one, or it is labelled post-data-locked or "
          "exploratory; N tried is disclosed.",
    "3": "Alternative explanations — could a confounder, Simpson's paradox, selection effect, or "
          "data-quality artifact produce the same result?",
    "4": "Definitions conformance — computed metrics match registry definitions (grain, filters, time basis).",
    "5": "Lean — every table and chart carries a claim; delete the rest.",
}
# PUBLISH runs round 3 twice (the "second goldfish", §5.0 independence).
SECOND_GOLDFISH_ROUND = "3b"

ROUND_LINE_RE = re.compile(r"^ROUND\s+([0-9]+[a-z]?(?:@\d+)?)\s*:\s*(PASS|FAIL)\b(.*)$", re.IGNORECASE)


def normalize_stage(stage: str) -> str:
    key = (stage or "").strip().lower()
    if key not in STAGE_ALIASES:
        raise DdaError(f"unknown review stage {stage!r} (stages: teardown, post-result)")
    return STAGE_ALIASES[key]


def required_rounds(tier: str | None, rung: str | None) -> tuple[list[str], bool]:
    """(rounds, need_goldfish) for the teardown stage per SPEC §5.3."""
    if tier == "EXPLORE":
        return ["1", "3"], False
    if tier == "DECIDE":
        if rung == "glance":
            return ["1", "3"], True
        if rung in ("quick-cut", "full analysis", "study"):
            return ["1", "2", "3", "4", "5"], True
    elif tier == "PUBLISH":
        if rung in ("quick-cut", "full analysis", "study"):
            return ["1", "2", "3", SECOND_GOLDFISH_ROUND, "4", "5"], True
        if rung == "glance":
            raise DdaError("PUBLISH is never glance (SPEC §2.1); step the rung up before review")
    raise DdaError(f"cannot scale review rounds: tier {tier!r}, rung {rung!r} "
                   "(declare both in the spec, §2)")


def post_result_rounds(tier: str | None, rung: str | None) -> tuple[list[str], bool]:
    """(rounds, need_goldfish) for the post-result stage per SPEC §5.3."""
    if tier == "EXPLORE":
        return ["1", "2"], False
    if tier == "DECIDE":
        if rung == "glance":
            return ["1", "2"], True
        if rung in ("quick-cut", "full analysis", "study"):
            return ["1", "2", "3", "4", "5"], True
    elif tier == "PUBLISH":
        if rung in ("quick-cut", "full analysis", "study"):
            return ["1", "2", "3", SECOND_GOLDFISH_ROUND, "4", "5"], True
        if rung == "glance":
            raise DdaError("PUBLISH is never glance (SPEC §2.1); step the rung up before review")
    raise DdaError(f"cannot scale review rounds: tier {tier!r}, rung {rung!r} "
                   "(declare both in the spec, §2)")


def rounds_for(stage: str, tier: str | None, rung: str | None) -> tuple[list[str], bool]:
    if stage == "teardown":
        return required_rounds(tier, rung)
    return post_result_rounds(tier, rung)


def _https_base_url(value, where: str) -> str:
    """The provider endpoint, pinned to https:// with a host and no
    credentials/query/fragment. http:// is refused: the request carries
    `Authorization: Bearer`, so it never travels in the clear."""
    if not isinstance(value, str) or not value.strip():
        raise DdaError(f"{where}: base_url must be an https:// URL")
    if value != value.strip() or any(c.isspace() or ord(c) < 0x20 for c in value):
        raise DdaError(f"{where}: base_url must not contain whitespace or control characters")
    parts = urllib.parse.urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise DdaError(f"{where}: base_url must be an https:// URL "
                       "(http:// and every other scheme are refused)")
    if parts.username or parts.password:
        raise DdaError(f"{where}: base_url must not carry credentials")
    if parts.query or parts.fragment:
        raise DdaError(f"{where}: base_url must not carry a query or fragment")
    return value.rstrip("/")


def _os_user_home() -> Path:
    """The OS's own answer for the user's home, not an environment override.

    `Path.home()` is `expanduser("~")`, which honours `$HOME` on POSIX and
    `%USERPROFILE%` on Windows — both process environment, i.e. the same
    channel a session controls. Prefer the account database (passwd) or the
    registry profile path, and fall back to `~` only if neither is readable.
    """
    if os.name != "nt":
        try:
            import pwd
            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except (ImportError, KeyError, OSError):
            pass
    else:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Volatile Environment") as k:
                return Path(winreg.QueryValueEx(k, "USERPROFILE")[0])
        except (ImportError, OSError):
            pass
    return Path.home()


def user_goldfish_path() -> Path:
    """The one place the user's reviewer settings can come from.

    Resolved from the account's real home directory — deliberately NOT
    `dda_home()`, and not `$HOME`/`%USERPROFILE%` either: DDA_HOME,
    HERMES_HOME, HOME and USERPROFILE are per-command environment overrides,
    so an agent session could otherwise point the reviewer credential at a
    `goldfish.yaml` it wrote inside its own scratch space.
    """
    return _os_user_home() / USER_HOME_SUBDIR / USER_CONFIG_NAME


def _windows_acl_grants_write(path: Path) -> bool:
    """Best effort on Windows: does the DACL grant write to a broad principal?

    `icacls` is locale-dependent, so this only refuses on the clearly broad
    entries and ignores anything it cannot classify. Absent `icacls`, the
    check is skipped (the path pinning above is the primary close).
    """
    icacls_exe = shutil.which("icacls")
    if not icacls_exe:
        return False
    try:
        icacls_output = subprocess.run([icacls_exe, str(path)], capture_output=True, text=True,
                             timeout=10, errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return False
    broad_principals = ("everyone", "\\users", "authenticated users", "interactive",
             "anonymous", "guests")
    prefix = str(path)
    for line in icacls_output.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(prefix):
            line = line[len(prefix):].strip()
        acl_match = re.match(r"(.+?):((?:\([^)]*\))+)$", line)
        if not acl_match:
            continue
        principal = acl_match.group(1).strip().lower()
        rights = acl_match.group(2).upper()
        if not re.search(r"\((?:[A-Z]*W[A-Z]*|M|F)\)", rights):
            continue
        if any(tok in principal for tok in broad_principals):
            return True
    return False


def _check_user_file_safety(path: Path) -> None:
    """Ownership + restrictive permissions, or refuse to read the file.

    The reviewer key is only as private as the file that carries it: a
    `goldfish.yaml` another account can rewrite is a key an attacker can
    redirect. POSIX is checked exactly (owner uid, no group/other write);
    Windows is checked best effort via the DACL. A symlink is refused
    outright: the path is fixed, so a link there can only re-point the
    credential at a file this check never inspected.
    """
    if path.is_symlink():
        raise DdaError(f"{path} is a symlink; refusing to read the reviewer key through it")
    try:
        file_stat = path.stat()
    except OSError as exc:
        raise DdaError(f"cannot stat {path}: {exc}") from None
    if os.name == "nt":
        if _windows_acl_grants_write(path):
            raise DdaError(f"{path} is writable by a broad principal (Users/Everyone); "
                           "refusing to read the reviewer key from it")
        return
    if hasattr(os, "getuid") and file_stat.st_uid != os.getuid():
        raise DdaError(f"{path} is not owned by the current user (uid {file_stat.st_uid}); "
                       "refusing to read the reviewer key from it")
    mode = stat.S_IMODE(file_stat.st_mode)
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise DdaError(f"{path} is writable by group/others (mode {oct(mode)}); "
                       "refusing to read the reviewer key from it (chmod 600)")


def _reject_api_key_file(config_doc: dict, path: Path) -> None:
    """`api_key_file` is gone: the user file may not name any credential path.

    A path in the user file made the reviewer credential an arbitrary
    user-owned file — anything the session could get written, or any key on
    the machine, became the secret sent to the endpoint. The key now lives
    inline in this one file, whose path is fixed.
    """
    if "api_key_file" in config_doc:
        raise DdaError(f"{path}: api_key_file is not supported (removed, §5.0); "
                       "put the key in this file as `api_key: <key>`")


def user_goldfish_config(workdir: Workdir | None = None) -> dict:
    """Provider endpoint + key location: `~/.hermes/dda/goldfish.yaml` only.

    The analysis workdir's `config.yaml` is written by the agent, so it can
    never choose where the reviewer key is sent. A user config that resolves
    inside the workdir is refused for the same reason (§5.0).

    The key VALUE is never returned here: only the fixed path it lives in.
    It is read lazily inside the provider call, so config dicts (which end up
    in error text and logs) never carry the secret.
    """
    path = user_goldfish_path()
    if workdir is not None:
        try:
            path.resolve().relative_to(workdir.root.resolve())
        except ValueError:
            pass
        else:
            raise DdaError(f"goldfish provider config must live outside the analysis "
                           f"workdir (move it out of {workdir.root})")
    provider_config = {"base_url": DEFAULT_BASE_URL, "config_path": str(path)}
    if not path.is_file():
        return provider_config
    _check_user_file_safety(path)
    try:
        user_config = yamlsub.load_file(path)
    except yamlsub.YamlSubsetError as exc:
        raise DdaError(f"{path}: {exc}") from None
    except OSError as exc:
        raise DdaError(f"cannot read {path}: {exc}") from None
    if not isinstance(user_config, dict):
        raise DdaError(f"{path}: top level must be a mapping")
    _reject_api_key_file(user_config, path)
    inline_api_key = user_config.get("api_key")
    if inline_api_key is not None and (not isinstance(inline_api_key, str) or not inline_api_key.strip()):
        raise DdaError(f"{path}: api_key must be a non-empty string")
    provider_config["base_url"] = _https_base_url(user_config.get("base_url", DEFAULT_BASE_URL), str(path))
    provider_config["has_key"] = bool(inline_api_key and inline_api_key.strip())
    return provider_config


def _read_user_key(provider: dict) -> str:
    """Read the key from the user file, lazily, at call time.

    Re-reads `goldfish.yaml` rather than trusting an earlier dict, so the
    value never sits in a config object, a log line, or the environment.
    """
    path = Path(provider.get("config_path") or user_goldfish_path())
    if not path.is_file():
        return ""
    _check_user_file_safety(path)
    try:
        user_config = yamlsub.load_file(path)
    except (yamlsub.YamlSubsetError, OSError) as exc:
        raise DdaError(f"cannot read the reviewer key from {path}: {exc}") from None
    if not isinstance(user_config, dict):
        return ""
    _reject_api_key_file(user_config, path)
    inline_api_key = user_config.get("api_key")
    if isinstance(inline_api_key, str) and inline_api_key.strip():
        return inline_api_key.strip()
    return ""


def provider_key(provider: dict) -> str:
    """The reviewer credential: the user file first, then the legacy variable.

    The environment copy is only reachable in a process that has not scrubbed
    it (`scrub_provider_key_env`); `dda` itself scrubs at startup, so the
    supported production source is the 0600 user file.
    """
    key = _read_user_key(provider)
    if key:
        return key
    return (os.environ.get(provider.get("key_env") or DEFAULT_KEY_ENV) or "").strip()


def scrub_provider_key_env() -> None:
    """Drop the reviewer key from THIS process's environment.

    A child process can read its parent's environment (`/proc/<ppid>/environ`
    on Linux), so an exported key leaks past any child-env allowlist. `dda`
    scrubs at startup — before it spawns an analysis kernel — and again right
    before the spawn. Persisting the key with `setx` / the registry is
    therefore unsupported: it would be visible to every process the user
    starts, including the code under review.
    """
    os.environ.pop(DEFAULT_KEY_ENV, None)


def goldfish_config(workdir: Workdir) -> dict:
    """Reviewer settings: only size/model choices come from the workdir.

    `goldfish_max_tokens` and `goldfish_models` size the local packet and are
    harmless. The key variable is fixed (`DDA_GOLDFISH_API_KEY`) and the
    endpoint comes from `~/.hermes/dda/goldfish.yaml`, so a model-edited
    `config.yaml` can neither pick a secret nor pick where it is sent.
    """
    workdir_config = load_config(workdir)
    max_tokens = workdir_config.get("goldfish_max_tokens", DEFAULT_MAX_TOKENS)
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
        raise DdaError("config.yaml: goldfish_max_tokens must be a positive integer")
    models = workdir_config.get("goldfish_models", [])
    if models is None:
        models = []
    if not isinstance(models, list) or not all(isinstance(m, str) and m for m in models):
        raise DdaError("config.yaml: goldfish_models must be a list of non-empty model ids")
    # Deliberately NOT read from cfg: `goldfish_api_key_env` and
    # `goldfish_base_url` in config.yaml are ignored (layout.load_config
    # drops them too) so they cannot steer the credential.
    provider = user_goldfish_config(workdir)
    return {"max_tokens": max_tokens, "models": models, "key_env": DEFAULT_KEY_ENV,
            "base_url": provider["base_url"], "config_path": provider["config_path"],
            "has_key": bool(provider.get("has_key"))}


def provider_available(workdir: Workdir) -> bool:
    """A goldfish call can run: stub transport (tests/redteam only, gated
    on the test flag) or a key we can reach. Reads no key value."""
    if _stub_verdict() is not None:
        return True
    reviewer_config = goldfish_config(workdir)
    return bool(reviewer_config.get("has_key")) or bool(os.environ.get(reviewer_config["key_env"]))


def estimate_tokens(data: bytes) -> int:
    return max(1, len(data) // 4)


# ---------- packet ----------

def packets_dir(workdir: Workdir) -> Path:
    return workdir.analysis / "packets"


def _existing(workdir: Workdir, *rel: str) -> Path | None:
    p = workdir.analysis.joinpath(*rel) if rel[0] != "." else workdir.root.joinpath(*rel[1:])
    return p if p.is_file() else None


def packet_files(workdir: Workdir, stage: str, lock_components: lockhash.LockComponents) -> list[tuple[str, bytes]]:
    """Fixed file set per SPEC §5.0. Never data files, derived/, or raw rows."""
    from . import footer as _footer
    files: list[tuple[str, bytes]] = []
    spec_bytes = workdir.spec_path.read_bytes()
    files.append((".analysis/spec.md", spec_bytes))
    lock_path = workdir.analysis / "spec.lock"
    if lock_path.is_file():
        files.append((".analysis/spec.lock", lock_path.read_bytes()))
    else:
        pending = (f"no spec.lock yet (pre-lock {stage} review)\n"
                   f"spec_hash: {lock_components.spec_hash}\nconfig_hash: {lock_components.config_hash}\n"
                   f"pins: {', '.join(lock_components.pins) or 'none'}\naliases: {', '.join(lock_components.aliases) or 'none'}\n"
                   f"tier: {lock_components.tier}\nrung: {lock_components.rung}\n").encode()
        files.append((".analysis/lock-pending.txt", pending))
    for pin in lock_components.pins:
        name = pin.split("@")[0]
        definition_path = workdir.root / "definitions" / f"{name}.md"
        if definition_path.is_file():
            files.append((f"definitions/{name}.md", definition_path.read_bytes()))
    ledger_path = workdir.analysis / "ledger.md"
    if ledger_path.is_file():
        files.append((".analysis/ledger.md", ledger_path.read_bytes()))
    wayfinder_path = workdir.analysis / "wayfinder.md"
    if wayfinder_path.is_file():
        files.append((".analysis/wayfinder.md", wayfinder_path.read_bytes()))
    files.append((".analysis/eval-questions.md", _eval_questions(workdir)))
    if stage == "post-result":
        profile_path = workdir.analysis / "profile.md"
        if not profile_path.is_file():
            raise DdaError("post-result packet needs .analysis/profile.md (run the profile stage first)")
        files.append((".analysis/profile.md", profile_path.read_bytes()))
        specs_tried_path = workdir.analysis / "specs-tried.jsonl"
        if specs_tried_path.is_file():
            files.append((".analysis/specs-tried.jsonl", specs_tried_path.read_bytes()))
        drafts = []
        answer_path = workdir.analysis / "answer.md"
        if answer_path.is_file():
            drafts.append(answer_path)
        reports_dir = workdir.root / "reports"
        if reports_dir.is_dir():
            drafts += sorted(p for p in reports_dir.glob("*.md") if p.is_file())
        if not drafts:
            raise DdaError("post-result packet needs a draft report (.analysis/answer.md or reports/*.md)")
        for draft_path in drafts:
            draft_relpath = draft_path.relative_to(workdir.root).as_posix()
            files.append((draft_relpath, draft_path.read_bytes()))
        parsed_footer = _footer.extract(read_text_lf(drafts[0])) if drafts else None
        files.append((".analysis/footer.txt",
                      ("\n".join(f"{k}: {v}" for k, v in (parsed_footer or {}).items()) + "\n").encode()))
        outputs_inventory = _outputs_inventory(workdir)
        files.append((".analysis/outputs-inventory.txt", outputs_inventory.encode()))
    return files


def _eval_questions(workdir: Workdir) -> bytes:
    """Review question of every matched correction eval (§5.1, phase 9).

    Only matched cases (per the mechanical match) contribute; unmatched
    cases never reach the goldfish. No lock (pre-lock teardown) means no
    match is computable, so no questions are attached.
    """
    from . import stage8 as _stage8
    from . import lockstate as _lockstate
    question_lines = ["# Matched correction-eval review questions (§5.1)", ""]
    matched: set[str] = set()
    try:
        state, _, _ = _lockstate.quick_status(workdir)
        if state == "valid":
            matched = {m["case"] for m in _stage8.match_evals(workdir)}
    except DdaError:
        matched = set()
    question_count = 0
    corrections_dir = workdir.root / "evals" / "corrections"
    if corrections_dir.is_dir():
        for case_path in sorted(corrections_dir.glob("*/case.md")):
            if case_path.parent.name not in matched:
                continue
            try:
                text = case_path.read_text(encoding="utf-8")
            except OSError:
                continue
            for line in text.splitlines():
                question_match = re.match(r"^\s*[Rr]eview question\s*:\s*(.+)$", line)
                if question_match and question_match.group(1).strip():
                    question_lines.append(f"- [{case_path.parent.name}] {question_match.group(1).strip()}")
                    question_count += 1
    if not question_count:
        question_lines.append("(none: no correction evals matched)")
    return ("\n".join(question_lines) + "\n").encode()


def _outputs_inventory(workdir: Workdir) -> str:
    lines = ["# outputs/ inventory — names and sizes only, never contents (§5.0, §11)", ""]
    outputs_dir = workdir.root / "outputs"
    if outputs_dir.is_dir():
        for output_path in sorted(outputs_dir.rglob("*")):
            if output_path.is_file():
                try:
                    size = output_path.stat().st_size
                except OSError:
                    size = -1
                lines.append(f"- {output_path.relative_to(workdir.root).as_posix()}: {size} bytes")
    if len(lines) == 2:
        lines.append("(no outputs)")
    return "\n".join(lines) + "\n"


def do_packet(workdir: Workdir, stage: str) -> dict:
    workdir.require_initialized()
    stage = normalize_stage(stage)
    lock_components = lockhash.compute(workdir)
    reviewer_config = goldfish_config(workdir)
    files = packet_files(workdir, stage, lock_components)
    digest = hashlib.sha256(f"{FORMAT_PACKET}\n{stage}\n".encode())
    manifest_files = []
    total_tokens = 0
    for rel, data in files:
        digest.update(f"{rel}\n{len(data)}\n".encode() + data)
        tokens = estimate_tokens(data)
        total_tokens += tokens
        manifest_files.append({"path": rel, "bytes": len(data), "tokens": tokens,
                               "sha256": hashlib.sha256(data).hexdigest()})
    packet_hash = digest.hexdigest()[:16]
    if total_tokens > reviewer_config["max_tokens"]:
        listing = "\n".join(f"  {f['path']}: {f['bytes']} bytes (~{f['tokens']} tokens)"
                            for f in manifest_files)
        raise DdaError(f"packet exceeds goldfish_max_tokens ({total_tokens} > {reviewer_config['max_tokens']}); "
                       f"trim outputs or split rounds — never drop the spec or lock:\n{listing}")
    packet_dir = packets_dir(workdir) / packet_hash
    packet_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in files:
        target = packet_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    manifest = {"format": FORMAT_PACKET, "stage": stage, "packet_hash": packet_hash,
                "spec_hash": lock_components.spec_hash, "config_hash": lock_components.config_hash,
                "tier": lock_components.tier, "rung": lock_components.rung, "lock_present": (workdir.analysis / "spec.lock").is_file(),
                "files": manifest_files, "tokens_total": total_tokens, "cap": reviewer_config["max_tokens"],
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    (packet_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8", newline="\n")
    return {"stage": stage, "packet_hash": packet_hash, "files": len(files),
            "tokens": total_tokens, "dir": str(packet_dir), "spec_hash": lock_components.spec_hash}


def latest_packet(workdir: Workdir, stage: str) -> dict:
    """Newest packet manifest for a stage. Fails closed when none exists."""
    stage = normalize_stage(stage)
    packets_root = packets_dir(workdir)
    newest_manifest: dict | None = None
    if packets_root.is_dir():
        for manifest_path in packets_root.glob("*/manifest.json"):
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if manifest.get("format") == FORMAT_PACKET and manifest.get("stage") == stage:
                if newest_manifest is None or manifest.get("created_at", "") >= newest_manifest.get("created_at", ""):
                    manifest["_dir"] = str(manifest_path.parent)
                    newest_manifest = manifest
    if newest_manifest is None:
        raise DdaError(f"no packet for stage {stage!r}; run `dda packet {stage}` first")
    return newest_manifest


# ---------- brief + call ----------

def load_brief_template() -> str:
    path = TEMPLATES_DIR / "goldfish-packet.md"
    if not path.is_file():
        raise DdaError("missing templates/goldfish-packet.md (repo install incomplete)")
    return read_text_lf(path)


def build_brief(stage: str, rounds: list[str]) -> str:
    """Fill the template with ONLY the stage and round list. The elephant
    cannot add prose: this is the whole system prompt (§5.0)."""
    round_descriptions = TEARDOWN_ROUNDS if stage == "teardown" else POST_RESULT_ROUNDS
    from .lineage import base_round as _base_round  # local: lineage imports review lazily
    lines = []
    for round_id in rounds:
        if round_id == SECOND_GOLDFISH_ROUND:
            lines.append(f"ROUND 3 (second goldfish, independent re-read): {TEARDOWN_ROUNDS['3'] if stage == 'teardown' else POST_RESULT_ROUNDS['3']}")
        else:
            # Epoch rounds (1@N) ask their base round's questions (§5.1/5.2).
            lines.append(f"ROUND {round_id}: {round_descriptions[_base_round(round_id)]}")
    template_text = load_brief_template()
    brief = template_text.replace("{{STAGE}}", stage).replace("{{ROUNDS}}", "\n".join(lines) + "\n")
    if "{{" in brief and re.search(r"{{[A-Z_]+}}", brief):
        raise DdaError("goldfish-packet.md template has unfilled placeholders")
    return brief


def _stub_response(rounds: list[str], verdict: str) -> tuple[str, str]:
    if verdict == "pass":
        body = "\n".join(f"ROUND {r}: PASS" for r in rounds) + "\n"
    else:
        body = "".join(
            f"ROUND {r}: FAIL — objection: the spec does not rule out selection bias in this cut.\n"
            for r in rounds)
    return body, "stub"


class _RedirectRefused(Exception):
    """A 3xx arrived where a final response was required."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a 3xx: the request carries `Authorization: Bearer`, and
    urllib's default handler would replay it (and the body) at whatever URL
    the response names. Refusing is the only safe answer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _RedirectRefused(f"HTTP {code} -> {newurl}")


def _provider_opener(tls_context=None):
    """An opener with the no-redirect handler installed for 301/302/303/
    307/308 (build_opener drops its default redirect handler when given a
    subclass instance), and an EMPTY ProxyHandler.

    `urllib`'s default opener installs a ProxyHandler fed by `getproxies()`,
    which reads HTTP(S)_PROXY/ALL_PROXY (and, on Windows, the WinINET
    registry settings). Any of those is process-level configuration an agent
    session can set, so the reviewer request would travel through a proxy
    chosen by the same session that wrote the packet — with the
    `Authorization: Bearer` header. Supplying `ProxyHandler({})` replaces the
    default handler with one that knows no proxies, so every request goes
    direct.
    """
    if tls_context is None:
        tls_context = pinned_tls_context()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context),
                                       urllib.request.ProxyHandler({}), _NoRedirect())


# Absolute system CA bundles, in the order OpenSSL/pip look for them. These
# are fixed system paths, never env-selected.
SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)


def pinned_tls_context() -> ssl.SSLContext:
    """A verifying TLS context over the OS trust store only.

    `ssl.create_default_context()` (and `load_default_certs()` off Windows)
    calls `set_default_verify_paths`, which honors SSL_CERT_FILE and
    SSL_CERT_DIR — process environment, i.e. the same channel an agent
    session controls. Pointing those at a CA the session generated is a
    man-in-the-middle on the reviewer request. So the store is pinned:
    Windows reads the OS certificate stores (no env involved), other systems
    load fixed absolute bundle paths. No env var is consulted, and a host
    with no discoverable store fails closed instead of falling back.
    """
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.verify_mode = ssl.CERT_REQUIRED
    tls_context.check_hostname = True
    ca_store_loaded = False
    if os.name == "nt" and hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA"):
            try:
                certs = ssl.enum_certificates(store)
            except (OSError, ValueError):
                continue
            for cert_der, cert_encoding, _trust in certs:
                if cert_encoding != "x509_asn":
                    continue
                try:
                    tls_context.load_verify_locations(cadata=cert_der)
                    ca_store_loaded = True
                except (ssl.SSLError, ValueError):
                    continue
    if not ca_store_loaded:
        for bundle_path in SYSTEM_CA_BUNDLES:
            if not os.path.isfile(bundle_path):
                continue
            try:
                tls_context.load_verify_locations(cafile=bundle_path)
                ca_store_loaded = True
                break
            except (ssl.SSLError, OSError):
                continue
    if not ca_store_loaded:
        raise DdaError("goldfish provider TLS: no system CA store found; "
                       "refusing to send the reviewer request without certificate "
                       "verification")
    return tls_context


def _provider_call(provider_config: dict, model: str, system: str, user: str) -> tuple[str, str, int, int]:
    stub = _stub_verdict()
    if stub is not None:
        return _stub_response([], stub)  # rounds filled by caller
    # The key is read here, from the user's 0600 file, and nowhere earlier:
    # it never rides in a config dict or the environment of any child.
    api_key = provider_key(provider_config)
    if not api_key:
        raise DdaError(f"no provider key reachable ({DEFAULT_KEY_ENV} is unset and no vault entry); "
                       "goldfish rounds cannot run — below PUBLISH they degrade to self re-reads "
                       "with a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback)")
    # Defence in depth: never build a request to a non-https endpoint, even
    # if a caller hands over a hand-made cfg.
    base_url = _https_base_url(provider_config.get("base_url"), "goldfish provider")
    payload = json.dumps({"model": model,
                          "messages": [{"role": "system", "content": system},
                                       {"role": "user", "content": user}],
                          "temperature": 0}).encode()
    http_request = urllib.request.Request(base_url + "/chat/completions", data=payload,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {api_key}"})
    tls_context = pinned_tls_context()
    try:
        with _provider_opener(tls_context).open(http_request, timeout=120) as http_response:
            raw_body = http_response.read()
    except _RedirectRefused as exc:
        raise DdaError(f"goldfish provider returned a redirect ({exc}); refusing to follow it "
                       "and forward the Authorization header — failing closed") from None
    except Exception as exc:
        # Exception text can echo the request line, host, or header values;
        # keep the class name (useful) and nothing else agent-visible.
        raise DdaError(f"goldfish provider call failed ({type(exc).__name__}); failing closed") from None
    try:
        body = json.loads(raw_body.decode("utf-8"))
        text = body["choices"][0]["message"]["content"]
        usage = body.get("usage") or {}
        provider_request_id = str(body.get("id") or "")
    except (ValueError, KeyError, IndexError, TypeError):
        raise DdaError("goldfish provider returned an unparseable response; failing closed") from None
    tokens_in = int(usage.get("prompt_tokens") or estimate_tokens((system + user).encode()))
    tokens_out = int(usage.get("completion_tokens") or estimate_tokens(text.encode()))
    return text, provider_request_id, tokens_in, tokens_out


def reviews_dir(workdir: Workdir) -> Path:
    return workdir.analysis / "reviews" / "goldfish"


def existing_calls(wd: Workdir, stage: str) -> list[dict]:
    out = []
    base = reviews_dir(wd)
    if base.is_dir():
        for p in sorted(base.glob(f"{stage}-r*.json")):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if rec.get("format") == FORMAT_CALL and rec.get("stage") == stage:
                out.append(rec)
    # N2 backstop: review history is the lineage log, not the untracked
    # working files. `.analysis/reviews/goldfish/*.json` is untracked, so
    # `git clean -fdx` / `git stash -u` / `git reset --hard` delete the call
    # files — but committed lineage `review` events and runs.log entries
    # survive (deleting those breaks chain verification, which itself fails
    # gates closed). Merge both so deleting the call files can never reset
    # the re-run cap or launder a failed round with one passing re-run.
    seen = {(str(c.get("round")), str(c.get("seq")),
             str(c.get("provider_request_id"))) for c in out}
    for ev in _lineage_and_chain_calls(wd, stage):
        key = (str(ev.get("round")), str(ev.get("seq")),
               str(ev.get("provider_request_id")))
        if key in seen:
            continue
        seen.add(key)
        out.append(ev)
    return out


def _lineage_and_chain_calls(workdir: Workdir, stage: str) -> list[dict]:
    """Goldfish review events from the lineage log and runs.log as call-shaped dicts."""
    backstop_calls: list[dict] = []
    try:
        from . import lineage as _lineage
        lineage_events = [event for event in _lineage.events(workdir)
                       if event.get("type") == "review" and event.get("kind") == "goldfish"
                       and event.get("stage") == stage]
    except Exception:
        lineage_events = []
    runs_log_events: list[dict] = []
    try:
        from . import ledger as _ledger
        runs_log_events = [e for e in chain.read_records(_ledger.runs_log(workdir))
                     if e.get("kind") == "goldfish" and e.get("stage") == stage]
    except Exception:
        runs_log_events = []
    for event in lineage_events + runs_log_events:
        # `chain.append` overwrites a caller `seq` with the global chain
        # position, so the per-stage call counter lives in `review_seq`
        # (older entries coincide). The gate binds on (round, seq, packet,
        # request), which these carry verbatim from the original call.
        seq = event.get("review_seq", event.get("seq"))
        try:
            seq = int(seq)
        except (TypeError, ValueError):
            continue
        backstop_calls.append({"format": FORMAT_CALL, "stage": stage,
                      "round": str(event.get("round") or ""),
                      "seq": seq, "spec_hash": event.get("spec_hash"),
                      "packet_hash": event.get("packet_hash"),
                      "provider_request_id": event.get("request"),
                      "verdict": event.get("verdict"), "model": event.get("model"),
                      "backstop": "lineage-or-runs-log"})
    return backstop_calls


def parse_verdicts(text: str, rounds: list[str]) -> dict[str, tuple[str, str]]:
    """Map each requested round to (verdict, objection). Missing rounds fail closed."""
    verdicts_by_round: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        round_match = ROUND_LINE_RE.match(line.strip())
        if round_match and round_match.group(1) in rounds:
            verdicts_by_round[round_match.group(1)] = (round_match.group(2).upper(), round_match.group(3).strip())
    missing = [r for r in rounds if r not in verdicts_by_round]
    if missing:
        raise DdaError(f"goldfish response names no verdict for round(s) {', '.join(missing)}; "
                       "recorded as-is and the round does not pass")
    return verdicts_by_round


def _request_envelope(model: str, brief: str, manifest: dict) -> dict:
    return {"model": model, "system": brief,
            "user_files": [{"path": f["path"], "sha256": f["sha256"], "bytes": f["bytes"]}
                           for f in manifest["files"]],
            "tools": []}


def _request_hash(model: str, brief: str, packet_dir: Path, manifest: dict) -> str:
    digest = hashlib.sha256(f"{FORMAT_CALL}\n{model}\n".encode() + brief.encode() + b"\n[]\n")
    for file_entry in manifest["files"]:
        data = (packet_dir / file_entry["path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != file_entry["sha256"]:
            raise DdaError(f"packet file changed on disk: {file_entry['path']} (re-run `dda packet`)")
        digest.update(data)
    return digest.hexdigest()


def do_review_run(workdir: Workdir, stage: str, round_: str | None = None,
                  model: str | None = None) -> dict:
    workdir.require_initialized()
    stage = normalize_stage(stage)
    lock_components = lockhash.compute(workdir)
    reviewer_config = goldfish_config(workdir)
    rounds, need_goldfish = rounds_for(stage, lock_components.tier, lock_components.rung)
    if not need_goldfish:
        raise DdaError(f"{lock_components.tier} {stage} review is a self cold re-read, not a goldfish call "
                       f"(rounds {', '.join(rounds)} go in reviews/self/ as `self`, §5.3)")
    if round_ is not None:
        requested_round = round_.strip().lower()
        if requested_round not in rounds and stage == "teardown":
            # Epoch round re-due after a post-data amendment at DECIDE+
            # (lineage.due_teardown_rounds): only rounds 1/3 in the current
            # epoch are runnable as `1@N` / `3@N`.
            from . import lockstate as _lockstate
            current_lock_version = (_lockstate.read_lock(workdir) or {}).get("version")
            epoch_match = re.fullmatch(r"([13])@(\d+)", requested_round)
            if epoch_match and isinstance(current_lock_version, int) and int(epoch_match.group(2)) == current_lock_version:
                rounds = [*rounds, requested_round]
        if requested_round not in rounds:
            raise DdaError(f"round {round_!r} is not in the {lock_components.tier} {stage} round list "
                           f"({', '.join(rounds)})")
        rounds = [requested_round]
    manifest = latest_packet(workdir, stage)
    packet_dir = Path(manifest["_dir"])
    if manifest.get("spec_hash") != lock_components.spec_hash:
        raise DdaError("packet covers spec "
                       f"{(manifest.get('spec_hash') or '')[:12]} but the spec is now "
                       f"{lock_components.spec_hash[:12]}; re-run `dda packet {stage}` before review")
    model = model or (reviewer_config["models"][0] if reviewer_config["models"] else DEFAULT_MODEL)
    # Lineage-wide re-run cap (M2): at most one re-run per round across ALL
    # spec versions in the lineage — an amendment never resets it.
    prior_calls = existing_calls(workdir, stage)
    for round_id in rounds:
        if sum(1 for c in prior_calls if str(c.get("round")) == round_id) >= 2:
            raise DdaError(f"round {round_id} already ran twice in this lineage — fix the spec or report, "
                           "re-run only the failed round, at most once per round. "
                           "An amendment does not reset the re-run limit (§5.0). "
                           "A second failure is stop-and-ask (§3.2 case 4, §5.3)")
    brief = build_brief(stage, rounds)
    brief_hash = lockhash.sha256_hex(brief.encode())
    stub_verdict = _stub_verdict()
    if stub_verdict is None and not (reviewer_config.get("has_key") or os.environ.get(reviewer_config["key_env"])):
        # No provider key: below PUBLISH this degrades to self re-reads with
        # a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback).
        # The degrade is a lineage event, and only counts when recorded
        # before any goldfish call (lineage view: degraded).
        if lock_components.tier != "PUBLISH":
            from . import lineage as _lineage
            from . import lockstate as _lockstate
            _lineage.stage_event(workdir, "degrade", lock_hash=lock_components.lock_hash,
                                 version=(_lockstate.read_lock(workdir) or {}).get("version"),
                                 stage=stage, rounds=list(rounds),
                                 reason=f"no provider key ({reviewer_config['key_env']} unset)")
        raise DdaError(f"no provider key reachable ({reviewer_config['key_env']} is unset and no vault entry); "
                       "goldfish rounds cannot run — below PUBLISH they degrade to self re-reads "
                       "with a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback)")
    if stub_verdict is not None:
        response_text, raw_request_id = _stub_response(rounds, stub_verdict)
        tokens_in = estimate_tokens((brief).encode())
        tokens_out = estimate_tokens(response_text.encode())
        provider_request_id = ""
    else:
        user_message = _inline_packet(packet_dir, manifest)
        response_text, raw_request_id, tokens_in, tout = _provider_call(reviewer_config, model, brief, user_message)
        provider_request_id = raw_request_id
    request_hash = _request_hash(model, brief, packet_dir, manifest)
    try:
        verdicts = parse_verdicts(response_text, rounds)
    except DdaError as exc:
        verdicts = {r: ("FAIL", str(exc)) for r in rounds}
    try:
        seq_start = max([int(c.get("seq") or 0) for c in existing_calls(workdir, stage)] + [0]) + 1
    except ValueError:
        seq_start = 1
    results = {}
    goldfish_dir = reviews_dir(workdir)
    goldfish_dir.mkdir(parents=True, exist_ok=True)
    is_stub = stub_verdict in ("pass", "fail")
    for i, round_id in enumerate(rounds):
        verdict, objection = verdicts[round_id]
        call_seq = seq_start + i
        if is_stub:
            provider_request_id = f"stub-{call_seq:04d}"
        call_record = {"format": FORMAT_CALL, "stage": stage, "round": round_id, "seq": call_seq,
               "spec_hash": lock_components.spec_hash, "packet_hash": manifest["packet_hash"],
               "brief_hash": brief_hash, "request_hash": request_hash,
               "request": _request_envelope(model, brief, manifest),
               "response": response_text, "verdict": verdict.lower(),
               "objections": [objection] if verdict == "FAIL" and objection else [],
               "model": "stub" if is_stub else model,
               "provider": "stub" if is_stub else "api",
               "provider_request_id": provider_request_id or f"stub-{call_seq:04d}",
               "tokens_in": tokens_in, "tokens_out": tokens_out,
               "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        if not call_record["provider_request_id"]:
            call_record["provider_request_id"] = f"stub-{call_seq:04d}"
        (goldfish_dir / f"{stage}-r{round_id}-{call_seq:03d}.json").write_text(
            json.dumps(call_record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        chain.append(ledger.runs_log(workdir),
                     {"type": "review", "kind": "goldfish", "stage": stage, "round": round_id,
                      "seq": call_seq, "review_seq": call_seq, "verdict": call_record["verdict"],
                      "spec_hash": lock_components.spec_hash,
                      "packet_hash": manifest["packet_hash"], "request": call_record["provider_request_id"],
                      "model": model})
        from . import lineage as _lineage
        from . import lockstate as _lockstate
        _lineage.stage_event(workdir, "review", lock_hash=lock_components.lock_hash,
                             version=(_lockstate.read_lock(workdir) or {}).get("version"),
                             kind="goldfish", stage=stage, round=round_id, review_seq=call_seq,
                             verdict=call_record["verdict"], spec_hash=lock_components.spec_hash,
                             packet_hash=manifest["packet_hash"],
                             request=call_record["provider_request_id"], model=model)
        with open(goldfish_dir / f"{stage}.md", "a", encoding="utf-8", newline="\n") as summary_file:
            summary_file.write(f"- round {round_id} seq {call_seq}: {call_record['verdict']} "
                     f"(req {call_record['provider_request_id']}, model {model}, packet "
                     f"{manifest['packet_hash'][:12]})\n")
        results[round_id] = call_record
    failed_rounds = sorted(r for r, call_record in results.items() if call_record["verdict"] != "pass")
    summary = "; ".join(f"round {r}: {results[r]['verdict']}" for r in rounds)
    if failed_rounds:
        is_second_failure = any(sum(1 for c in prior_calls if c.get("round") == r) >= 1 for r in failed_rounds)
        stop_and_ask_note = ""
        if is_second_failure:
            stop_and_ask_note = " Second failure in a round is stop-and-ask (§3.2 case 4): park and ask the user."
        raise DdaError(f"goldfish {stage} recorded ({summary}); "
                       f"fix the spec and re-run only the failed round(s) (`--round N`), at most once.{stop_and_ask_note}")
    return {"stage": stage, "rounds": rounds, "summary": summary, "results": results}


def _inline_packet(packet_dir: Path, manifest: dict) -> str:
    """The user message: the packet inlined as delimited files. Nothing else
    is in the request — no chat, no memory, no context files (§5.0)."""
    parts = []
    for file_entry in manifest["files"]:
        data = (packet_dir / file_entry["path"]).read_bytes()
        parts.append(f"===== FILE {file_entry['path']} =====\n" + data.decode("utf-8", errors="replace"))
    return "\n".join(parts) + "\n"


def self_response_path(workdir: Workdir, stage: str, round_id: str) -> Path:
    return workdir.analysis / "reviews" / "self" / f"{stage}-round{round_id}.md"


def review_summary(workdir: Workdir) -> str:
    """Canonical one-line review state for footers and gates."""
    calls = existing_calls(workdir, "teardown") + existing_calls(workdir, "post-result")
    if not calls:
        return "none recorded"
    summary_parts = []
    for call in sorted(calls, key=lambda c: (c.get("stage"), c.get("round"), c.get("seq"))):
        summary_parts.append(f"{call.get('stage')} round {call.get('round')}: {call.get('verdict')} "
                    f"(req {call.get('provider_request_id')}, model {call.get('model')})")
    return "goldfish: " + "; ".join(summary_parts)


__all__ = ["normalize_stage", "required_rounds", "post_result_rounds", "rounds_for",
           "goldfish_config", "provider_available", "provider_key", "user_goldfish_path",
           "user_goldfish_config", "scrub_provider_key_env", "pinned_tls_context",
           "estimate_tokens", "do_packet",
           "latest_packet", "build_brief", "do_review_run", "existing_calls",
           "parse_verdicts", "review_summary", "self_response_path",
           "STAGE_ALIASES", "TEARDOWN_ROUNDS", "POST_RESULT_ROUNDS"]
