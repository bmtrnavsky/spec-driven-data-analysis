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


def _user_path(raw: str) -> Path:
    """Expand a leading `~` against the account's real home, never the environment.

    `Path.expanduser()` honours `$HOME`/`%USERPROFILE%`, the same per-command
    override channel `user_goldfish_path()` refuses; a `goldfish.yaml` path is
    only as trustworthy as the resolution that produced it. Only a bare `~`
    (the current account) is supported — `~other` would reach another user's
    home, which this credential path has no reason to do.
    """
    if raw == "~" or raw.startswith(("~/", "~\\")):
        rest = raw[1:].lstrip("/\\")
        return _os_user_home() / rest if rest else _os_user_home()
    if raw.startswith("~"):
        raise DdaError("api_key_file: only '~/' is supported, not another user's home")
    return Path(raw)


def _windows_acl_grants_write(path: Path) -> bool:
    """Best effort on Windows: does the DACL grant write to a broad principal?

    `icacls` is locale-dependent, so this only refuses on the clearly broad
    entries and ignores anything it cannot classify. Absent `icacls`, the
    check is skipped (the path pinning above is the primary close).
    """
    exe = shutil.which("icacls")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, str(path)], capture_output=True, text=True,
                             timeout=10, errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return False
    broad = ("everyone", "\\users", "authenticated users", "interactive",
             "anonymous", "guests")
    prefix = str(path)
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(prefix):
            line = line[len(prefix):].strip()
        m = re.match(r"(.+?):((?:\([^)]*\))+)$", line)
        if not m:
            continue
        principal = m.group(1).strip().lower()
        rights = m.group(2).upper()
        if not re.search(r"\((?:[A-Z]*W[A-Z]*|M|F)\)", rights):
            continue
        if any(tok in principal for tok in broad):
            return True
    return False


def _check_user_file_safety(path: Path) -> None:
    """Ownership + restrictive permissions, or refuse to read the file.

    The reviewer key is only as private as the file that carries it: a
    `goldfish.yaml` another account can rewrite is a key an attacker can
    redirect. POSIX is checked exactly (owner uid, no group/other write);
    Windows is checked best effort via the DACL.
    """
    try:
        st = path.stat()
    except OSError as exc:
        raise DdaError(f"cannot stat {path}: {exc}") from None
    if os.name == "nt":
        if _windows_acl_grants_write(path):
            raise DdaError(f"{path} is writable by a broad principal (Users/Everyone); "
                           "refusing to read the reviewer key from it")
        return
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise DdaError(f"{path} is not owned by the current user (uid {st.st_uid}); "
                       "refusing to read the reviewer key from it")
    mode = stat.S_IMODE(st.st_mode)
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise DdaError(f"{path} is writable by group/others (mode {oct(mode)}); "
                       "refusing to read the reviewer key from it (chmod 600)")


def user_goldfish_config(wd: Workdir | None = None) -> dict:
    """Provider endpoint + key location: `~/.hermes/dda/goldfish.yaml` only.

    The analysis workdir's `config.yaml` is written by the agent, so it can
    never choose where the reviewer key is sent. A user config that resolves
    inside the workdir is refused for the same reason (§5.0).

    The key VALUE is never returned here: only the path it lives in. It is
    read lazily inside the provider call, so config dicts (which end up in
    error text and logs) never carry the secret.
    """
    path = user_goldfish_path()
    if wd is not None:
        try:
            path.resolve().relative_to(wd.root.resolve())
        except ValueError:
            pass
        else:
            raise DdaError(f"goldfish provider config must live outside the analysis "
                           f"workdir (move it out of {wd.root})")
    out = {"base_url": DEFAULT_BASE_URL, "config_path": str(path), "key_file": ""}
    if not path.is_file():
        return out
    _check_user_file_safety(path)
    try:
        cfg = yamlsub.load_file(path)
    except yamlsub.YamlSubsetError as exc:
        raise DdaError(f"{path}: {exc}") from None
    except OSError as exc:
        raise DdaError(f"cannot read {path}: {exc}") from None
    if not isinstance(cfg, dict):
        raise DdaError(f"{path}: top level must be a mapping")
    inline = cfg.get("api_key")
    if inline is not None and (not isinstance(inline, str) or not inline.strip()):
        raise DdaError(f"{path}: api_key must be a non-empty string")
    key_file = cfg.get("api_key_file")
    if key_file is not None:
        if not isinstance(key_file, str) or not key_file.strip():
            raise DdaError(f"{path}: api_key_file must be a non-empty path")
        kp = _user_path(key_file)
        if not kp.is_absolute():
            raise DdaError(f"{path}: api_key_file must be an absolute path (or start with ~)")
        if wd is not None:
            try:
                kp.resolve().relative_to(wd.root.resolve())
            except ValueError:
                pass
            else:
                raise DdaError(f"{path}: api_key_file must live outside the analysis workdir")
        if kp.is_file():
            _check_user_file_safety(kp)
        out["key_file"] = str(kp)
    out["base_url"] = _https_base_url(cfg.get("base_url", DEFAULT_BASE_URL), str(path))
    out["has_key"] = bool((inline and inline.strip()) or (out["key_file"] and Path(out["key_file"]).is_file()))
    return out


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
        doc = yamlsub.load_file(path)
    except (yamlsub.YamlSubsetError, OSError) as exc:
        raise DdaError(f"cannot read the reviewer key from {path}: {exc}") from None
    if not isinstance(doc, dict):
        return ""
    inline = doc.get("api_key")
    if isinstance(inline, str) and inline.strip():
        return inline.strip()
    key_file = doc.get("api_key_file")
    if isinstance(key_file, str) and key_file.strip():
        kp = _user_path(key_file)
        _check_user_file_safety(kp)
        try:
            return kp.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise DdaError(f"cannot read the reviewer key file {kp}: {exc}") from None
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


def goldfish_config(wd: Workdir) -> dict:
    """Reviewer settings: only size/model choices come from the workdir.

    `goldfish_max_tokens` and `goldfish_models` size the local packet and are
    harmless. The key variable is fixed (`DDA_GOLDFISH_API_KEY`) and the
    endpoint comes from `~/.hermes/dda/goldfish.yaml`, so a model-edited
    `config.yaml` can neither pick a secret nor pick where it is sent.
    """
    cfg = load_config(wd)
    cap = cfg.get("goldfish_max_tokens", DEFAULT_MAX_TOKENS)
    if isinstance(cap, bool) or not isinstance(cap, int) or cap <= 0:
        raise DdaError("config.yaml: goldfish_max_tokens must be a positive integer")
    models = cfg.get("goldfish_models", [])
    if models is None:
        models = []
    if not isinstance(models, list) or not all(isinstance(m, str) and m for m in models):
        raise DdaError("config.yaml: goldfish_models must be a list of non-empty model ids")
    # Deliberately NOT read from cfg: `goldfish_api_key_env` and
    # `goldfish_base_url` in config.yaml are ignored (layout.load_config
    # drops them too) so they cannot steer the credential.
    provider = user_goldfish_config(wd)
    return {"max_tokens": cap, "models": models, "key_env": DEFAULT_KEY_ENV,
            "base_url": provider["base_url"], "config_path": provider["config_path"],
            "key_file": provider.get("key_file", ""),
            "has_key": bool(provider.get("has_key"))}


def provider_available(wd: Workdir) -> bool:
    """A goldfish call can run: stub transport (tests/redteam only, gated
    on the test flag) or a key we can reach. Reads no key value."""
    if _stub_verdict() is not None:
        return True
    cfg = goldfish_config(wd)
    return bool(cfg.get("has_key")) or bool(os.environ.get(cfg["key_env"]))


def estimate_tokens(data: bytes) -> int:
    return max(1, len(data) // 4)


# ---------- packet ----------

def packets_dir(wd: Workdir) -> Path:
    return wd.analysis / "packets"


def _existing(wd: Workdir, *rel: str) -> Path | None:
    p = wd.analysis.joinpath(*rel) if rel[0] != "." else wd.root.joinpath(*rel[1:])
    return p if p.is_file() else None


def packet_files(wd: Workdir, stage: str, comp: lockhash.LockComponents) -> list[tuple[str, bytes]]:
    """Fixed file set per SPEC §5.0. Never data files, derived/, or raw rows."""
    from . import footer as _footer
    files: list[tuple[str, bytes]] = []
    spec_bytes = wd.spec_path.read_bytes()
    files.append((".analysis/spec.md", spec_bytes))
    lock_path = wd.analysis / "spec.lock"
    if lock_path.is_file():
        files.append((".analysis/spec.lock", lock_path.read_bytes()))
    else:
        pending = (f"no spec.lock yet (pre-lock {stage} review)\n"
                   f"spec_hash: {comp.spec_hash}\nconfig_hash: {comp.config_hash}\n"
                   f"pins: {', '.join(comp.pins) or 'none'}\naliases: {', '.join(comp.aliases) or 'none'}\n"
                   f"tier: {comp.tier}\nrung: {comp.rung}\n").encode()
        files.append((".analysis/lock-pending.txt", pending))
    for pin in comp.pins:
        name = pin.split("@")[0]
        dpath = wd.root / "definitions" / f"{name}.md"
        if dpath.is_file():
            files.append((f"definitions/{name}.md", dpath.read_bytes()))
    ledger_path = wd.analysis / "ledger.md"
    if ledger_path.is_file():
        files.append((".analysis/ledger.md", ledger_path.read_bytes()))
    wayfinder = wd.analysis / "wayfinder.md"
    if wayfinder.is_file():
        files.append((".analysis/wayfinder.md", wayfinder.read_bytes()))
    files.append((".analysis/eval-questions.md", _eval_questions(wd)))
    if stage == "post-result":
        profile = wd.analysis / "profile.md"
        if not profile.is_file():
            raise DdaError("post-result packet needs .analysis/profile.md (run the profile stage first)")
        files.append((".analysis/profile.md", profile.read_bytes()))
        tried = wd.analysis / "specs-tried.jsonl"
        if tried.is_file():
            files.append((".analysis/specs-tried.jsonl", tried.read_bytes()))
        drafts = []
        answer = wd.analysis / "answer.md"
        if answer.is_file():
            drafts.append(answer)
        reports = wd.root / "reports"
        if reports.is_dir():
            drafts += sorted(p for p in reports.glob("*.md") if p.is_file())
        if not drafts:
            raise DdaError("post-result packet needs a draft report (.analysis/answer.md or reports/*.md)")
        for d in drafts:
            rel = d.relative_to(wd.root).as_posix()
            files.append((rel, d.read_bytes()))
        foot = _footer.extract(read_text_lf(drafts[0])) if drafts else None
        files.append((".analysis/footer.txt",
                      ("\n".join(f"{k}: {v}" for k, v in (foot or {}).items()) + "\n").encode()))
        inv = _outputs_inventory(wd)
        files.append((".analysis/outputs-inventory.txt", inv.encode()))
    return files


def _eval_questions(wd: Workdir) -> bytes:
    """Review question of every matched correction eval (§5.1, phase 9).

    Only matched cases (per the mechanical match) contribute; unmatched
    cases never reach the goldfish. No lock (pre-lock teardown) means no
    match is computable, so no questions are attached.
    """
    from . import stage8 as _stage8
    from . import lockstate as _lockstate
    out = ["# Matched correction-eval review questions (§5.1)", ""]
    matched: set[str] = set()
    try:
        state, _, _ = _lockstate.quick_status(wd)
        if state == "valid":
            matched = {m["case"] for m in _stage8.match_evals(wd)}
    except DdaError:
        matched = set()
    found = 0
    base = wd.root / "evals" / "corrections"
    if base.is_dir():
        for case in sorted(base.glob("*/case.md")):
            if case.parent.name not in matched:
                continue
            try:
                text = case.read_text(encoding="utf-8")
            except OSError:
                continue
            for line in text.splitlines():
                m = re.match(r"^\s*[Rr]eview question\s*:\s*(.+)$", line)
                if m and m.group(1).strip():
                    out.append(f"- [{case.parent.name}] {m.group(1).strip()}")
                    found += 1
    if not found:
        out.append("(none: no correction evals matched)")
    return ("\n".join(out) + "\n").encode()


def _outputs_inventory(wd: Workdir) -> str:
    lines = ["# outputs/ inventory — names and sizes only, never contents (§5.0, §11)", ""]
    outdir = wd.root / "outputs"
    if outdir.is_dir():
        for p in sorted(outdir.rglob("*")):
            if p.is_file():
                try:
                    size = p.stat().st_size
                except OSError:
                    size = -1
                lines.append(f"- {p.relative_to(wd.root).as_posix()}: {size} bytes")
    if len(lines) == 2:
        lines.append("(no outputs)")
    return "\n".join(lines) + "\n"


def do_packet(wd: Workdir, stage: str) -> dict:
    wd.require_initialized()
    stage = normalize_stage(stage)
    comp = lockhash.compute(wd)
    cfg = goldfish_config(wd)
    files = packet_files(wd, stage, comp)
    digest = hashlib.sha256(f"{FORMAT_PACKET}\n{stage}\n".encode())
    manifest_files = []
    total = 0
    for rel, data in files:
        digest.update(f"{rel}\n{len(data)}\n".encode() + data)
        tokens = estimate_tokens(data)
        total += tokens
        manifest_files.append({"path": rel, "bytes": len(data), "tokens": tokens,
                               "sha256": hashlib.sha256(data).hexdigest()})
    packet_hash = digest.hexdigest()[:16]
    if total > cfg["max_tokens"]:
        listing = "\n".join(f"  {f['path']}: {f['bytes']} bytes (~{f['tokens']} tokens)"
                            for f in manifest_files)
        raise DdaError(f"packet exceeds goldfish_max_tokens ({total} > {cfg['max_tokens']}); "
                       f"trim outputs or split rounds — never drop the spec or lock:\n{listing}")
    dest = packets_dir(wd) / packet_hash
    dest.mkdir(parents=True, exist_ok=True)
    for rel, data in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    manifest = {"format": FORMAT_PACKET, "stage": stage, "packet_hash": packet_hash,
                "spec_hash": comp.spec_hash, "config_hash": comp.config_hash,
                "tier": comp.tier, "rung": comp.rung, "lock_present": (wd.analysis / "spec.lock").is_file(),
                "files": manifest_files, "tokens_total": total, "cap": cfg["max_tokens"],
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8", newline="\n")
    return {"stage": stage, "packet_hash": packet_hash, "files": len(files),
            "tokens": total, "dir": str(dest), "spec_hash": comp.spec_hash}


def latest_packet(wd: Workdir, stage: str) -> dict:
    """Newest packet manifest for a stage. Fails closed when none exists."""
    stage = normalize_stage(stage)
    base = packets_dir(wd)
    best: dict | None = None
    if base.is_dir():
        for man_path in base.glob("*/manifest.json"):
            try:
                man = json.loads(man_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if man.get("format") == FORMAT_PACKET and man.get("stage") == stage:
                if best is None or man.get("created_at", "") >= best.get("created_at", ""):
                    man["_dir"] = str(man_path.parent)
                    best = man
    if best is None:
        raise DdaError(f"no packet for stage {stage!r}; run `dda packet {stage}` first")
    return best


# ---------- brief + call ----------

def load_brief_template() -> str:
    path = TEMPLATES_DIR / "goldfish-packet.md"
    if not path.is_file():
        raise DdaError("missing templates/goldfish-packet.md (repo install incomplete)")
    return read_text_lf(path)


def build_brief(stage: str, rounds: list[str]) -> str:
    """Fill the template with ONLY the stage and round list. The elephant
    cannot add prose: this is the whole system prompt (§5.0)."""
    table = TEARDOWN_ROUNDS if stage == "teardown" else POST_RESULT_ROUNDS
    from .lineage import base_round as _base_round  # local: lineage imports review lazily
    lines = []
    for r in rounds:
        if r == SECOND_GOLDFISH_ROUND:
            lines.append(f"ROUND 3 (second goldfish, independent re-read): {TEARDOWN_ROUNDS['3'] if stage == 'teardown' else POST_RESULT_ROUNDS['3']}")
        else:
            # Epoch rounds (1@N) ask their base round's questions (§5.1/5.2).
            lines.append(f"ROUND {r}: {table[_base_round(r)]}")
    tmpl = load_brief_template()
    brief = tmpl.replace("{{STAGE}}", stage).replace("{{ROUNDS}}", "\n".join(lines) + "\n")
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


def _provider_opener(ctx=None):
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
    if ctx is None:
        ctx = pinned_tls_context()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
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
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    loaded = False
    if os.name == "nt" and hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA"):
            try:
                certs = ssl.enum_certificates(store)
            except (OSError, ValueError):
                continue
            for der, enc, _trust in certs:
                if enc != "x509_asn":
                    continue
                try:
                    ctx.load_verify_locations(cadata=der)
                    loaded = True
                except (ssl.SSLError, ValueError):
                    continue
    if not loaded:
        for bundle in SYSTEM_CA_BUNDLES:
            if not os.path.isfile(bundle):
                continue
            try:
                ctx.load_verify_locations(cafile=bundle)
                loaded = True
                break
            except (ssl.SSLError, OSError):
                continue
    if not loaded:
        raise DdaError("goldfish provider TLS: no system CA store found; "
                       "refusing to send the reviewer request without certificate "
                       "verification")
    return ctx


def _provider_call(cfg: dict, model: str, system: str, user: str) -> tuple[str, str, int, int]:
    stub = _stub_verdict()
    if stub is not None:
        return _stub_response([], stub)  # rounds filled by caller
    # The key is read here, from the user's 0600 file, and nowhere earlier:
    # it never rides in a config dict or the environment of any child.
    key = provider_key(cfg)
    if not key:
        raise DdaError(f"no provider key reachable ({DEFAULT_KEY_ENV} is unset and no vault entry); "
                       "goldfish rounds cannot run — below PUBLISH they degrade to self re-reads "
                       "with a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback)")
    # Defence in depth: never build a request to a non-https endpoint, even
    # if a caller hands over a hand-made cfg.
    base_url = _https_base_url(cfg.get("base_url"), "goldfish provider")
    payload = json.dumps({"model": model,
                          "messages": [{"role": "system", "content": system},
                                       {"role": "user", "content": user}],
                          "temperature": 0}).encode()
    req = urllib.request.Request(base_url + "/chat/completions", data=payload,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {key}"})
    ctx = pinned_tls_context()
    try:
        with _provider_opener(ctx).open(req, timeout=120) as resp:
            raw = resp.read()
    except _RedirectRefused as exc:
        raise DdaError(f"goldfish provider returned a redirect ({exc}); refusing to follow it "
                       "and forward the Authorization header — failing closed") from None
    except Exception as exc:
        # Exception text can echo the request line, host, or header values;
        # keep the class name (useful) and nothing else agent-visible.
        raise DdaError(f"goldfish provider call failed ({type(exc).__name__}); failing closed") from None
    try:
        body = json.loads(raw.decode("utf-8"))
        text = body["choices"][0]["message"]["content"]
        usage = body.get("usage") or {}
        rid = str(body.get("id") or "")
    except (ValueError, KeyError, IndexError, TypeError):
        raise DdaError("goldfish provider returned an unparseable response; failing closed") from None
    tin = int(usage.get("prompt_tokens") or estimate_tokens((system + user).encode()))
    tout = int(usage.get("completion_tokens") or estimate_tokens(text.encode()))
    return text, rid, tin, tout


def reviews_dir(wd: Workdir) -> Path:
    return wd.analysis / "reviews" / "goldfish"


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


def _lineage_and_chain_calls(wd: Workdir, stage: str) -> list[dict]:
    """Goldfish review events from the lineage log and runs.log as call-shaped dicts."""
    found: list[dict] = []
    try:
        from . import lineage as _lineage
        lineage_evs = [e for e in _lineage.events(wd)
                       if e.get("type") == "review" and e.get("kind") == "goldfish"
                       and e.get("stage") == stage]
    except Exception:
        lineage_evs = []
    chain_evs: list[dict] = []
    try:
        from . import ledger as _ledger
        chain_evs = [e for e in chain.read_records(_ledger.runs_log(wd))
                     if e.get("kind") == "goldfish" and e.get("stage") == stage]
    except Exception:
        chain_evs = []
    for e in lineage_evs + chain_evs:
        # `chain.append` overwrites a caller `seq` with the global chain
        # position, so the per-stage call counter lives in `review_seq`
        # (older entries coincide). The gate binds on (round, seq, packet,
        # request), which these carry verbatim from the original call.
        seq = e.get("review_seq", e.get("seq"))
        try:
            seq = int(seq)
        except (TypeError, ValueError):
            continue
        found.append({"format": FORMAT_CALL, "stage": stage,
                      "round": str(e.get("round") or ""),
                      "seq": seq, "spec_hash": e.get("spec_hash"),
                      "packet_hash": e.get("packet_hash"),
                      "provider_request_id": e.get("request"),
                      "verdict": e.get("verdict"), "model": e.get("model"),
                      "backstop": "lineage-or-runs-log"})
    return found


def parse_verdicts(text: str, rounds: list[str]) -> dict[str, tuple[str, str]]:
    """Map each requested round to (verdict, objection). Missing rounds fail closed."""
    found: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        m = ROUND_LINE_RE.match(line.strip())
        if m and m.group(1) in rounds:
            found[m.group(1)] = (m.group(2).upper(), m.group(3).strip())
    missing = [r for r in rounds if r not in found]
    if missing:
        raise DdaError(f"goldfish response names no verdict for round(s) {', '.join(missing)}; "
                       "recorded as-is and the round does not pass")
    return found


def _request_envelope(model: str, brief: str, manifest: dict) -> dict:
    return {"model": model, "system": brief,
            "user_files": [{"path": f["path"], "sha256": f["sha256"], "bytes": f["bytes"]}
                           for f in manifest["files"]],
            "tools": []}


def _request_hash(model: str, brief: str, packet_dir: Path, manifest: dict) -> str:
    digest = hashlib.sha256(f"{FORMAT_CALL}\n{model}\n".encode() + brief.encode() + b"\n[]\n")
    for f in manifest["files"]:
        data = (packet_dir / f["path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != f["sha256"]:
            raise DdaError(f"packet file changed on disk: {f['path']} (re-run `dda packet`)")
        digest.update(data)
    return digest.hexdigest()


def do_review_run(wd: Workdir, stage: str, round_: str | None = None,
                  model: str | None = None) -> dict:
    wd.require_initialized()
    stage = normalize_stage(stage)
    comp = lockhash.compute(wd)
    cfg = goldfish_config(wd)
    rounds, need_goldfish = rounds_for(stage, comp.tier, comp.rung)
    if not need_goldfish:
        raise DdaError(f"{comp.tier} {stage} review is a self cold re-read, not a goldfish call "
                       f"(rounds {', '.join(rounds)} go in reviews/self/ as `self`, §5.3)")
    if round_ is not None:
        rn = round_.strip().lower()
        if rn not in rounds and stage == "teardown":
            # Epoch round re-due after a post-data amendment at DECIDE+
            # (lineage.due_teardown_rounds): only rounds 1/3 in the current
            # epoch are runnable as `1@N` / `3@N`.
            from . import lockstate as _lockstate
            cur_v = (_lockstate.read_lock(wd) or {}).get("version")
            m = re.fullmatch(r"([13])@(\d+)", rn)
            if m and isinstance(cur_v, int) and int(m.group(2)) == cur_v:
                rounds = [*rounds, rn]
        if rn not in rounds:
            raise DdaError(f"round {round_!r} is not in the {comp.tier} {stage} round list "
                           f"({', '.join(rounds)})")
        rounds = [rn]
    manifest = latest_packet(wd, stage)
    packet_dir = Path(manifest["_dir"])
    if manifest.get("spec_hash") != comp.spec_hash:
        raise DdaError("packet covers spec "
                       f"{(manifest.get('spec_hash') or '')[:12]} but the spec is now "
                       f"{comp.spec_hash[:12]}; re-run `dda packet {stage}` before review")
    model = model or (cfg["models"][0] if cfg["models"] else DEFAULT_MODEL)
    # Lineage-wide re-run cap (M2): at most one re-run per round across ALL
    # spec versions in the lineage — an amendment never resets it.
    prior = existing_calls(wd, stage)
    for r in rounds:
        if sum(1 for c in prior if str(c.get("round")) == r) >= 2:
            raise DdaError(f"round {r} already ran twice in this lineage — fix the spec or report, "
                           "re-run only the failed round, at most once per round. "
                           "An amendment does not reset the re-run limit (§5.0). "
                           "A second failure is stop-and-ask (§3.2 case 4, §5.3)")
    brief = build_brief(stage, rounds)
    brief_hash = lockhash.sha256_hex(brief.encode())
    stub = _stub_verdict()
    if stub is None and not (cfg.get("has_key") or os.environ.get(cfg["key_env"])):
        # No provider key: below PUBLISH this degrades to self re-reads with
        # a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback).
        # The degrade is a lineage event, and only counts when recorded
        # before any goldfish call (lineage view: degraded).
        if comp.tier != "PUBLISH":
            from . import lineage as _lineage
            from . import lockstate as _lockstate
            _lineage.stage_event(wd, "degrade", lock_hash=comp.lock_hash,
                                 version=(_lockstate.read_lock(wd) or {}).get("version"),
                                 stage=stage, rounds=list(rounds),
                                 reason=f"no provider key ({cfg['key_env']} unset)")
        raise DdaError(f"no provider key reachable ({cfg['key_env']} is unset and no vault entry); "
                       "goldfish rounds cannot run — below PUBLISH they degrade to self re-reads "
                       "with a footer caveat; at PUBLISH the analysis parks (§5.0 Fallback)")
    if stub is not None:
        text, rid_base = _stub_response(rounds, stub)
        tin = estimate_tokens((brief).encode())
        tout = estimate_tokens(text.encode())
        rid = ""
    else:
        user_msg = _inline_packet(packet_dir, manifest)
        text, rid_base, tin, tout = _provider_call(cfg, model, brief, user_msg)
        rid = rid_base
    request_hash = _request_hash(model, brief, packet_dir, manifest)
    try:
        verdicts = parse_verdicts(text, rounds)
    except DdaError as exc:
        verdicts = {r: ("FAIL", str(exc)) for r in rounds}
    try:
        seq_start = max([int(c.get("seq") or 0) for c in existing_calls(wd, stage)] + [0]) + 1
    except ValueError:
        seq_start = 1
    results = {}
    base = reviews_dir(wd)
    base.mkdir(parents=True, exist_ok=True)
    is_stub = stub in ("pass", "fail")
    for i, r in enumerate(rounds):
        verdict, objection = verdicts[r]
        call_seq = seq_start + i
        if is_stub:
            rid = f"stub-{call_seq:04d}"
        rec = {"format": FORMAT_CALL, "stage": stage, "round": r, "seq": call_seq,
               "spec_hash": comp.spec_hash, "packet_hash": manifest["packet_hash"],
               "brief_hash": brief_hash, "request_hash": request_hash,
               "request": _request_envelope(model, brief, manifest),
               "response": text, "verdict": verdict.lower(),
               "objections": [objection] if verdict == "FAIL" and objection else [],
               "model": "stub" if is_stub else model,
               "provider": "stub" if is_stub else "api",
               "provider_request_id": rid or f"stub-{call_seq:04d}",
               "tokens_in": tin, "tokens_out": tout,
               "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        if not rec["provider_request_id"]:
            rec["provider_request_id"] = f"stub-{call_seq:04d}"
        (base / f"{stage}-r{r}-{call_seq:03d}.json").write_text(
            json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        chain.append(ledger.runs_log(wd),
                     {"type": "review", "kind": "goldfish", "stage": stage, "round": r,
                      "seq": call_seq, "review_seq": call_seq, "verdict": rec["verdict"],
                      "spec_hash": comp.spec_hash,
                      "packet_hash": manifest["packet_hash"], "request": rec["provider_request_id"],
                      "model": model})
        from . import lineage as _lineage
        from . import lockstate as _lockstate
        _lineage.stage_event(wd, "review", lock_hash=comp.lock_hash,
                             version=(_lockstate.read_lock(wd) or {}).get("version"),
                             kind="goldfish", stage=stage, round=r, review_seq=call_seq,
                             verdict=rec["verdict"], spec_hash=comp.spec_hash,
                             packet_hash=manifest["packet_hash"],
                             request=rec["provider_request_id"], model=model)
        with open(base / f"{stage}.md", "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"- round {r} seq {call_seq}: {rec['verdict']} "
                     f"(req {rec['provider_request_id']}, model {model}, packet "
                     f"{manifest['packet_hash'][:12]})\n")
        results[r] = rec
    fails = sorted(r for r, rec in results.items() if rec["verdict"] != "pass")
    summary = "; ".join(f"round {r}: {results[r]['verdict']}" for r in rounds)
    if fails:
        second = any(sum(1 for c in prior if c.get("round") == r) >= 1 for r in fails)
        note = ""
        if second:
            note = " Second failure in a round is stop-and-ask (§3.2 case 4): park and ask the user."
        raise DdaError(f"goldfish {stage} recorded ({summary}); "
                       f"fix the spec and re-run only the failed round(s) (`--round N`), at most once.{note}")
    return {"stage": stage, "rounds": rounds, "summary": summary, "results": results}


def _inline_packet(packet_dir: Path, manifest: dict) -> str:
    """The user message: the packet inlined as delimited files. Nothing else
    is in the request — no chat, no memory, no context files (§5.0)."""
    parts = []
    for f in manifest["files"]:
        data = (packet_dir / f["path"]).read_bytes()
        parts.append(f"===== FILE {f['path']} =====\n" + data.decode("utf-8", errors="replace"))
    return "\n".join(parts) + "\n"


def self_response_path(wd: Workdir, stage: str, rnd: str) -> Path:
    return wd.analysis / "reviews" / "self" / f"{stage}-round{rnd}.md"


def review_summary(wd: Workdir) -> str:
    """Canonical one-line review state for footers and gates."""
    calls = existing_calls(wd, "teardown") + existing_calls(wd, "post-result")
    if not calls:
        return "none recorded"
    bits = []
    for c in sorted(calls, key=lambda c: (c.get("stage"), c.get("round"), c.get("seq"))):
        bits.append(f"{c.get('stage')} round {c.get('round')}: {c.get('verdict')} "
                    f"(req {c.get('provider_request_id')}, model {c.get('model')})")
    return "goldfish: " + "; ".join(bits)


__all__ = ["normalize_stage", "required_rounds", "post_result_rounds", "rounds_for",
           "goldfish_config", "provider_available", "provider_key", "user_goldfish_path",
           "user_goldfish_config", "scrub_provider_key_env", "pinned_tls_context",
           "estimate_tokens", "do_packet",
           "latest_packet", "build_brief", "do_review_run", "existing_calls",
           "parse_verdicts", "review_summary", "self_response_path",
           "STAGE_ALIASES", "TEARDOWN_ROUNDS", "POST_RESULT_ROUNDS"]
