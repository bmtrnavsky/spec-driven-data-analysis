"""Real hook logic for bound sessions (spec §6.1-§6.6, §6.8) and the unbound
runlog path (§6.0).

Every function returns (stdout_object, exit_code); exit 2 accompanies a block.
Hooks string-match tool inputs: they stop slips, not determined evasion
(§0.1); every rule here is re-checked by a gate or a chain.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
from pathlib import Path

from . import chain, footer, ledger, lockstate
from .layout import REPO_ROOT, DdaError, Workdir, canonical_path, dda_home, legacy_canonical_path, load_config, workdir_matches
from .matching import (CODE_TOOLS, FILE_WRITERS, ToolView, agent_writable, analysis_refs, analysis_tail, canon,
                       connector_aliases, human_only_violation, norm_text, referenced_aliases, signing_violation, under,
                       write_targets, written_paths_under)

BUSY = "dda: evidence log busy, retry the tool call (§4.4)"
# Tools whose output goes straight to the model: never a sanctioned data path after lock (§6.1).
_DIRECT_READERS = ("read_file", "search_files", "web_extract", "web_search", "vision_analyze", "browser_exec",
                   "terminal", "execute_code")


def block(message: str) -> tuple[dict, int]:
    return {"action": "block", "message": message}, 2


def allow() -> tuple[dict, int]:
    return {}, 0


# ---------- context ----------

class Ctx:
    def __init__(self, hook: str, payload: dict, binding: dict):
        self.hook = hook
        self.payload = payload
        self.binding = binding
        self.session = payload.get("session_id") or ""
        self.wd = Workdir.at(binding["workdir"], binding.get("milestone"))
        extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
        self.call_id = extra.get("tool_call_id") or payload.get("tool_call_id")
        self.event = payload.get("hook_event_name") or "pre_tool_call"
        self.tool = payload.get("tool_name") or ""
        raw_tool_input = payload.get("tool_input")
        self.tool_input = raw_tool_input if isinstance(raw_tool_input, dict) else ({"value": raw_tool_input} if raw_tool_input is not None else {})
        self.view = ToolView(self.tool, self.tool_input, payload.get("cwd"))
        self._roots = None
        self.config_error = None

    @property
    def roots(self) -> dict:
        """Data roots from config.yaml, relative paths resolved against the workdir.
        Falls back to the registry copy if config.yaml does not parse (fail toward blocking)."""
        if self._roots is None:
            try:
                raw_roots = load_config(self.wd)["data_roots"]
            except DdaError as exc:
                self.config_error = str(exc)
                from .binding import read_registry
                registered_workdirs = read_registry()["workdirs"]
                workdir_entry = registered_workdirs.get(self.wd.id)
                if not isinstance(workdir_entry, dict):
                    for workdir_id, candidate_entry in registered_workdirs.items():
                        if isinstance(candidate_entry, dict) and workdir_matches(self.wd, workdir_id, candidate_entry.get("path")):
                            workdir_entry = candidate_entry
                            break
                raw_roots = (workdir_entry or {}).get("roots") or {}
            self._roots = resolve_roots(raw_roots, self.wd.root)
        return self._roots


def resolve_roots(raw_roots: dict, base_dir: Path) -> dict:
    resolved_roots = {}
    for alias, locator in raw_roots.items():
        if not isinstance(locator, dict):
            continue
        locator = dict(locator)
        locator["paths"] = [canon(p, str(base_dir)) or norm_text(p) for p in locator.get("paths") or []]
        resolved_roots[alias] = locator
    return resolved_roots


def heartbeat(ctx: Ctx, decision: str, spill: bool) -> bool:
    """Append this hook's heartbeat line. Returns False when the log was busy and not spilled."""
    heartbeat_record = {"type": "hook", "hook": ctx.hook, "event": ctx.event, "session": ctx.session, "call": ctx.call_id,
           "tool": ctx.tool, "decision": decision, "workdir_id": ctx.wd.id}
    if ctx.binding.get("parent"):
        heartbeat_record["parent"] = ctx.binding["parent"]
    try:
        chain.append(ledger.heartbeat_log(ctx.session), heartbeat_record, spill_on_busy=spill)
        return True
    except chain.ChainBusy:
        return False


def finish(ctx: Ctx, result: tuple[dict, int]) -> tuple[dict, int]:
    decision = "block" if result[1] == 2 else "allow"
    if not heartbeat(ctx, decision, spill=False):
        return block(BUSY)
    return result


def is_clean_dda(ctx: Ctx) -> bool:
    from .hookentry import is_clean_dda_invocation
    return is_clean_dda_invocation(ctx.tool, ctx.tool_input)


def _dda_words(tool_input: dict | None) -> list[str]:
    """Tokens after `dda` in a terminal tool_input; [] when it is not a dda command."""
    import shlex
    command = (tool_input if isinstance(tool_input, dict) else {}).get("command") or ""
    try:
        tokens = [t.strip("\"'") for t in shlex.split(command, posix=False)]
    except ValueError:
        return []
    basename_lower = lambda t: re.split(r"[\\/]", t)[-1].lower()  # noqa: E731
    if tokens and basename_lower(tokens[0]).startswith("dda"):
        return tokens[1:]
    if len(tokens) > 1 and basename_lower(tokens[1]) == "dda.py":
        return tokens[2:]
    return []


def dda_subcommand(ctx: Ctx) -> list[str]:
    return _dda_words(ctx.tool_input)


def _home_spellings() -> list[str]:
    return sorted({canonical_path(dda_home()).lower(), legacy_canonical_path(dda_home()).lower()})


def protected_home_mentioned(view: ToolView) -> list[str]:
    canonical_home = canonical_path(dda_home()).lower()
    home_spellings = _home_spellings()
    hits = sorted({p for p in view.paths if any(under(p, h) for h in home_spellings)})
    if not hits and (any(h in view.blob for h in home_spellings) or ".hermes/dda" in view.blob
                     or ".hermes-home/dda" in view.blob or "dda_home" in view.blob):
        hits = [canonical_home]
    return hits


def plugin_code_mentioned(view: ToolView) -> list[str]:
    repo_root_lower = canonical_path(REPO_ROOT).lower()
    protected_dirs = [repo_root_lower + "/hooks", repo_root_lower + "/scripts"]
    return sorted(p for p in view.paths if any(under(p, t) for t in protected_dirs))


# ---------- human-only subcommands (§6.0) ----------

def human_only_block(ctx: Ctx) -> tuple[dict, int] | None:
    """`dda release` / `dda abandon` from an agent tool call always block.

    Releasing launders later reads (the roots leave the active set), so the
    release itself is ledgered (binding.release) and only a human runs it.
    Checked before the clean-dda passthrough in every blocking hook.
    """
    violation = human_only_violation(ctx.view)
    if violation:
        return block(f"dda {violation} from an agent tool call is blocked (human-only, §6.0). Ask the user to run it "
                     "in their own terminal; the release is ledgered with the sessions it unbinds.")
    return None


# ---------- lockguard (§6.1) ----------

def lockguard(ctx: Ctx) -> tuple[dict, int]:
    human_only_result = human_only_block(ctx)
    if human_only_result:
        return human_only_result
    signing_issue = signing_violation(ctx.view)
    if signing_issue:
        return block(f"dda lockguard: {signing_issue} is human-only (§4.5). An approval is your yes in chat, recorded "
                     "with `dda approve --yes` in your own terminal; dda's own commits never sign.")
    if is_clean_dda(ctx):
        return allow()
    if ctx.tool in FILE_WRITERS:
        return allow()  # writing is not reading; rawguard/evidenceguard/defguard judge writes
    roots = ctx.roots
    aliases = referenced_aliases(ctx.view, roots)
    state, detail, spec_lock_record = lockstate.quick_status(ctx.wd)
    if state == "none":
        derived_dirs = [p for p in ("derived", "outputs", "reports") if ctx.view.mentions_path(str(ctx.wd.root / p))]
        if derived_dirs and not aliases:
            return block(f"dda lockguard: before lock, {', '.join(d + '/' for d in derived_dirs)} count as data roots "
                         "(earlier results from these sources, §4.1). Lock the spec first (`dda lock`), or declare "
                         "what you already saw under '## Prior exposure'.")
    if not aliases:
        return allow()
    alias_list = ", ".join(sorted(aliases))
    config_error_note = f" (config.yaml did not parse: {ctx.config_error}; using the registered roots)" if ctx.config_error else ""
    if state == "none":
        return block(f"dda lockguard: this call touches data root(s) {alias_list} before the spec is locked{config_error_note}. "
                     "Lock the spec (`dda lock`). Before lock the only allowed access is `dda meta <alias>` "
                     "(names, types, counts — no values, §3.3).")
    if state == "tampered":
        return block(f"dda lockguard: lock state tampered ({detail}). Stop and ask (§3.2 case 8); "
                     "`dda verify-chain` shows what changed.")
    if state == "config-changed":
        return block(f"dda lockguard: config.yaml changed since lock v{spec_lock_record['version']}; data reads stay blocked. "
                     "Re-lock as an amendment (`dda lock --amend \"<reason>\"`); the new config needs your "
                     "recorded chat yes (`dda approve config --yes \"...\"` in your own terminal).")
    if state != "valid":
        return block(f"dda lockguard: {detail}. Re-lock after your spec edit "
                     "(`dda lock --amend \"<reason>\"`); data reads require hash(spec.md) == lock hash (§3.1).")
    unlocked_aliases = sorted(aliases - set(spec_lock_record.get("aliases") or []))
    if unlocked_aliases:
        return block(f"dda lockguard: data root(s) {', '.join(unlocked_aliases)} are not in the locked spec "
                     f"(lock v{spec_lock_record['version']} lists {', '.join(spec_lock_record.get('aliases') or []) or 'none'}). "
                     "Add them under '## Data sources' and re-lock as an amendment.")
    via_connector = connector_aliases(ctx.view, roots)
    direct_aliases = aliases - via_connector
    if direct_aliases or ctx.tool in _DIRECT_READERS:
        return block(f"dda lockguard: after lock, data root(s) {', '.join(sorted(direct_aliases or aliases))} are read only "
                     "through the kernel runner or a declared connector tool. Use `dda run` "
                     "(direct reads bypass masking and the audit log, §6.1, §10.2).")
    return allow()


# ---------- evidenceguard (§6.2) ----------

def _frozen_variant(ctx: Ctx, tail: str) -> bool:
    variant_match = re.match(r"^variants/([^/]+)\.(?:py|sql)$", tail)
    if not variant_match:
        return False
    variant_id = variant_match.group(1)
    return any(r.get("variant") == variant_id and r.get("frozen_hash") for r in chain.read_records(ledger.specs_tried(ctx.wd)))


# ---------- git-operation parsing (N10) ----------

# Destructive git operations: blocked in a bound session even when they name
# no evidence path (the old hook only matched path text, so a bare
# `git clean -fdx` or `git stash -u` sailed through and wiped chains).
_GIT_DESTRUCTIVE_SUBS = {"clean", "stash", "reset", "checkout", "restore"}
_GIT_STASH_DESTRUCTIVE = {"push", "save", "apply", "pop", "drop", "clear", "branch", None}
_GIT_REWRITE_SUBS = {"rebase", "update-ref", "filter-branch", "filter-repo"}

_GIT_SKIP_NEXT = {"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"}


def _clean_tok(t: str) -> str:
    return t.strip("\"'").rstrip(",;").strip("\"'")


def _git_invocations(code: str) -> list[list[str]]:
    """Token lists (args after `git`) for every git invocation in `code`.

    Handles shell chaining (`&&`, `;`, `|`, newlines), `sudo`/env prefixes,
    `git -c k=v` / `git -C dir` globals, and `subprocess`-style list
    spellings (`["git", "clean", ...]`) by cleaning each token.
    """
    invocations: list[list[str]] = []
    for segment in re.split(r"[;&|\n]+", code):
        try:
            tokens = [t.strip("\"'") for t in shlex.split(segment, posix=False)]
        except ValueError:
            tokens = segment.split()
        tokens = [_clean_tok(t) for t in tokens if _clean_tok(t)]
        # A shell wrapper keeps its quoted argument as one token
        # ("bash -c 'git clean -fdx'"), so re-parse any token that still holds
        # a whole command line; otherwise the wrapper hides the git op. No name
        # sniffing here: `GIT`, `GIT.EXE` and `g""it` are all git.
        for t in [t for t in tokens if " " in t]:
            invocations.extend(_git_invocations(t))
        # Name match ignores case, path, .exe and empty shell quotes (`g""it`).
        basename_lower = lambda t: re.split(r"[\\/]", t)[-1].lower().replace('"', "").replace("'", "")  # noqa: E731
        git_idx = next((i for i, t in enumerate(tokens) if basename_lower(t) in ("git", "git.exe")), None)
        if git_idx is None:
            continue
        args: list[str] = []
        skip_next = False
        for token in tokens[git_idx + 1:]:
            if skip_next:
                skip_next = False
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                continue  # VAR=val env prefix
            if token in _GIT_SKIP_NEXT:
                skip_next = True
                continue
            if token == "-c" or token.startswith("--config-env"):
                if token == "-c":
                    skip_next = True
                continue
            if token.startswith("-") and "=" in token:
                continue  # --git-dir=x style global
            args.append(token)
        invocations.append(args)
    return invocations


def _git_op_verdict(code: str) -> tuple[str, str] | None:
    """("block"|"warn", message) for destructive/rewrite git ops, else None.

    Judges the git OPERATION, not the paths it mentions: `git clean -fdx`
    with no pathspec wipes the same untracked chains as
    `git clean -fdx -- .analysis`. Rewrite ops (rebase, amend, update-ref,
    filter-branch) are allowed but recorded — the caller appends a lineage
    event so the rewrite stays visible to the gates.
    """
    for args in _git_invocations(code):
        if not args:
            continue
        subcommand = args[0].lower()
        subcommand_args = args[1:]
        if subcommand == "clean":
            if any(f == "-f" or (f.startswith("-") and not f.startswith("--") and "f" in f)
                   or f in ("--force",) for f in subcommand_args if f.startswith("-")):
                return ("block", "dda evidenceguard: `git clean -f*` deletes untracked evidence chains "
                                 "(runs.log, reviews, lineage) outside git history; restore via the dda "
                                 "ledger instead (§3.2 case 8).")
        elif subcommand == "stash":
            stash_subcommand = subcommand_args[0].lower() if subcommand_args and not subcommand_args[0].startswith("-") else None
            if stash_subcommand in _GIT_STASH_DESTRUCTIVE:
                return ("block", f"dda evidenceguard: `git stash{' ' + stash_subcommand if stash_subcommand else ''}` "
                                 "moves evidence chains (tracked and untracked) out of the workdir; "
                                 "a later apply/pop restores a stale prefix that fails closed (§3.2 case 8).")
        elif subcommand == "reset":
            if any(f in ("--hard", "--merge", "--keep") for f in subcommand_args):
                return ("block", "dda evidenceguard: `git reset --hard/--merge/--keep` drops commits and "
                                 "rewrites tracked evidence to an older prefix; it fails closed (§3.2 case 8).")
        elif subcommand in ("checkout", "restore"):
            has_pathspec = False
            if "--" in subcommand_args:
                has_pathspec = bool(subcommand_args[subcommand_args.index("--") + 1:])
            elif subcommand == "restore" and any(not p.startswith("-") for p in subcommand_args):
                has_pathspec = True
            elif subcommand == "checkout" and sum(1 for p in subcommand_args if not p.startswith("-")) >= 2:
                has_pathspec = True  # `git checkout <rev> <path>` (old-style, no --)
            if has_pathspec:
                return ("block", f"dda evidenceguard: `git {subcommand}` with a pathspec restores tracked files "
                                 "to an older revision; evidence must only move forward (§3.2 case 8).")
        elif subcommand in _GIT_REWRITE_SUBS:
            return ("warn", f"dda evidenceguard: `git {subcommand}` rewrites history; recorded in lineage "
                            "— bound evals stay bound through the approvals index (N7).")
        elif subcommand == "commit" and any(a == "--amend" for a in subcommand_args):
            return ("warn", "dda evidenceguard: `git commit --amend` rewrites the approval/lock commit; "
                            "recorded in lineage — bound evals stay bound through the approvals index (N7).")
    return None


def evidenceguard(ctx: Ctx) -> tuple[dict, int]:
    human_only_result = human_only_block(ctx)
    if human_only_result:
        return human_only_result
    if is_clean_dda(ctx):
        return allow()
    view = ctx.view
    code = "\n".join(view.texts) if ctx.tool in CODE_TOOLS else ""
    gv = _git_op_verdict(code) if code else None
    if gv is not None:
        verdict_kind, verdict_message = gv
        if verdict_kind == "block":
            return block(verdict_message)
        # Rewrite op (rebase, amend, update-ref, filter-branch): allow but
        # leave a lineage event so the rewrite stays visible to the gates.
        try:
            from . import lineage as _lineage, lockstate as _lockstate
            spec_lock_record = _lockstate.read_lock(ctx.wd) or {}
            _lineage.stage_event(ctx.wd, "git-rewrite",
                                 lock_hash=spec_lock_record.get("lock_hash") or "",
                                 version=spec_lock_record.get("version") or 0,
                                 command=code[:300], note=verdict_message)
        except DdaError:
            return block("dda evidenceguard: cannot record the history rewrite in lineage "
                         "(chains unverifiable); refusing to proceed (§3.2 case 8).")
        return allow()
    if code and re.search(r"\bgit\b[^\n;&|]*\b(?:add|commit)\b", code) and "approvals" in view.blob \
            and any(t.startswith("approvals") for t in analysis_refs(view)):
        return block("dda evidenceguard: approval files record your chat yes and are committed by `dda approve` "
                     "in your own terminal (§4.5); an agent commit of approvals/ would be a forgery.")
    has_write_intent, targets = write_targets(view)
    if not has_write_intent:
        return allow()
    if targets is not None:
        analysis_tails = {t2 for t in targets for t2 in [analysis_tail(t)] if t2 is not None}
        home_spellings = _home_spellings()
        home_hits = [t for t in targets if any(under(t, h) for h in home_spellings)]
        plugin_hits = [t for t in targets if any(under(t, canonical_path(REPO_ROOT).lower() + s)
                                                 for s in ("/hooks", "/scripts"))]
    else:
        analysis_tails = analysis_refs(view)
        home_hits = protected_home_mentioned(view)
        plugin_hits = plugin_code_mentioned(view)
    if home_hits:
        return block("dda evidenceguard: the dda home (session bindings, heads mirror, lock-state cache, logs) is "
                     "written only by dda and its hooks (§6.2). A bound agent never touches it (and never runs "
                     "`dda release`/`dda abandon` itself — those are human-only); ask the user.")
    if plugin_hits:
        return block("dda evidenceguard: the dda plugin's hooks and scripts are read-only in a bound session.")
    if targets is not None:
        # M5 default-deny: in a bound session only the explicit workdir
        # allowlist is agent-writable. Reads never arrive with write
        # intent; `dda` subcommands pass through above.
        from .matching import workdir_rel, workdir_writable
        workdir_root = canonical_path(str(ctx.wd.root))
        disallowed_targets = sorted({t for t in targets
                         if (lambda r: r is not None and not workdir_writable(r))(workdir_rel(workdir_root, t))})
        if disallowed_targets:
            try:
                display_path = os.path.relpath(disallowed_targets[0], workdir_root)
            except ValueError:
                display_path = disallowed_targets[0]
            return block(f"dda evidenceguard: {display_path} is not on the agent-writable allowlist "
                         "(default-deny, §6.2). Agent-writable: .analysis/spec.md, .analysis/notes/, "
                         "derived/, outputs/, reports/, definitions/proposals/, evals/ — everything else "
                         "is written by its named writer or via `dda`.")
    disallowed_tails = sorted(t for t in analysis_tails if not agent_writable(t))
    if disallowed_tails:
        display_path = ", ".join(".analysis/" + t if t else ".analysis/" for t in disallowed_tails[:4])
        return block(f"dda evidenceguard: {display_path} is evidence written only by its named writer (§6.2 table: "
                     "dda lock, runlog, the kernel, a human). The agent may write spec.md, wayfinder.md, "
                     "variants/<id> (until first run), answer.md, reviews/self/, notes/, kernel.yaml.")
    if targets is None:
        # M5 default-deny, unparseable-target backstop: a write-intent call
        # whose exact targets cannot be parsed may write anything it
        # mentions, so every mentioned under-workdir path must allowlist.
        from .matching import workdir_rel as _wrel, workdir_writable as _ww
        workdir_root = canonical_path(str(ctx.wd.root))
        disallowed_mentions = sorted({p for p in view.paths
                              if (lambda r: r is not None and r != "" and not _ww(r))(_wrel(workdir_root, p))})
        if disallowed_mentions:
            try:
                display_path = os.path.relpath(disallowed_mentions[0], workdir_root)
            except ValueError:
                display_path = disallowed_mentions[0]
            return block(f"dda evidenceguard: {display_path} is not on the agent-writable allowlist "
                         "(default-deny, §6.2). Agent-writable: .analysis/spec.md, .analysis/notes/, "
                         "derived/, outputs/, reports/, definitions/proposals/, evals/ — everything else "
                         "is written by its named writer or via `dda`.")
    frozen_tails = sorted(t for t in analysis_tails if _frozen_variant(ctx, t))
    if frozen_tails:
        return block(f"dda evidenceguard: {frozen_tails[0]} is frozen after its first run (§4.3). "
                     "Copy it to a new variant id instead.")
    return allow()


# ---------- rawguard (§6.3) ----------

def rawguard(ctx: Ctx) -> tuple[dict, int]:
    human_only_result = human_only_block(ctx)
    if human_only_result:
        return human_only_result
    if is_clean_dda(ctx):
        return allow()
    has_write_intent, targets = write_targets(ctx.view)
    if not has_write_intent:
        return allow()
    for alias, locator in ctx.roots.items():
        for root_path in locator.get("paths") or []:
            writes_to_root, _ = written_paths_under(ctx.view, root_path)
            if writes_to_root:
                return block(f"dda rawguard: this call may write, move, or delete inside data root '{alias}'. "
                             "Raw data is immutable; write derived data to derived/ (§6.3).")
    snapshots_dir = canon(str(ctx.wd.root / "derived" / "snapshots"))
    candidate_paths = targets if targets is not None else ctx.view.paths
    for candidate_path in candidate_paths:
        if under(candidate_path, snapshots_dir) and candidate_path != snapshots_dir and os.path.exists(candidate_path):
            return block("dda rawguard: snapshot files in derived/snapshots/ are never overwritten in place; "
                         "write a new snapshot (§6.3, §10.3).")
    return allow()


# ---------- defguard (§6.4) ----------

def defguard(ctx: Ctx) -> tuple[dict, int]:
    human_only_result = human_only_block(ctx)
    if human_only_result:
        return human_only_result
    if is_clean_dda(ctx):
        return allow()
    has_write_intent, targets = write_targets(ctx.view)
    if not has_write_intent:
        return allow()
    definitions_dir = canon(str(ctx.wd.definitions))
    proposals_dir = definitions_dir + "/proposals"
    candidate_paths = targets if targets is not None else ctx.view.paths
    disallowed_paths = [p for p in candidate_paths if under(p, definitions_dir) and not under(p, proposals_dir)]
    if targets is None and not disallowed_paths and re.search(r"(?:^|[^a-z0-9_.\-])definitions/(?!proposals(?:/|\b))", ctx.view.blob):
        disallowed_paths = ["definitions/"]
    if disallowed_paths:
        return block("dda defguard: definitions/ is the human-owned registry (§7). Propose new or changed "
                     "definitions in definitions/proposals/; a human merges and bumps the version.")
    return allow()


# ---------- footercheck (§6.5) ----------

def _patched_content(path: str, tool_input: dict) -> str | None:
    old_text, new_text = tool_input.get("old_string"), tool_input.get("new_string")
    if not isinstance(old_text, str) or not isinstance(new_text, str):
        return None
    try:
        with open(path, "r", encoding="utf-8", newline="") as target_file:
            current_text = target_file.read()
    except FileNotFoundError:
        return None
    if old_text not in current_text:
        return ""
    return current_text.replace(old_text, new_text) if tool_input.get("replace_all") else current_text.replace(old_text, new_text, 1)


def _publish_channels(ctx: Ctx) -> dict:
    try:
        from . import yamlsub
        workdir_config = yamlsub.load_file(ctx.wd.config_path)
    except Exception:
        return {}
    channels = workdir_config.get("publish_channels") if isinstance(workdir_config, dict) else None
    return channels if isinstance(channels, dict) else {}


def footercheck(ctx: Ctx) -> tuple[dict, int]:
    human_only_result = human_only_block(ctx)
    if human_only_result:
        return human_only_result
    if is_clean_dda(ctx):
        return allow()
    reports_dir = canon(str(ctx.wd.root / "reports"))
    answer_path = canon(str(ctx.wd.analysis / "answer.md"))
    view = ctx.view
    if ctx.tool in FILE_WRITERS:
        target_path = view.target_path()
        if target_path and (under(target_path, reports_dir) and target_path.endswith(".md") or target_path == answer_path):
            if ctx.tool == "write_file":
                content = ctx.tool_input.get("content")
            else:
                content = _patched_content(target_path, ctx.tool_input)
                if content == "":
                    return allow()  # old_string absent: the patch fails on its own
            if not isinstance(content, str):
                return block("dda footercheck: cannot compute the patched report text; write the whole file with "
                             "write_file so the footer can be checked.")
            problems = footer.check(ctx.wd, content, short=(target_path == answer_path))
            if problems:
                return block("dda footercheck: provenance footer check failed (§8):\n  - " + "\n  - ".join(problems)
                             + "\n`dda footer` prints a skeleton with the recomputable fields filled in.")
            return allow()
    elif ctx.tool in CODE_TOOLS:
        writes_reports, _ = written_paths_under(view, str(ctx.wd.root / "reports"))
        writes_answer, _ = written_paths_under(view, str(ctx.wd.analysis / "answer.md"))
        if writes_reports or writes_answer:
            return block("dda footercheck: write reports and answer.md with write_file or patch so the provenance "
                         "footer can be checked (§6.5).")
    channels = _publish_channels(ctx)
    if channels:
        inner_tools = view.inner_tool_names()
        matched_channel = None
        for channel_name, channel_config in channels.items():
            if not isinstance(channel_config, dict):
                continue
            if any(re.search(p, n) for p in channel_config.get("tool_patterns") or [] for n in inner_tools) or \
                    any(view.mentions_path(p) for p in channel_config.get("paths") or []):
                matched_channel = channel_name
                break
        if matched_channel and _carries_workdir_report(ctx):
            spec_lock_record = lockstate.read_lock(ctx.wd) or {}
            if spec_lock_record.get("tier") != "PUBLISH":
                return block(f"dda footercheck: publishing this workdir's report through '{matched_channel}' needs tier PUBLISH "
                             "and a verified human sign-off. Raise the tier (amendment) and get sign-off first.")
            return block(f"dda footercheck: publishing through '{matched_channel}' needs a verified human sign-off for this "
                         "report hash; verify it with `dda approved signoff <hash>` — until the report gate "
                         "lands, publish stays parked.")
    return allow()


def _carries_workdir_report(ctx: Ctx) -> bool:
    view = ctx.view
    if view.mentions_path(str(ctx.wd.root / "reports")) or view.mentions_path(str(ctx.wd.analysis / "answer.md")):
        return True
    try:
        spec_lock_record = lockstate.read_lock(ctx.wd)
    except DdaError:
        return True
    if spec_lock_record and spec_lock_record["lock_hash"][:12] in view.blob:
        return True
    reports_dir = ctx.wd.root / "reports"
    if reports_dir.is_dir():
        for report_path in reports_dir.glob("*.md"):
            if re.search(rf"(?<![a-z0-9_\-]){re.escape(report_path.stem.lower())}(?![a-z0-9_\-])", view.blob) and len(report_path.stem) >= 6:
                return True
    return False


# ---------- runlog (§6.6) ----------

_SECRET_RES = [
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth)[a-z0-9_]*\s*[=:]\s*)(['\"]?)[^\s'\";&]+"),
     r"\1\2<redacted>"),
    (re.compile(r"(?i)(bearer\s+)[a-z0-9._\-~+/]+=*"), r"\1<redacted>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "<redacted-jwt>"),
    (re.compile(r"([a-z][a-z0-9+.\-]*://[^:/\s@]+:)[^@\s]+@", re.IGNORECASE), r"\1<redacted>@"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"\b(?:ghp|gho|ghs|github_pat|sk|xox[abp])[-_][A-Za-z0-9_\-]{16,}\b"), "<redacted-token>"),
]


def scrub(text: str) -> str:
    for pattern, replacement in _SECRET_RES:
        text = pattern.sub(replacement, text)
    return text


def _run_text(ctx: Ctx, aliases: set[str]) -> str | None:
    if ctx.tool == "terminal":
        return ctx.tool_input.get("command") if isinstance(ctx.tool_input.get("command"), str) else None
    if ctx.tool == "execute_code":
        return ctx.tool_input.get("code") if isinstance(ctx.tool_input.get("code"), str) else None
    if aliases and connector_aliases(ctx.view, ctx.roots):
        import json
        return json.dumps(ctx.tool_input, sort_keys=True)
    return None


def write_blob(workdir: Workdir, text: str) -> tuple[str, str]:
    body = scrub(text)
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    blobs_path = ledger.blobs_dir(workdir)
    blobs_path.mkdir(parents=True, exist_ok=True)
    blob_path = blobs_path / body_hash
    if not blob_path.exists():
        temp_blob_path = blobs_path / f".{body_hash}.{os.getpid()}.tmp"
        with open(temp_blob_path, "w", encoding="utf-8", newline="\n") as blob_file:
            blob_file.write(body)
        try:
            os.replace(temp_blob_path, blob_path)
        except OSError:
            try:
                os.unlink(temp_blob_path)
            except OSError:
                pass
    return body_hash, f"runs/blobs/{body_hash}"


_BLOCKED_EXACT = ("block", "blocked")
_BLOCK_WORD_RE = re.compile(r"\bblock(?:ed|ing)?\b")


def _status_is_blocked(v) -> bool:
    return isinstance(v, str) and v.strip().lower() in _BLOCKED_EXACT


def _result_body_blocked(result_body) -> bool:
    """A tool-result body (dict or its JSON string) naming a block.

    Hermes delivers the result as a JSON *string*; a blocked call's body is
    `{"error": <block message>}`. Plain tool errors (status "error", no
    block marker) never count: the tool ran, the call was not blocked.
    """
    if isinstance(result_body, str):
        stripped_body = result_body.strip()
        if not stripped_body.startswith("{"):
            return False
        try:
            result_body = json.loads(stripped_body)
        except Exception:
            return False
    if not isinstance(result_body, dict):
        return False
    if result_body.get("blocked") is True:
        return True
    for key in ("status", "action", "decision", "outcome"):
        if _status_is_blocked(result_body.get(key)):
            return True
    error_text = result_body.get("error")
    return isinstance(error_text, str) and bool(_BLOCK_WORD_RE.search(error_text.lower()))


def _was_blocked(payload: dict) -> bool:
    """post_tool_call fired but the tool never ran (a sibling hook blocked it).

    Real Hermes shape (`_blocked_tool_result` → post hook → shell-hook
    payload): the block signal is `extra.status == "blocked"` ("block" never
    occurs on the wire) and `extra.result` is the JSON *string*
    `{"error": msg}`. Older/synthetic payloads may carry top-level
    `blocked: true` or a dict result body — those still count. A blocked
    call is logged kind=blocked and exposure ignores it.

    `extra.status` is authoritative when present: a tool that ran and
    reported `status == "error"` (e.g. `BlockingIOError`, or user code that
    raised on the word "blocked") is a tool error, not a blocked call, even
    if the error text contains a block-like word. Only when `extra` carries
    no status do the result-body / error-text fallbacks apply.
    """
    if not isinstance(payload, dict):
        return False
    if payload.get("blocked") is True:
        return True
    extra = payload.get("extra")
    if isinstance(extra, dict) and "status" in extra:
        return _status_is_blocked(extra.get("status"))
    for key in ("decision", "hook_decision", "hook_action", "outcome", "status", "action"):
        if _status_is_blocked(payload.get(key)):
            return True
    if isinstance(extra, dict):
        if extra.get("blocked") is True:
            return True
        for key in ("decision", "hook_decision", "hook_action", "outcome", "status", "action"):
            if _status_is_blocked(extra.get(key)):
                return True
        for result_key in ("tool_result", "result", "tool_output", "output", "function_result"):
            if _result_body_blocked(extra.get(result_key)):
                return True
    for result_key in ("tool_result", "result", "tool_output", "output"):
        if _result_body_blocked(payload.get(result_key)):
            return True
    error_text = payload.get("error")
    return (isinstance(error_text, str) and "dda" in error_text.lower()
            and bool(_BLOCK_WORD_RE.search(error_text.lower())))


def runlog(ctx: Ctx) -> tuple[dict, int]:
    """Side effect only: never blocks (busy logs spill, §4.4)."""
    aliases = referenced_aliases(ctx.view, ctx.roots) if ctx.tool not in FILE_WRITERS else set()
    base_fields = {"session": ctx.session, "tool": ctx.tool, "call": ctx.call_id}
    if ctx.binding.get("parent"):
        base_fields["parent"] = ctx.binding["parent"]
    if ctx.event == "post_tool_call":
        subcommand_words = dda_subcommand(ctx) if is_clean_dda(ctx) else []
        variant = None
        if "--variant" in subcommand_words and subcommand_words.index("--variant") + 1 < len(subcommand_words):
            variant = subcommand_words[subcommand_words.index("--variant") + 1]
        if _was_blocked(ctx.payload):
            kind, aliases = "blocked", set()
        elif subcommand_words[:1] == ["meta"]:
            kind = "meta"
        elif subcommand_words[:1] == ["run"]:
            # D1a: only a real `--variant <id>` run is a data read. A bare
            # `dda run` is refused by argparse before it can open anything,
            # and `--help` reads no data, so neither may log kind=data (an
            # orphan with an empty variant then poisons G6).
            if variant and not any(f in ("-h", "--help") for f in subcommand_words[1:]):
                kind = "data"
                try:
                    spec_lock_record = lockstate.read_lock(ctx.wd) or {}
                    aliases = set(spec_lock_record.get("aliases") or [])
                except DdaError:
                    pass
            else:
                kind, aliases = "other", set()
        elif subcommand_words:
            kind, aliases = "other", set()
        else:
            kind = "data" if aliases else "other"
        done_record = {"type": "done", **base_fields, "aliases": sorted(aliases), "kind": kind, "variant": variant}
        command_text = _run_text(ctx, aliases)
        if command_text:
            code_hash, blob_relpath = write_blob(ctx.wd, command_text)
            done_record["code_hash"], done_record["blob"] = code_hash, blob_relpath
        chain.append(ledger.runs_log(ctx.wd), done_record, spill_on_busy=True)
    else:
        chain.append(ledger.runs_log(ctx.wd), {"type": "seen", **base_fields, "aliases": sorted(aliases)}, spill_on_busy=True)
    heartbeat(ctx, "logged", spill=True)
    return allow()


def unbound_runlog(payload: dict) -> None:
    """Unbound session: log declared-root matches of ACTIVE workdirs (and writes into their .analysis/)
    to the unbound-access log. Never blocks, never raises to the caller."""
    from .binding import read_registry
    if (payload.get("hook_event_name") or "pre_tool_call") != "pre_tool_call":
        return
    active_workdirs = read_registry()["workdirs"]
    if not active_workdirs:
        return
    tool = payload.get("tool_name") or ""
    raw_tool_input = payload.get("tool_input")
    from .hookentry import is_clean_dda_invocation
    if is_clean_dda_invocation(tool, raw_tool_input) and _dda_words(raw_tool_input)[:1] == ["start"]:
        return  # `dda start` binds and never opens a data root
    view = ToolView(tool, raw_tool_input if isinstance(raw_tool_input, dict) else {"value": raw_tool_input}, payload.get("cwd"))
    matches, writes = [], []
    has_write_intent, write_target_paths = write_targets(view)
    for workdir_id, workdir_entry in sorted(active_workdirs.items()):
        roots = resolve_roots(workdir_entry.get("roots") or {}, Path(workdir_entry["path"]))
        matched_aliases = referenced_aliases(view, roots) if tool not in FILE_WRITERS else set()
        matches += [{"workdir_id": workdir_id, "workdir": workdir_entry["path"], "alias": a} for a in sorted(matched_aliases)]
        if has_write_intent:
            writes_analysis, paths = written_paths_under(view, str(Path(workdir_entry["path"]) / ".analysis"))
            if writes_analysis:
                writes.append({"workdir_id": workdir_id, "workdir": workdir_entry["path"], "paths": paths[:5]})
    if not matches and not writes:
        return
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    unbound_record = {"type": "unbound", "session": payload.get("session_id"), "tool": tool, "call": extra.get("tool_call_id"),
           "matches": matches}
    if writes:
        unbound_record["analysis_writes"] = writes
    chain.append(ledger.unbound_log(), unbound_record, spill_on_busy=True)


HOOKS = {
    "lockguard": lockguard,
    "evidenceguard": evidenceguard,
    "rawguard": rawguard,
    "defguard": defguard,
    "footercheck": footercheck,
}


def run_bound(hook: str, payload: dict, binding: dict) -> tuple[dict, int]:
    ctx = Ctx(hook, payload, binding)
    if hook == "runlog":
        return runlog(ctx)
    return finish(ctx, HOOKS[hook](ctx))


__all__ = ["run_bound", "unbound_runlog", "scrub", "HOOKS", "resolve_roots"]
