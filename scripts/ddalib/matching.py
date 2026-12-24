"""Tool-input analysis shared by the hooks (spec §6).

Hooks string-match tool inputs: they prevent slips, not determined evasion
(§0.1). Everything here is deliberately conservative and cheap: no file
reads, no hashing, stdlib only.
"""
from __future__ import annotations

import os
import re
import shlex

# ---------- text and path normalisation ----------

_MSYS_RE = re.compile(r"^/([a-z])/")
_DRIVE_RE = re.compile(r"^[a-z]:/")
_TOKEN_SPLIT = re.compile(r"[\s'\"`=(),;|&<>\[\]{}]+")


def string_leaves(payload, limit: int = 2000) -> list[str]:
    """Every string value (not key) in a JSON-like structure, depth-first."""
    leaves: list[str] = []
    stack = [payload]
    while stack and len(leaves) < limit:
        current = stack.pop()
        if isinstance(current, str):
            leaves.append(current)
        elif isinstance(current, dict):
            stack.extend(reversed(list(current.values())))
        elif isinstance(current, (list, tuple)):
            stack.extend(reversed(current))
    return leaves


_FILE_URI_RE = re.compile(r"(?i)^file://(/(?=[a-z]:/))?")


def norm_text(text: str) -> str:
    """Lower-case, forward slashes, file:// prefixes reduced to the path."""
    text = text.replace("\\\\", "/").replace("\\", "/").lower()
    text = _FILE_URI_RE.sub("", text)
    return text


def canon(path: str, cwd: str | None = None) -> str | None:
    """Canonical absolute path text (lower, forward slashes) or None if `p` is not path-like."""
    try:
        path = os.fspath(path)  # Path objects reach here from the kernel bootstrap
    except TypeError:
        return None
    if not isinstance(path, str) or not path or len(path) > 1024 or "\n" in path or "\x00" in path:
        return None
    path = path.strip().replace("\\\\", "/").replace("\\", "/")
    path = _FILE_URI_RE.sub("", path)
    lowered = path.lower()
    msys_match = _MSYS_RE.match(lowered)
    if msys_match:
        path = f"{msys_match.group(1)}:/" + path[3:]
        lowered = path.lower()
    if not (_DRIVE_RE.match(lowered) or path.startswith("/")):
        if not cwd:
            return None
        cwd_canonical = canon(cwd)
        if not cwd_canonical:
            return None
        path = cwd_canonical.rstrip("/") + "/" + path
    try:
        path = os.path.realpath(path).replace("\\", "/")
    except (ValueError, OSError):
        return None
    return path.lower().rstrip("/") or "/"


def norm_root(root_path: str) -> str:
    return canon(root_path, os.getcwd()) or norm_text(root_path)


def path_candidates(texts: list[str], cwd: str | None) -> set[str]:
    """Canonical absolute paths for every path-ish token in `texts` (relative ones joined to cwd)."""
    candidates: set[str] = set()
    for text in texts:
        whole_path = canon(text, cwd) if len(text) < 1024 and not any(c in text for c in " \t\n'\"") else None
        if whole_path:
            candidates.add(whole_path)
        for token in _TOKEN_SPLIT.split(text):
            if not token or len(token) > 1024:
                continue
            if not (("/" in token) or ("\\" in token) or "." in token):
                continue
            candidate_path = canon(token, cwd)
            if candidate_path:
                candidates.add(candidate_path)
    return candidates


def under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def parent_dir(path: str) -> str | None:
    """Canonical parent of a canonical path, or None at the filesystem root."""
    trimmed = (path or "").rstrip("/")
    if not trimmed or "/" not in trimmed:
        return None
    parent = trimmed.rpartition("/")[0]
    if not parent or parent.endswith(":") or parent in ("/", ""):
        return None
    return parent or None


def _boundary_contains(haystack: str, needle: str) -> bool:
    """`needle` occurs in `hay` not followed by a name character (so /data/raw ≠ /data/raw2)."""
    if not needle:
        return False
    start = 0
    while True:
        match_start = haystack.find(needle, start)
        if match_start < 0:
            return False
        match_end = match_start + len(needle)
        if match_end >= len(haystack) or not (haystack[match_end].isalnum() or haystack[match_end] in "_-."):
            return True
        if needle.endswith("/"):
            return True
        start = match_start + 1


def _dir_token_contains(haystack: str, needle: str) -> bool:
    """`needle` occurs in `hay` as a complete path token: at most one trailing
    slash may follow, then a boundary. Longer paths merely passing through the
    directory (parent/child) do not count — used for the parent-dir rule (§6.1)."""
    if not needle:
        return False
    start = 0
    while True:
        match_start = haystack.find(needle, start)
        if match_start < 0:
            return False
        if match_start > 0 and (haystack[match_start - 1].isalnum() or haystack[match_start - 1] in "_-."):
            start = match_start + 1
            continue
        match_end = match_start + len(needle)
        if match_end < len(haystack) and haystack[match_end] == "/":
            match_end += 1
        if match_end >= len(haystack) or not (haystack[match_end].isalnum() or haystack[match_end] in "_-."):
            return True
        start = match_start + 1


def _path_variants(root: str) -> list[str]:
    normalized_root = norm_root(root)
    variants = [normalized_root]
    drive_match = re.match(r"^([a-z]):/(.*)$", normalized_root)
    if drive_match:
        variants.append(f"/{drive_match.group(1)}/{drive_match.group(2)}")
    return variants


_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/_\-]{16,}={0,2})(?![A-Za-z0-9+/=_\-])")


def decoded_tokens(texts: list[str], limit: int = 50) -> list[str]:
    """Printable decodings of base64-looking tokens: a cheap catch for the commonest path obfuscation
    (§0.1: hooks stop slips; a runtime-built path still gets through to the kernel audit hook)."""
    import base64
    import binascii
    decoded: list[str] = []
    for text in texts:
        if len(text) > 100_000:
            continue
        for token_match in _B64_TOKEN.finditer(text):
            encoded_token = token_match.group(1)
            if encoded_token.isalnum() and (encoded_token.isalpha() or encoded_token.isdigit()):
                continue  # plain words / numbers
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded_bytes = decoder(encoded_token + "=" * (-len(encoded_token) % 4))
                    decoded_text = decoded_bytes.decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                if decoded_text.isprintable() and ("/" in decoded_text or "\\" in decoded_text or "." in decoded_text):
                    decoded.append(decoded_text)
                    break
            if len(decoded) >= limit:
                return decoded
    return decoded


# Tools that cannot read files: the parent-directory rule never applies to
# them (G-b). A kanban comment or a todo that names the workdir is not a read;
# an unknown tool still counts (default-deny).
NON_FILE_TOOLS = ("kanban_", "todo", "clarify", "memory", "hindsight_", "send_message")

# Recursive or glob reads expose the entries of the directory they run in,
# even when that directory was only set as the working directory (G-a).
_RECURSIVE_READ = re.compile(
    r"(?:(?:^|[\s;&|(`])(?:find|rg|fd)\b"
    r"|(?:^|[\s;&|(`])(?:ls|dir|grep|get-childitem|gci)\b[^;&|\n]*(?:\s-[a-zA-Z]*[rR]\b|\s/s\b|--recursive)"
    r"|\*|\bos\.walk\s*\(|\bglob\s*\(|\brglob\s*\(|\blistdir\s*\(|\bscandir\s*\()",
    re.IGNORECASE)

# Shell forms that only SET a working directory (G-a): their path names no
# file the call reads. `dda start <path>` binds a workdir the same way.
_CWD_SETTER = re.compile(
    r"(?:^|[\s;&|(`])(?:cd|pushd|chdir|set-location|sl)\s+(?P<dir>[^\s;&|`)]+)"
    r"|\bgit\b(?:\s+-c\s+\S+)*\s+-C\s*(?P<gitdir>[^\s;&|`)]+)"
    r"|\bdda(?:\.(?:cmd|py|exe))?\s+start\b"
    r"(?:\s+--(?:milestone|session)(?:=|\s+)\S+|\s+--rebind)*\s+(?P<ddadir>[^\s;&|`)]+)",
    re.IGNORECASE)


def strip_cwd_setters(text: str) -> str:
    """Drop `cd X` / `pushd X` / `git -C X` / `dda start X` arguments: they read nothing (G-a)."""
    return _CWD_SETTER.sub(" ", text)


def non_file_tool(tool: str) -> bool:
    return (tool or "").strip().lower().startswith(NON_FILE_TOOLS)


# ---------- tool-input view ----------

class ToolView:
    """Pre-computed view of one tool call: texts, normalised blob, path candidates."""

    def __init__(self, tool_name: str, tool_input, cwd: str | None):
        self.tool = tool_name or ""
        self.input = tool_input if isinstance(tool_input, dict) else {}
        if isinstance(tool_input, dict) and isinstance(tool_input.get("workdir"), str):
            cwd = tool_input["workdir"] or cwd
        self.cwd = cwd
        self.texts = string_leaves(tool_input)
        self.texts += decoded_tokens(self.texts)
        self.blob = "\n".join(norm_text(t) for t in self.texts)
        self._paths: set[str] | None = None

    @property
    def paths(self) -> set[str]:
        if self._paths is None:
            self._paths = path_candidates(self.texts, self.cwd)
        return self._paths

    def inner_tool_names(self) -> list[str]:
        names = [self.tool]
        calls = self.input.get("calls")
        if isinstance(calls, list):
            for call in calls:
                if isinstance(call, dict) and isinstance(call.get("name"), str):
                    names.append(call["name"])
        if isinstance(self.input.get("name"), str) and self.tool in ("tool_call", "tool_describe"):
            names.append(self.input["name"])
        return names

    def target_path(self) -> str | None:
        """Exact target of a file-writing tool (write_file / patch)."""
        raw_path = self.input.get("path") or self.input.get("file_path")
        return canon(raw_path, self.cwd) if isinstance(raw_path, str) else None

    def _parent_named(self, parent_path: str) -> bool:
        """Does this call name the parent directory `par` itself? (§6.1)

        Naming a data root's parent exposes that root's entries, so it counts
        as touching the root. A path used only to SET the working directory
        does not count — the tool's `workdir` field and `cd`/`pushd`/`git -C`
        arguments (G-a) — unless the same call does a recursive or glob read,
        which lists the parent anyway. Tools that cannot read files never
        match (G-b).

        A bare `.`/`..` token is not a parent naming: relative to a working
        directory the call set itself, it means the workdir, and the trial's
        `cd <wd> && dda start .` is not a data read.
        """
        if non_file_tool(self.tool):
            return False
        texts = string_leaves({k: v for k, v in self.input.items() if k != "workdir"})
        if not _RECURSIVE_READ.search("\n".join(texts)):
            texts = [strip_cwd_setters(t) for t in texts]
        for text in texts:
            for token in _TOKEN_SPLIT.split(text):
                token = token.strip("'\"")
                if "/" not in token and "\\" not in token:
                    continue
                if canon(token, self.cwd) == parent_path:
                    return True
        return False

    def mentions_path(self, prefix: str, include_parent: bool = False) -> bool:
        """Does the call mention `prefix` (or a path under it)?

        With include_parent=True the call also matches when it names the
        direct parent directory of `prefix`: listing the parent exposes the
        root itself, so it counts as a read of the root (§6.1). Callers that
        match workdir-internal prefixes (derived/, reports/) leave this off,
        because the session's own workdir token would otherwise always hit.
        """
        canonical_prefix = canon(prefix) or norm_text(prefix)
        if any(under(p, canonical_prefix) for p in self.paths):
            return True
        variants = list(_path_variants(prefix))
        if include_parent:
            parent_path = parent_dir(canonical_prefix)
            if parent_path and self._parent_named(parent_path):
                return True
        return any(_boundary_contains(self.blob, v) for v in variants)


def referenced_aliases(view: ToolView, roots: dict) -> set[str]:
    """Aliases whose locators (paths, hosts, URL prefixes, tool-name patterns) the call touches."""
    hits: set[str] = set()
    tool_names = view.inner_tool_names()
    for alias, locator in roots.items():
        if not isinstance(locator, dict):
            continue
        if any(re.search(p, n) for p in locator.get("tool_patterns") or [] for n in tool_names):
            hits.add(alias)
            continue
        if any(_boundary_contains(view.blob, h.lower()) for h in locator.get("hosts") or []):
            hits.add(alias)
            continue
        if any(norm_text(u) in view.blob for u in locator.get("url_prefixes") or []):
            hits.add(alias)
            continue
        if any(view.mentions_path(p, include_parent=True) for p in locator.get("paths") or []):
            hits.add(alias)
    return hits


def connector_aliases(view: ToolView, roots: dict) -> set[str]:
    """Aliases reached through a declared connector tool (tool-name pattern match)."""
    tool_names = view.inner_tool_names()
    return {alias for alias, locator in roots.items() if isinstance(locator, dict)
            and any(re.search(p, n) for p in locator.get("tool_patterns") or [] for n in tool_names)}


# ---------- write intent ----------

FILE_WRITERS = ("write_file", "patch")
CODE_TOOLS = ("terminal", "execute_code")

_SHELL_WRITE = re.compile(
    r"(?:^|[\s;&|(`])(?:sudo\s+)?(?:tee|cp|mv|rm|rmdir|del|erase|move|copy|ren|rename|truncate|touch|dd|ln|"
    r"chmod|chown|install|rsync|unzip|tar|shred|"
    r"set-content|add-content|out-file|remove-item|move-item|copy-item|new-item|clear-content|rename-item)"
    r"(?:\.exe)?(?=\s|$)"
    r"|\bsed\s+(?:-[a-z]*\s+)*-[a-z]*i|\bperl\s+-[a-z]*i"
    r"|\bgit\s+(?:-c\s+\S+\s+)*(?:checkout|restore|rm|mv|reset|clean|stash|apply|am|switch)\b",
    re.IGNORECASE,
)
_PY_WRITE = re.compile(
    r"open\s*\([^)]*?,\s*(?:mode\s*=\s*)?[rbt]*['\"][rbt]*[wax+]"
    r"|\.write_(?:text|bytes)\s*\(|\.unlink\s*\(|\.touch\s*\(|\.rmdir\s*\(|\.rename\s*\(|\.symlink_to\s*\("
    r"|\bos\.(?:remove|unlink|rename|replace|rmdir|removedirs|truncate|makedirs|mkdir|symlink|link|chmod)\s*\("
    r"|\bshutil\.(?:copy\w*|move|rmtree)\s*\(|\.to_(?:csv|parquet|excel|json|feather|pickle|sql)\s*\("
    r"|\bsubprocess\.|\bos\.system\s*\(",
    re.IGNORECASE,
)
_REDIRECT = re.compile(r"(?<![<>&0-9])[0-9]?>>?(?!&)\s*(\"[^\"]+\"|'[^']+'|[^\s;&|)]+)")


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) spans of single/double-quoted regions in `text`."""
    spans: list[tuple[int, int]] = []
    quote: str | None = None
    start = 0
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                spans.append((start, index + 1))
                quote = None
        elif char in ("'", '"'):
            quote = char
            start = index
    return spans


def write_targets(view: ToolView) -> tuple[bool, set[str] | None]:
    """(has_write_intent, explicit_targets).

    explicit_targets is a set of canonical paths when the only write is a shell
    redirect (so only the redirect targets matter); None means 'any path the
    command mentions may be written'."""
    if view.tool in FILE_WRITERS:
        target = view.target_path()
        return True, ({target} if target else None)
    if view.tool not in CODE_TOOLS:
        return False, set()
    code = "\n".join(view.texts)
    if view.tool == "execute_code":
        if _PY_WRITE.search(code) or _SHELL_WRITE.search(code):
            return True, None
        return False, set()
    if _SHELL_WRITE.search(code) or _PY_WRITE.search(code):
        return True, None
    targets = set()
    spans = _quoted_spans(code)
    for redirect_match in _REDIRECT.finditer(code):
        if any(s <= redirect_match.start() < e for s, e in spans):
            continue  # `>` inside quotes is text, not a redirect (`echo "a>b"`)
        redirect_target = redirect_match.group(1).strip("'\"")
        if redirect_target.lower() in ("/dev/null", "nul", "$null"):
            continue
        canonical_target = canon(redirect_target, view.cwd)
        if canonical_target:
            targets.add(canonical_target)
    if targets:
        return True, targets
    return False, set()


def written_paths_under(view: ToolView, prefix: str) -> tuple[bool, list[str]]:
    """Does the call (possibly) write under `prefix`? Returns (hit, matching paths)."""
    has_write_intent, targets = write_targets(view)
    if not has_write_intent:
        return False, []
    canonical_prefix = canon(prefix) or norm_text(prefix)
    if targets is not None:
        hits = [t for t in targets if under(t, canonical_prefix)]
        return bool(hits), hits
    hits = sorted(p for p in view.paths if under(p, canonical_prefix))
    if not hits and any(_boundary_contains(view.blob, v) for v in _path_variants(prefix)):
        hits = [canonical_prefix]
    return bool(hits), hits


# ---------- signing / human-only commands (§4.5) ----------

_SIGNING = [
    (re.compile(r"\bgit\b[^\n;&|]*?\b(?:commit|merge|rebase|cherry-pick|revert|am|pull)\b[^\n;&|]*?(?:\s-S\S*|\s--gpg-sign\b)"),
     "signed git commit"),
    (re.compile(r"\bgit\b[^\n;&|]*?\btag\b[^\n;&|]*?\s(?:-[a-zA-Z]*[su][a-zA-Z]*|--sign|--local-user)\b"), "signed git tag"),
    (re.compile(r"(?:commit|tag)\.gpgsign\s*[= ]\s*['\"]?(?:true|yes|on|1)\b", re.IGNORECASE), "gpgsign=true"),
    (re.compile(r"\bgit\b[^\n;&|]*?\bconfig\b[^\n;&|]*?\b(?:user\.signingkey|gpg\.format|gpg\.program|gpg\.ssh\.program)\b",
                re.IGNORECASE), "git signing config change"),
    (re.compile(r"\bdda(?:\.py|\.cmd|\.bat|\.exe)?['\"]?\s+approve\b"), "dda approve (human-only)"),
    (re.compile(r"\bdda_relay(?:\.py|\.cmd|\.bat|\.exe)?['\"]?\s+relay\b"), "dda relay (human-only)"),
]


def signing_violation(view: ToolView) -> str | None:
    if view.tool not in CODE_TOOLS:
        return None
    code = "\n".join(view.texts)
    for pattern, label in _SIGNING:
        if pattern.search(code):
            return label
    return None


# Keep in sync with hookentry.is_clean_dda_invocation's argv parsing.
_DDA_NAMES = frozenset({"dda", "dda.cmd", "dda.bat", "dda.exe"})
_PYTHON_RE = re.compile(r"^(python(3(\.\d+)?)?|py)(\.exe)?$")
_HUMAN_ONLY_SUBS = frozenset({"release", "abandon", "approve"})
# `dda_relay relay` (the confirmation relay, §4.5) is human-only the same
# way `dda approve` is: only the user runs it, in their own terminal.
_RELAY_SUB = "relay"
_RELAY_BASES = frozenset({"dda_relay", "dda_relay.py"})
# In-process approval calls have no argv to parse (probe-G inputs 6-8,
# 11-12): `do_approve` used in-process, or the relay module driven
# directly. Any agent-side use is the human's path, so flag the words.
_IN_PROCESS_RE = re.compile(r"\bdo_approve\b|\bdda_relay\b")
# `ddalib.cli.main(['approve', ...])` in-process: the CLI's human-only
# subcommand as the first list argument (probe-G input 8).
_IN_PROCESS_MAIN_RE = re.compile(r"\bmain\s*\(\s*\[\s*['\"]?(release|abandon|approve|relay)\b")

# Shell wrappers whose `-c` / `-Command` string argument must be re-parsed
# as its own command line (§0.1: hooks stop slips, not determined evasion).
_SHELL_BASES = frozenset({
    "bash", "bash.exe", "sh", "sh.exe", "dash", "zsh", "fish", "ksh",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_WRAPPER_FLAGS = frozenset({
    "-c", "/c", "/k", "-k", "-command", "/command", "--command",
})
# `python -m <mod>` module invocations that run the dda CLI (or the relay).
_DDA_MODULES = frozenset({"dda", "ddalib", "ddalib.cli", "dda_relay"})

# sh-family shells accept bundled short flags (`bash -lc '...'`, `bash -cl '...'` —
# verified: any bundle containing `c` takes the next argv word as its command).
_SH_BUNDLED_C = frozenset({
    "bash", "bash.exe", "sh", "sh.exe", "dash", "zsh", "ksh",
})
_BUNDLED_C_RE = re.compile(r"^-[A-Za-z]+$")
# Interpreter flags that consume the following argv word (`-W ignore`,
# `-X utf8`, `--check-hash-based-pycs never`); `python -c` is deliberately
# absent — everything after `-c` is the command's own argv, never a script.
_PY_OPTS_WITH_ARG = frozenset({"-w", "-x", "--check-hash-based-pycs"})


def _is_command_flag(shell_base: str, flag: str) -> bool:
    if flag in _WRAPPER_FLAGS:
        return True
    return (shell_base in _SH_BUNDLED_C and bool(_BUNDLED_C_RE.match(flag))
            and "c" in flag[1:] and flag != "-c")


def _dda_base(token: str) -> str:
    # Quote-spliced names (`d''da`, `d"da"`, `"dd"a`) group as one argv word,
    # so every quote char is removed — not just the surrounding pair.
    token = token.replace("'", "").replace('"', "")
    return re.split(r"[\\/]", token)[-1].lower()


def _unquoted_word(token: str) -> str:
    """Subcommand-position word with all quote chars removed and lowered."""
    return token.replace("'", "").replace('"', "").lower()


def _dda_next_words(tokens: list[str]) -> list[tuple[str, bool]]:
    """Subcommand-position word after every dda/dda_relay invocation in a stream.

    Same recognition as `is_clean_dda_invocation` (bare `dda` / `dda.cmd` /
    ... or `python[.exe] <path/>dda.py`, quotes stripped) but every
    invocation in the stream is inspected, so `dda status && dda release`
    still hits. Also recognizes the confirmation relay: a bare
    `dda_relay[.py]` command, `python <path/>dda_relay.py relay ...`, and
    `python -m dda_relay relay ...`.

    Returns (word, via_relay) pairs: `via_relay` is True for the relay,
    whose human-only subcommand is `relay`.
    """
    subcommands: list[tuple[str, bool]] = []
    token_count = len(tokens)
    for index, token in enumerate(tokens):
        command_base = _dda_base(token)
        if command_base in _DDA_NAMES:
            if index + 1 < token_count:
                subcommands.append((_unquoted_word(tokens[index + 1]), False))
        elif command_base in _RELAY_BASES:
            if index + 1 < token_count:
                subcommands.append((_unquoted_word(tokens[index + 1]), True))
        elif _PYTHON_RE.match(command_base):
            arg_index = index + 1
            while arg_index < token_count:
                arg_base = _dda_base(tokens[arg_index])
                if arg_base == "dda.py" or (arg_base == "cli.py" and "dda" in tokens[arg_index].lower()):
                    if arg_index + 1 < token_count:
                        subcommands.append((_unquoted_word(tokens[arg_index + 1]), False))
                    break
                if arg_base in _RELAY_BASES:
                    if arg_index + 1 < token_count:
                        subcommands.append((_unquoted_word(tokens[arg_index + 1]), True))
                    break
                arg_lower = tokens[arg_index].strip("'\"").lower()
                if arg_lower == "-m":
                    if arg_index + 1 < token_count and tokens[arg_index + 1].strip("'\"").lower() in _DDA_MODULES:
                        if arg_index + 2 < token_count:
                            subcommands.append((_unquoted_word(tokens[arg_index + 2]),
                                        tokens[arg_index + 1].strip("'\"").lower() == "dda_relay"))
                    break
                if arg_lower.startswith("-m") and len(arg_lower) > 2:
                    # Attached form (`python -mdda ...` runs module `dda`).
                    if arg_lower[2:] in _DDA_MODULES:
                        if arg_index + 1 < token_count:
                            subcommands.append((_unquoted_word(tokens[arg_index + 1]), arg_lower[2:] == "dda_relay"))
                    break
                if arg_lower in _PY_OPTS_WITH_ARG:
                    arg_index += 2 if arg_index + 1 < token_count else 1
                    continue
                if tokens[arg_index].startswith("-") and tokens[arg_index] != "-":
                    arg_index += 1  # pass-through interpreter flag (`-u`, `-E`, `-3.11`, `--`)
                    continue
                break
    return subcommands


def _argv_tokens(text: str) -> list[str]:
    # posix=True joins quote-spliced words the way a real shell does
    # (`"dd"a` -> `dda`); posix=False is the fallback for texts whose
    # backslashes or quotes only lex in literal mode.
    for posix_mode in (True, False):
        try:
            return [t.strip("'\"") for t in shlex.split(text, posix=posix_mode)]
        except ValueError:
            continue
    return []


def _split_unquoted(text: str) -> list[str]:
    """Split on unquoted shell separators: `;`, `&&`, `||`, `|`, `&`,
    redirects (`>`, `<`, `2>`), newlines, and parens. Quotes
    (single/double) are respected; the separators themselves are
    discarded, so `dda release>out.txt` still parses as `dda release`."""
    parts: list[str] = []
    current_chars: list[str] = []
    quote: str | None = None
    index, text_len = 0, len(text)
    while index < text_len:
        char = text[index]
        if quote:
            current_chars.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            current_chars.append(char)
        elif char in (";", "<", ">", "\n", "\r", "(", ")"):
            parts.append("".join(current_chars))
            current_chars = []
        elif char == "&" or char == "|":
            parts.append("".join(current_chars))
            current_chars = []
            while index + 1 < text_len and text[index + 1] == char:
                index += 1
        else:
            current_chars.append(char)
        index += 1
    parts.append("".join(current_chars))
    return parts


def _substitute_expansions(text: str) -> list[str]:
    """Variants of `text` with `$(...)` / backtick / `(...)` groups replaced
    by their inner content, plus the inner contents themselves.

    Catches `$(echo dda) release` (expands to `dda release`) and
    `(dda release)` without trying to emulate a real shell.
    """
    expansions: list[str] = []
    quote: str | None = None
    index, text_len = 0, len(text)
    while index < text_len:
        char = text[index]
        if quote:
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            continue
        if char == "$" and index + 1 < text_len and text[index + 1] == "(":
            depth = 0
            close_index = index + 1
            while close_index < text_len:
                if text[close_index] == "(":
                    depth += 1
                elif text[close_index] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                close_index += 1
            if close_index < text_len:
                inner = text[index + 2:close_index]
                expansions.append(inner)
                expansions.append(text[:index] + inner + text[close_index + 1:])
            index = close_index + 1 if close_index < text_len else text_len
            continue
        if char == "`":
            close_index = text.find("`", index + 1)
            if close_index > index:
                inner = text[index + 1:close_index]
                expansions.append(inner)
                expansions.append(text[:index] + inner + text[close_index + 1:])
                index = close_index + 1
                continue
            index += 1
            continue
        if char == "(":
            depth = 0
            close_index = index
            while close_index < text_len:
                if text[close_index] == "(":
                    depth += 1
                elif text[close_index] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                close_index += 1
            if close_index < text_len:
                inner = text[index + 1:close_index]
                expansions.append(inner)
                expansions.append(text[:index] + inner + text[close_index + 1:])
            index = close_index + 1 if close_index < text_len else text_len
            continue
        index += 1
    return expansions


def _wrapper_inners(tokens: list[str]) -> list[str]:
    """Inner command strings passed via shell `-c` / `/c` / `-Command`.

    `bash -c "dda release"` lexes as `['bash', '-c', 'dda release']` — no
    bare `dda` argv — so the string argument after the flag is re-parsed
    as its own command line. An unquoted tail (`cmd /c dda release`)
    joins the remaining tokens. `VAR=x` assignments and `sudo`/`env`
    prefixes before the shell are skipped. Bundled sh flags (`-lc`) and
    `--command` / `-command=<str>` count as command flags.
    """
    inners: list[str] = []
    start = 0
    while start < len(tokens) and (
            tokens[start].lower() in ("sudo", "env")
            or ("=" in tokens[start] and not tokens[start].startswith("-"))):
        start += 1
    for index in range(start, len(tokens)):
        if _dda_base(tokens[index]) in _SHELL_BASES and index + 1 < len(tokens):
            shell = _dda_base(tokens[index])
            # Skip pass-through flags (`powershell -NoProfile -Command ...`,
            # `bash -x -c ...`): the first `-c`/`/c`/`-Command` after the
            # shell owns the rest of the line as its command string.
            for flag_index in range(index + 1, len(tokens)):
                flag = tokens[flag_index].strip("'\"").lower()
                if _is_command_flag(shell, flag) and flag_index + 1 < len(tokens):
                    if len(tokens) == flag_index + 2:
                        inners.append(tokens[flag_index + 1])
                    else:
                        inners.append(" ".join(tokens[flag_index + 1:]))
                    break
                if not flag.startswith(("-", "/")) and flag_index > index + 1:
                    break
        flag = tokens[index].strip("'\"")
        flag_lower = flag.lower()
        if flag_lower.startswith(("-command=", "/command=", "--command=")):
            _, _, command_value = flag.partition("=")
            if command_value:
                inners.append(command_value)
    return inners


def _unquote(text: str) -> str:
    """Strip layers of surrounding quotes left over from wrapper parsing.

    A `-c` inner arrives with its quoting intact (`'"dda release X"'`
    from nested `bash -c 'sh -c "dda release X"'`); without stripping,
    the next fixpoint round lexes it as one opaque token and the nested
    invocation is missed.
    """
    text = text.strip()
    while len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()
    return text


def _expand_shell_texts(text: str, limit: int = 24) -> list[str]:
    """All command-line candidates hidden inside one shell text: segments
    split on unquoted separators, `$(...)`/backtick/paren expansions,
    and `-c`/`-Command` wrapper arguments — expanded to fixpoint."""
    seen: set[str] = {text}
    queue = [text]
    while queue and len(seen) < limit:
        current = queue.pop(0)
        for segment in _split_unquoted(current):
            segment = _unquote(segment)
            if segment not in seen and len(seen) < limit:
                seen.add(segment)
                queue.append(segment)
        for variant in _substitute_expansions(current):
            variant = _unquote(variant)
            if variant not in seen and len(seen) < limit:
                seen.add(variant)
                queue.append(variant)
        try:
            # One matched quote layer only: blanket stripping would eat
            # the inner quotes of a nested wrapper
            # (`'sh -c "dda release"'` must keep its `"` pair).
            tokens = [_unquote(t) for t in shlex.split(current, posix=False)]
        except ValueError:
            continue
        for inner in _wrapper_inners(tokens):
            inner = _unquote(inner)
            if inner not in seen and len(seen) < limit:
                seen.add(inner)
                queue.append(inner)
    return list(seen)


def _word_tokens(text: str) -> list[str]:
    # Backstop for non-shell texts (execute_code python API, JSON leaves):
    # `subprocess.call(["dda", "release"])` never survives shlex as argv.
    return re.findall(r"[A-Za-z0-9_.:/\\-]+", text.lower())


def _python_c_inners(tokens: list[str]) -> list[str]:
    """Code strings passed via `python -c` inside a token stream.

    Everything after `-c` is the command's own code, never a script, so
    the argv parse stops there — but an approval call can hide inside the
    `-c` string (`python -c "... dda_relay.main(['relay', ...])"`, probe-G
    input 6), so each inner is returned for its own parse.
    """
    inners: list[str] = []
    token_count = len(tokens)
    for index, token in enumerate(tokens):
        if not _PYTHON_RE.match(_dda_base(token)):
            continue
        arg_index = index + 1
        while arg_index < token_count:
            arg_lower = tokens[arg_index].strip("'\"").lower()
            if arg_lower == "-c":
                if arg_index + 1 < token_count:
                    inners.append(_unquote(tokens[arg_index + 1]))
                break
            if arg_lower in _PY_OPTS_WITH_ARG:
                arg_index += 2 if arg_index + 1 < token_count else 1
                continue
            if tokens[arg_index].startswith("-") and tokens[arg_index] != "-":
                arg_index += 1
                continue
            break
    return inners


def human_only_violation(view: ToolView) -> str | None:
    """`dda release` / `dda abandon` / `dda approve` / `dda_relay relay` are
    human-only (§6.0, §4.5): an agent must ask the user, never run them.

    Parses argv like `is_clean_dda_invocation` instead of regexing the blob:
    `dda "approve"` (quoted subcommand) and `dda status && dda release`
    (chained) both hit; `dda lock --amend "release notes"` does not (only
    the subcommand-position word after `dda` counts, not a later flag value).
    Shell wrappers are re-parsed: `-c`/`/c`/`-Command` string arguments
    (including bundled sh flags like `-lc` and `--command`), nested
    wrappers (`bash -c 'sh -c "dda release"'`), quote-spliced names
    (`d''da`), redirect-attached words (`dda release>out.txt`), and
    `python -m dda|ddalib|ddalib.cli|dda_relay`, plus unquoted `;`/`&&`/`|`/`>`
    separators, parens, and `$(...)`/backtick expansions.

    The word-token backstop (for non-shell texts such as
    `subprocess.call(["dda", "release"])`, which never survives shlex as
    argv) applies to `execute_code` only. Applied to `terminal` it
    false-positives on prose that merely mentions the command
    (`git commit -m "prep for dda release"`, `echo "ask the user to run dda
    release"`), where the argv parse correctly finds no `dda` invocation.

    Two backstops close the relay gaps (probe-G inputs 6-8, 11-12):
    `python -c` inners are parsed as their own command lines (on both
    tools), and in-process approval calls — `do_approve` used directly,
    or the `dda_relay` module driven from code — are flagged by word
    (whole text for `execute_code`, `-c` inners only for `terminal`, so
    prose that merely names the relay still passes).
    """
    if view.tool not in CODE_TOOLS:
        return None
    texts = list(view.texts)
    if len(texts) > 1:
        texts.append(" ".join(texts))
    for text in texts:
        candidates = [text] if view.tool == "execute_code" else _expand_shell_texts(text)
        token_lists = [_argv_tokens(c) for c in candidates]
        if view.tool == "execute_code":
            token_lists.append(_word_tokens(text))
        inners: list[str] = []
        for tokens in list(token_lists):
            inners.extend(_python_c_inners(tokens))
        for inner in inners:
            token_lists.append(_argv_tokens(inner))
            if view.tool == "execute_code":
                token_lists.append(_word_tokens(inner))
        if view.tool == "execute_code":
            code_hit = _IN_PROCESS_RE.search(text) or _IN_PROCESS_MAIN_RE.search(text)
        else:
            code_hit = next((match for match in (_IN_PROCESS_RE.search(inner_code) or _IN_PROCESS_MAIN_RE.search(inner_code)
                                        for inner_code in inners) if match), None)
        if code_hit:
            return code_hit.group(0)
        for tokens in token_lists:
            for subcommand, via_relay in _dda_next_words(tokens):
                if subcommand in _HUMAN_ONLY_SUBS or (via_relay and subcommand == _RELAY_SUB):
                    return subcommand
    return None


# ---------- agent-writable workdir allowlist (M5 default-deny) ----------
#
# In a bound session only these workdir-relative paths are agent-writable.
# Everything else under the workdir root is refused by `evidenceguard`
# (default-deny); reads are unaffected. `dda` subcommands pass through —
# they enforce their own rules. Anchored at the workdir root; `..` and
# `*` never match.

_WORKDIR_AGENT_WRITABLE = (
    # Agent-owned spec inputs (lock hash covers spec.md; notes are not evidence).
    r"\.analysis/spec\.md",
    r"\.analysis/milestones/[a-z0-9_\-]+/spec\.md",
    r"\.analysis/wayfinder\.md",
    r"\.analysis/answer\.md",
    r"\.analysis/kernel\.yaml",
    r"\.analysis/variants/[^/]+\.(?:py|sql)",
    r"\.analysis/reviews/self(?:/.*)?",
    r"\.analysis/notes(?:/.*)?",
    # Work products: derived data, outputs, reports, proposals, eval drafts.
    r"derived(?:/.*)?",
    r"outputs(?:/.*)?",
    r"reports(?:/.*)?",
    r"definitions/proposals(?:/.*)?",
    r"evals(?:/.*)?",
)
_WORKDIR_AGENT_RE = re.compile(r"^(?:" + r"|".join(_WORKDIR_AGENT_WRITABLE) + r")$")


def workdir_rel(workdir_root: str, path: str) -> str | None:
    """Workdir-relative path for `path`, or None when outside the workdir."""
    root = workdir_root.rstrip("/")
    if path == root:
        return ""
    if path.startswith(root + "/"):
        return path[len(root) + 1:]
    return None


def workdir_writable(rel_path: str) -> bool:
    """True when a workdir-relative path is on the agent-writable allowlist."""
    if not rel_path or rel_path.startswith("/") or ".." in rel_path.split("/") or "*" in rel_path:
        return False
    if rel_path.startswith(".") and not rel_path.startswith(".analysis/"):
        return False  # dotfiles (`.git/`, `.env`, …) are never agent-writable
    return bool(_WORKDIR_AGENT_RE.match(rel_path))


# ---------- evidence path table (§6.2) ----------

_AGENT_ANALYSIS = re.compile(
    r"^(?:milestones/[a-z0-9_\-]+/)?spec\.md$"
    r"|^wayfinder\.md$"
    r"|^variants/[^/]+\.(?:py|sql)$"
    r"|^answer\.md$"
    r"|^reviews/self(?:/.*)?$"
    r"|^notes(?:/.*)?$"
    r"|^kernel\.yaml$"
)
_ANALYSIS_REF = re.compile(r"(?:^|[^a-z0-9_.\-])\.analysis(?:/([^\s'\"`;|&<>(),]*))?")


def analysis_tail(path: str) -> str | None:
    """Path inside a `.analysis/` directory ('' for the directory itself), else None."""
    trimmed = path.rstrip("/")
    if trimmed.endswith("/.analysis") or trimmed == ".analysis":
        return ""
    marker_index = trimmed.rfind("/.analysis/")
    if marker_index < 0:
        return None
    return trimmed[marker_index + len("/.analysis/"):]


def agent_writable(tail: str) -> bool:
    return bool(_AGENT_ANALYSIS.match(tail)) and ".." not in tail.split("/") and "*" not in tail


def analysis_refs(view: ToolView) -> set[str]:
    """Every `.analysis/...` tail the call mentions (canonical paths plus raw text)."""
    tails = set()
    for path in view.paths:
        tail = analysis_tail(path)
        if tail is not None:
            tails.add(tail)
    for ref_match in _ANALYSIS_REF.finditer(view.blob):
        tails.add((ref_match.group(1) or "").rstrip("/").rstrip(".:"))
    return tails


__all__ = [
    "ToolView", "referenced_aliases", "connector_aliases", "write_targets", "written_paths_under",
    "signing_violation", "human_only_violation", "analysis_refs", "analysis_tail", "agent_writable", "canon", "under",
    "workdir_rel", "workdir_writable",
    "norm_text", "parent_dir", "FILE_WRITERS", "CODE_TOOLS",
]
