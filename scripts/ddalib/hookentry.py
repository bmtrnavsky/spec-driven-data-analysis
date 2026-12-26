"""Bound-session hook dispatch (spec §6). Called only by hooks/dda_hook.py
after it has established the session is bound to a workdir.

Phase 2 replaces the phase-1 fail-closed stubs with real logic
(ddalib.hooks). A hook name listed in BLOCKING but missing from
IMPLEMENTED stays fail-closed: in a bound session it blocks every tool call
except a clean `dda` invocation.
"""
from __future__ import annotations

import os
import re
import shlex
from typing import Any

from .layout import DdaError

BLOCKING = ("lockguard", "evidenceguard", "rawguard", "defguard", "footercheck")
SIDE_EFFECT = ("runlog", "driftnudge")



def _implemented() -> dict[str, Any]:
    """Maps every hook name in hooks.HOOKS to its bound-session runner."""
    from . import hooks
    return {
        hook_name: (
            lambda payload, binding, hook_name=hook_name: hooks.run_bound(hook_name, payload, binding)
        )
        for hook_name in hooks.HOOKS
    }


# Hooks with real logic in this build. Everything else in BLOCKING is a fail-closed stub.
IMPLEMENTED: dict[str, Any] = _implemented()

_DDA_NAMES = frozenset({"dda", "dda.cmd", "dda.bat", "dda.exe"})
_PYTHON_RE = re.compile(r"^(python(3(\.\d+)?)?|py)(\.exe)?$")
_SHELL_META_RE = re.compile(r"[;&|`<>\n\r]|\$\(")
# Explicit allowlist of no-argument Python flags accepted before the script or `-m`.
# Any other flag (especially -c, -W, -X, which take arguments) must fail closed.
_SAFE_PY_FLAGS = frozenset({"-u", "-E", "-I", "-P", "-S", "-B", "-O"})


def is_clean_dda_invocation(tool_name: str, tool_input: dict | None) -> bool:
    """A terminal call that runs exactly one `dda` command with no shell chaining.
    `dda` subcommands enforce their own rules (§6.2), so hooks pass them through."""
    if tool_name != "terminal" or not isinstance(tool_input, dict):
        return False
    command = tool_input.get("command")
    if not isinstance(command, str) or tool_input.get("background"):
        return False
    if _SHELL_META_RE.search(command):
        return False
    try:
        tokens = [t.strip('"\'') for t in shlex.split(command, posix=False)]
    except ValueError:
        return False
    if not tokens:
        return False
    basename_lower = lambda t: re.split(r"[\\/]", t)[-1].lower()  # noqa: E731
    if basename_lower(tokens[0]) in _DDA_NAMES:
        subcommand_args = tokens[1:]
    elif _PYTHON_RE.match(basename_lower(tokens[0])):
        # `python [-u] dda.py ...`, `python [-u] <path/>ddalib/cli.py ...`,
        # or `python [-u] -m dda|ddalib|ddalib.cli ...` — same recognition
        # as matching._dda_next_words (keep in sync).
        subcommand_args = None
        for token_index in range(1, len(tokens)):
            token = tokens[token_index]
            token_basename = basename_lower(token)
            if token_basename == "dda.py" or (token_basename == "cli.py" and "dda" in token.lower()):
                subcommand_args = tokens[token_index + 1:]
                break
            if token.strip("\"'").lower() == "-m" and token_index + 1 < len(tokens):
                if tokens[token_index + 1].strip("\"'").lower() in ("dda", "ddalib", "ddalib.cli"):
                    subcommand_args = tokens[token_index + 2:]
                break
            if token in _SAFE_PY_FLAGS:
                continue
            return False
        if subcommand_args is None:
            return False
    else:
        return False
    # `dda approve`, `dda release`, and `dda abandon` are human-only (§6.0, §4.5): never pass them through.
    return not (subcommand_args and subcommand_args[0] in ("approve", "release", "abandon"))


def dispatch(hook: str, payload: dict, binding: dict) -> tuple[dict, int]:
    """Return (stdout_object, exit_code). Exit 2 accompanies every block."""
    tool_name = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input")
    if os.environ.get("DDA_HOOK_FAULT_INJECT") == hook:
        raise RuntimeError("injected fault (red-team)")
    if hook == "runlog":
        from . import hooks
        try:
            hooks.run_bound("runlog", payload, binding)
        except Exception:
            pass  # side effect only: never blocks; a missing seen/done line is a hook fault at the gate (§6.8)
        return {}, 0
    if hook in SIDE_EFFECT:
        return {}, 0
    if hook not in BLOCKING:
        return block(f"dda: unknown hook {hook!r} in a bound session; check the hooks config (`dda install --print`)")
    if hook in IMPLEMENTED:
        return IMPLEMENTED[hook](payload, binding)
    if is_clean_dda_invocation(tool_name, tool_input):
        return {}, 0
    return block(
        f"dda {hook}: not implemented in this build, so bound sessions fail closed. "
        f"Session is bound to {binding.get('workdir')}; run `dda release` to unbind."
    )


def block(message: str) -> tuple[dict, int]:
    return {"action": "block", "message": message}, 2


__all__ = ["dispatch", "is_clean_dda_invocation", "BLOCKING", "SIDE_EFFECT", "DdaError"]
