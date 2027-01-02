"""`dda doctor` health checks (spec §6.8, §6.9, §4.5).

Sections: interpreter, kernel baseline (the pinned §10.1a stack, checked
before a run instead of at kernel launch), hook entry point (imports +
dry-run of every blocking hook), and, for a given workdir, lock state,
evidence chains, heartbeat liveness, and the active-workdir registry.

Approvals carry no key material (owner order, 2026-11-25): a chat yes
recorded by `dda approve` is the approval, so there is no approver key,
agent, or git-signing config to check and nothing to downgrade.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .layout import REPO_ROOT, DdaError, Workdir, dda_home, venv_dir, venv_python

BLOCKING_HOOKS = ("lockguard", "evidenceguard", "rawguard", "defguard", "footercheck")


def _check(status: str, name: str, detail: str = "") -> dict:
    return {"status": status, "name": name, "detail": detail}


# Approver keys are gone (owner order, 2026-11-25): DDA records the user's chat
# yes and never a signature, so there is no key, agent, or signing config to
# check. The section is kept (empty) so old `doctor` output schemas and the
# sections the CLI prints do not shift under a reader.

# ---------- runtime checks (§6.9) ----------

def legacy_venv_switch_steps(legacy: Path) -> str:
    """Exact hand-switch from the old plugin-folder venv to the shared home venv."""
    remove_cmd = (f'Remove-Item -LiteralPath "{legacy}" -Recurse -Force' if os.name == "nt"
                  else f'rm -rf "{legacy}"')
    return (f"old plugin venv found at {legacy} (left over from the old install). To switch: "
            "1) back up the profile config.yaml; 2) remove the SDDA hook block from config.yaml "
            "(fail-closed hooks block every tool when this interpreter is gone); "
            f"3) run `dda install --venv` (creates {venv_dir()}); 4) add the hooks block it prints to config.yaml; "
            f"5) run `dda doctor`; 6) delete the old folder: {remove_cmd}")


def interpreter_checks() -> list[dict]:
    """Returns health checks for the interpreter path, Python version, ddalib imports, and venv location."""
    checks = []
    interpreter_path = Path(sys.executable)
    if interpreter_path.is_file() and sys.version_info >= (3, 11):
        checks.append(_check("pass", "interpreter",
                             f"{interpreter_path} (Python {sys.version_info.major}.{sys.version_info.minor})"))
    else:
        checks.append(_check("fail", "interpreter", f"{sys.executable}: missing or Python < 3.11"))
    if venv_python().is_file():
        checks.append(_check("pass", "venv-home", venv_python().as_posix()))
    else:
        checks.append(_check("warn", "venv-home", f"missing {venv_python().as_posix()}; run `dda install --venv`"))
    legacy = REPO_ROOT / ".venv"
    if legacy.exists():
        checks.append(_check("fail", "legacy-plugin-venv", legacy_venv_switch_steps(legacy)))
    try:
        import ddalib.chain  # noqa: F401
        import ddalib.hookentry  # noqa: F401
        import ddalib.hooks  # noqa: F401
        import ddalib.ledger  # noqa: F401
        checks.append(_check("pass", "venv-imports", "ddalib imports clean"))
    except Exception as exc:
        checks.append(_check("fail", "venv-imports", f"{type(exc).__name__}: {exc}"))
    return checks


def hook_entry_checks() -> list[dict]:
    """Returns health checks for the hook entry point: present, registered, and unbound dry-runs."""
    hook_entry_path = REPO_ROOT / "hooks" / "dda_hook.py"
    checks = []
    if hook_entry_path.is_file():
        checks.append(_check("pass", "hook-entry-present", str(hook_entry_path)))
    else:
        return [_check("fail", "hook-entry-present", f"{hook_entry_path} missing")]
    try:
        from .cli import _hooks_python, hooks_yaml
        hooks_python, _is_venv = _hooks_python()
        install_block = hooks_yaml(hooks_python)
        if hook_entry_path.as_posix() in install_block and all(h in install_block for h in BLOCKING_HOOKS) and "fail_closed" in install_block:
            checks.append(_check("pass", "hook-registration",
                                 "install block names the absolute interpreter, the entry point, and every hook"))
        else:
            checks.append(_check("fail", "hook-registration", "`dda install` block is incomplete"))
    except Exception as exc:
        checks.append(_check("fail", "hook-registration", f"{type(exc).__name__}: {exc}"))
        hooks_python = Path(sys.executable).as_posix()
    for hook_name in (*BLOCKING_HOOKS, "runlog", "driftnudge"):
        try:
            # A well-formed UNBOUND payload: a healthy hook answers {} rc 0
            # without touching anything. Any nonzero exit (including the
            # fail-closed block exit 2) is a failure, never a pass: exit 2
            # here means the hook would block sessions it must let through.
            probe_payload = json.dumps({"hook_event_name": "pre_tool_call", "tool_name": "read_file",
                                        "tool_input": {"path": "dda-doctor-dry-run"},
                                        "session_id": "dda-doctor-dry-run-unbound", "extra": {}})
            dry_run_result = subprocess.run([hooks_python, "-I", "-S", str(hook_entry_path), hook_name], input=probe_payload,
                                            capture_output=True, text=True, timeout=30)
            response_json = json.loads(dry_run_result.stdout)
            if not isinstance(response_json, dict):
                raise ValueError("entry point did not emit a JSON object")
            if dry_run_result.returncode == 0:
                checks.append(_check("pass", f"hook-dry-run:{hook_name}", "entry point returns valid JSON"))
            else:
                checks.append(_check("fail", f"hook-dry-run:{hook_name}",
                                     f"rc={dry_run_result.returncode} on an unbound dry-run {dry_run_result.stderr[-200:]}"))
        except Exception as exc:
            checks.append(_check("fail", f"hook-dry-run:{hook_name}", f"{type(exc).__name__}: {exc}"))
    return checks


# ---------- workdir checks ----------

def workdir_checks(workdir: Workdir) -> list[dict]:
    """Returns health checks for the workdir: initialized, lock state, chains, heartbeats, registry, and dda home."""
    from . import chain, ledger, lockstate
    from .binding import read_registry
    checks = []
    try:
        workdir.require_initialized()
        checks.append(_check("pass", "workdir-initialized", str(workdir.root)))
    except DdaError as exc:
        return [_check("fail", "workdir-initialized", str(exc))]
    lock_state, lock_detail, _ = lockstate.quick_status(workdir)
    checks.append(_check("pass" if lock_state == "valid" else "fail", "lock-state", f"{lock_state}: {lock_detail}"))
    chain_problems, _ = ledger.verify_all(workdir, merge=False)
    if chain_problems:
        checks.append(_check("fail", "evidence-chains", "; ".join(chain_problems[:3])))
    else:
        checks.append(_check("pass", "evidence-chains", "all chains verify (unmerged spills would fail)"))
    sessions = {str(r.get("session") or "") for r in chain.read_records(ledger.runs_log(workdir))} - {""}
    missing_heartbeats = [s for s in sorted(sessions) if not ledger.heartbeat_log(s).is_file()]
    if missing_heartbeats:
        checks.append(_check("fail", "heartbeat-live",
                             f"sessions with runs.log lines but no heartbeat log: {', '.join(missing_heartbeats[:3])}"))
    else:
        heartbeat_problems = []
        for session_id in sorted(sessions):
            heartbeat_problems += [f"{session_id}: {p}" for p in chain.verify(ledger.heartbeat_log(session_id))[:1]]
        if heartbeat_problems:
            checks.append(_check("fail", "heartbeat-live", "; ".join(heartbeat_problems[:3])))
        else:
            checks.append(_check("pass", "heartbeat-live",
                                 f"{len(sessions)} session(s) with logs" if sessions else "no sessions yet"))
    try:
        registry = read_registry()
        active_workdir_count = len(registry.get("workdirs", {}))
        checks.append(_check("pass", "active-workdirs", f"{active_workdir_count} active workdir(s) in the registry"))
    except DdaError as exc:
        checks.append(_check("fail", "active-workdirs", str(exc)))
    try:
        home = dda_home()
        checks.append(_check("pass" if home.is_dir() else "fail", "dda-home", str(home)))
    except Exception as exc:
        checks.append(_check("fail", "dda-home", f"{type(exc).__name__}: {exc}"))
    return checks


def baseline_checks() -> list[dict]:
    """The kernel's pinned data stack, checked before any work starts (§10.1a).

    Runs the same isolated preflight `dda run` uses, so the gap shows here
    instead of at kernel launch. A missing package is a fail, never a
    warning: the kernel refuses to start without it.
    """
    from . import kernel
    try:
        baseline_report = kernel.baseline_report()
        pinned_versions = kernel.baseline_lock()
    except DdaError as exc:
        return [_check("fail", "kernel-baseline", str(exc))]
    preflight_error = kernel.preflight_error(baseline_report.get("versions"), baseline_report.get("missing"),
                                             error=baseline_report.get("preflight_error"))
    if preflight_error:
        return [_check("fail", "kernel-baseline-preflight", preflight_error)]
    checks = []
    for package in kernel.BASELINE:
        pinned_version = pinned_versions[kernel.dist_name(package)]
        installed_version = baseline_report["versions"].get(package)
        if installed_version is None:
            checks.append(_check("fail", f"baseline:{package}", f"missing (pinned {pinned_version})"))
        else:
            checks.append(_check("pass", f"baseline:{package}",
                                 installed_version if installed_version == pinned_version else f"{installed_version} (pinned {pinned_version})"))
    wrapper_states = baseline_report.get("wrappers")
    if isinstance(wrapper_states, dict) and wrapper_states:
        for library, wrapper_state in sorted(wrapper_states.items()):
            # A wrapper gap is a warning, not a failure: §10.1b accepts detect-only,
            # and `do_run` starts anyway and discloses it in the footer. Only a
            # missing package refuses the kernel, so only that may fail the section.
            detail = wrapper_state[:200] if isinstance(wrapper_state, str) and wrapper_state else repr(wrapper_state)[:200]
            checks.append(_check("warn" if kernel.wrapper_gap(wrapper_state) else "pass",
                                 f"baseline-wrap:{library}", detail))
    elif not baseline_report.get("missing"):
        # Empty or missing wrappers map when all packages are present is a gap (§10.1b).
        for library, detail in kernel.wrapper_gaps(wrapper_states):
            checks.append(_check("warn", f"baseline-wrap:{library}", detail[:200]))
    if baseline_report["missing"]:
        missing_count = len(baseline_report["missing"])
        if venv_python().is_file():
            checks.append(_check("fail", "kernel-baseline-install",
                                 f"{missing_count} of {len(kernel.BASELINE)} missing; install the pinned "
                                 f"set with `dda baseline install --yes \"<their words>\"`"))
        else:
            # Baseline install refuses without the shared interpreter (it never
            # installs into the launcher's Python), so name the venv command.
            checks.append(_check("fail", "kernel-baseline-install",
                                 f"{missing_count} of {len(kernel.BASELINE)} missing; the shared SDDA interpreter is "
                                 f"missing ({venv_python().as_posix()}) — run `dda install --venv` first, "
                                 f"then `dda doctor` again"))
    return checks


def run(workdir: Workdir | None = None) -> dict:
    """Run every section. Returns {ok, sections: {name: [checks]}}.

    There is no `keys` section and no downgrade flag: approvals carry no key
    material, so nothing an agent could borrow can downgrade them (§4.5).

    `warn` is a reported gap that does not stop the work: a baseline wrapper
    that is detect-only still lets the kernel start and disclose it in the
    footer (§10.1b), so it must not read as the same thing as a missing
    package, which refuses the kernel.
    """
    sections = {
        "interpreter": interpreter_checks(),
        "kernel-baseline": baseline_checks(),
        "hooks": hook_entry_checks(),
    }
    if workdir is not None:
        sections["workdir"] = workdir_checks(workdir)
    checks = [c for section_checks in sections.values() for c in section_checks]
    failed_checks = [c for c in checks if c["status"] == "fail"]
    return {"ok": not failed_checks,
            "failures": [c["name"] for c in failed_checks],
            "warnings": [c["name"] for c in checks if c["status"] == "warn"],
            "sections": sections}


__all__ = ["run", "workdir_checks", "hook_entry_checks", "interpreter_checks", "baseline_checks", "BLOCKING_HOOKS"]
