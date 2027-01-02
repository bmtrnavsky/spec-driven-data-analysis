"""`dda` command-line interface.

Implemented: init, status, start, release, hash, install, version (phase 1);
lock, verify-chain, gate (G4), footer, abandon (phase 2); meta, variant, run,
gate G6 (phase 3); approve, approved, doctor (phase 4); packet, review run,
gate G3 (phase 7); profile, verify, gates G2/G5/G7 (phase 8);
evals new/match/run (phase 9).
Everything else in the spec's command set is registered but fails closed
(exit 3, "not implemented in this build") so a script or gate that calls
it can never mistake a missing feature for a pass.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, approvals, binding, chain, doctor, footer, kernel, ledger, lockhash, lockstate, review
from .layout import LAYOUT_DIRS, LAYOUT_FILES, REPO_ROOT, TEMPLATES_DIR, DdaError, Workdir, dda_home, read_text_raw, venv_dir, venv_python

EXIT_NOT_IMPLEMENTED = 3
# A gate failure that is MAJOR (§7.2): stop and ask the user. 3 and 4 are taken
# (not implemented, broken chain), so 5 marks a break the plan yes cannot heal.
EXIT_MAJOR = 5

# Spec commands not yet built, with the build phase that delivers them (§14).
PENDING = {
}
# Gates and the phase that builds each one's checks (§3, §14). G0/G8/G9 (5),
# G1 (6), G4, G6 (3), G3 (7), G2/G5/G7 (8) are built; unmapped gates fail closed.
GATE_PHASE = {}

BLOCKING_HOOKS = ("lockguard", "evidenceguard", "rawguard", "defguard", "footercheck")


def _wd(args) -> Workdir:
    return Workdir.at(getattr(args, "workdir", None) or os.getcwd(), getattr(args, "milestone", None))


def cmd_init(args) -> int:
    root = Path(os.path.abspath(args.path))
    workdir = Workdir.at(root)
    if workdir.config_path.exists() and not args.force:
        raise DdaError(f"{root} is already a dda workdir (use --force to re-seed missing files only)")
    root.mkdir(parents=True, exist_ok=True)
    for d in LAYOUT_DIRS:
        (root / d).mkdir(parents=True, exist_ok=True)
    created = []
    for rel, template_name in LAYOUT_FILES.items():
        dest = root / rel
        if dest.exists():
            continue
        shutil.copyfile(TEMPLATES_DIR / template_name, dest)
        created.append(rel)
    for keep in ("definitions/proposals", "evals/corrections", ".analysis/approvals"):
        gitkeep_path = root / keep / ".gitkeep"
        if not gitkeep_path.exists():
            gitkeep_path.write_text("", encoding="utf-8")
    print(f"initialized dda workdir at {root}")
    for rel in created:
        print(f"  + {rel}")
    print(f"workdir id: {workdir.id}")
    try:
        from .layout import load_config as _load
        names = [str(a.get("name")) for a in (_load(workdir).get("approvers") or [])
                 if isinstance(a, dict) and a.get("name")]
        if names:
            print(f"approvers (who may say yes): {', '.join(names)}")
        else:
            print("approvers: none configured — add a display list to .analysis/config.yaml "
                  "(approvers: then '  - name: your-name'); a name is all it holds, §4.5")
    except DdaError as exc:
        print(f"approvers: could not read ({exc})")
    return 0


def cmd_status(args) -> int:
    binding_status = binding.status()
    if args.json:
        print(json.dumps(binding_status, indent=2, sort_keys=True))
        return 0
    print(f"dda home: {binding_status['dda_home']}")
    this_session = binding_status.get("this_session")
    if this_session:
        print(f"this session: {this_session['id']} -> {this_session['workdir']}" if this_session["workdir"] else f"this session: {this_session['id']} (unbound)")
        if this_session["hooks_seen"] is None:
            print("hooks: not checked (session unbound)")
        elif this_session["hooks_seen"]:
            print("hooks: seen")
        else:
            print("hooks: NOT seen — guardrails are not running for this session; add the block from "
                  "`dda install` to this profile's config.yaml")
    if not binding_status["active"]:
        print("active workdirs: none")
    for workdir_id, active_entry in sorted(binding_status["active"].items()):
        print(f"active: {active_entry['path']}  (id {workdir_id}; aliases: {', '.join(active_entry['aliases']) or '-'})")
    for session_entry in binding_status["sessions"]:
        milestone_suffix = f" milestone={session_entry['milestone']}" if session_entry.get("milestone") else ""
        print(f"bound session: {session_entry['session_id']} -> {session_entry['workdir']}{milestone_suffix}")
    return 0


def _session_id(args) -> str:
    session_id = args.session or os.environ.get("HERMES_SESSION_ID") or ""
    if not session_id:
        raise DdaError("no session id: pass --session <id> or run inside a Hermes session (HERMES_SESSION_ID)")
    return session_id


def cmd_start(args) -> int:
    workdir = _wd(args)
    session_binding = binding.start(workdir, _session_id(args), rebind=args.rebind)
    print(f"bound session {session_binding['session_id']} -> {session_binding['workdir']}" + (f" (milestone {session_binding['milestone']})" if session_binding["milestone"] else ""))
    return 0


def cmd_release(args) -> int:
    workdir = _wd(args)
    released = binding.release(workdir)
    print(f"released {workdir.root}: {len(released)} session(s) unbound; workdir inactive")
    return 0


def cmd_hash(args) -> int:
    lock_components = lockhash.compute(_wd(args))
    if args.json:
        print(json.dumps(lock_components.as_dict(), indent=2))
    else:
        print(lock_components.lock_hash)
    return 0


def _hooks_python() -> tuple[str, bool]:
    python_path = venv_python()
    if python_path.is_file():
        return python_path.as_posix(), True
    return Path(sys.executable).as_posix(), False


def _ensure_home_venv() -> Path:
    target = venv_dir()
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = dda_home() / "venv.lock"
    try:
        with chain.FileLock(lock_path, timeout=300):
            if venv_python().is_file():
                return target
            uv_path = shutil.which("uv")
            if not uv_path:
                raise DdaError("uv not found on PATH; install uv or create the SDDA home venv manually (Python >= 3.11)")
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)  # incomplete dir (no python) left under the lock
            # UV_PYTHON, not --python >=3.11: a .cmd shim on Windows parses `>` as a redirect.
            env = dict(os.environ, UV_PYTHON=">=3.11")
            subprocess.run([uv_path, "venv", str(target)], check=True, env=env)
            if not venv_python().is_file():
                raise DdaError(f"uv finished but {venv_python()} is missing")
            return target
    except chain.ChainBusy:
        raise DdaError(f"SDDA venv is busy: another install holds {lock_path}. Retry when it finishes.") from None


def hooks_yaml(python: str) -> str:
    hook_script = (REPO_ROOT / "hooks" / "dda_hook.py").as_posix()
    # -I: ignore PYTHON* env and user site (an agent can't redirect imports); -S: stdlib only, faster start.
    python = f"{python} -I -S"
    lines = ["hooks:", "  pre_tool_call:"]
    for hook_name in BLOCKING_HOOKS:
        lines += [f'    - command: "{python} {hook_script} {hook_name}"', "      timeout: 5", "      fail_closed: true"]
    lines += [f'    - command: "{python} {hook_script} runlog"', "      timeout: 5"]
    lines += ["  post_tool_call:", f'    - command: "{python} {hook_script} runlog"', "      timeout: 5"]
    lines += ["  pre_llm_call:", f'    - command: "{python} {hook_script} driftnudge"', "      timeout: 5"]
    return "\n".join(lines) + "\n"


def cmd_install(args) -> int:
    if args.venv:
        target = _ensure_home_venv()
        print(f"# SDDA venv: {target}")
    python, is_venv = _hooks_python()
    if not is_venv:
        print(f"# WARNING: SDDA venv missing ({venv_python()}); using {python}. Run `dda install --venv`.",
              file=sys.stderr)
    print("# Add to the Hermes profile config.yaml (blocking hooks need first-use approval;")
    print("# gateway/cron need hooks_auto_accept: true). Absolute interpreter path by design (SPEC §6.9).")
    sys.stdout.write(hooks_yaml(python))
    return 0


def cmd_lock(args) -> int:
    workdir = _wd(args)
    spec_lock_record = ledger.do_lock(workdir, amend=args.amend)
    if spec_lock_record.get("noop"):
        print(f"spec unchanged: lock v{spec_lock_record['version']} {spec_lock_record['lock_hash'][:12]} already current ({spec_lock_record['label']})")
        return 0
    kind = "amendment" if args.amend else "lock"
    print(f"{kind} v{spec_lock_record['version']} {spec_lock_record['lock_hash'][:12]} — {spec_lock_record['label']}")
    prior_exposure_counts = {k: len(v) for k, v in spec_lock_record["exposure"].items() if v}
    if prior_exposure_counts:
        print(f"  prior data reads found: {json.dumps(prior_exposure_counts, sort_keys=True)}")
    print(f"  committed {spec_lock_record['commit'][:12]}")
    return 0


def cmd_verify_chain(args) -> int:
    workdir = _wd(args)
    workdir.require_initialized()
    problems, merged = ledger.verify_all(workdir, merge=not args.no_merge)
    verify_result = {"ok": not problems, "problems": problems, "merged_spills": merged,
           "chains": [str(p) for p in ledger.workdir_chains(workdir) + [ledger.unbound_log()] if p.exists()]}
    if args.json:
        print(json.dumps(verify_result, indent=2))
    else:
        if merged:
            print(f"merged {merged} spill file(s)")
        for problem in problems:
            print(f"FAIL {problem}")
        print("chains: ok" if not problems else "chains: FAILED — stop and ask (§3.2 case 8)")
    return 0 if not problems else ledger.EXIT_CHAIN


def cmd_gate(args) -> int:
    # Every gate runs through the single evaluator — a gate passes
    # only if all earlier gates pass, and wayfinder lines are written from
    # the evaluator's verdicts (G0 through the requested gate).
    from . import evaluate as _evaluate
    workdir = _wd(args)
    gate_name = args.gate.upper()
    if gate_name in ("G4", "G6", "G0", "G1", "G2", "G3", "G5", "G7", "G8", "G9"):
        evaluation = _evaluate.evaluate(workdir, through=gate_name, report=getattr(args, "report", None))
        for gate in _evaluate.ORDER[:_evaluate.ORDER.index(gate_name) + 1]:
            passed, reason, _verdict_info = evaluation["verdicts"][gate]
            ledger.write_wayfinder(workdir, gate, passed, reason)
        passed, reason, verdict_info = evaluation["verdicts"][gate_name]
        print(f"{gate_name}: {'pass' if passed else 'fail'} — {reason}")
        if gate_name == "G3" and passed and (verdict_info or {}).get("self_read_fallback"):
            # §7.3: dda records the degraded teardown itself — at the gate call,
            # so a footer/report read stays pure and its count cannot go stale.
            from . import gates7 as _gates7
            _gates7.note_self_read_fallback(workdir)
        if passed:
            return 0
        # §7.2: dda names the breakage so the agent (and the user) know whether
        # this is "fix it, log it" or "stop and ask".
        major_reason = str((verdict_info or {}).get("major") or "").strip()
        if major_reason:
            print(f"breakage: MAJOR — stop and ask: {major_reason}")
            return EXIT_MAJOR
        print('breakage: simple — fix it, log it with `dda deviation fix "<what>" --why "<why>"`, '
              "re-run the gate")
        return 1
    if gate_name in GATE_PHASE:
        print(f"dda gate {gate_name}: not implemented in this build (arrives in build phase {GATE_PHASE[gate_name]}, SPEC §14). "
              "Failing closed.", file=sys.stderr)
        return EXIT_NOT_IMPLEMENTED
    raise DdaError(f"unknown gate {args.gate!r} (G0-G9)")


def cmd_plan(args) -> int:
    """`dda plan`: the packet, its digest, the preflight, and the one screen (§3.2)."""
    from . import plan as _plan
    workdir = _wd(args)
    exit_code, text = _plan.check(workdir)
    print(text)
    if exit_code == 0:
        ledger.write_wayfinder(workdir, "plan", True,
                               f"plan {_plan.digest(workdir)} ready — the one stop: dda approve plan")
    return exit_code


def cmd_deviation(args) -> int:
    from . import deviations as _deviations
    workdir = _wd(args)
    deviation_record = _deviations.append(workdir, args.dev_cmd, args.what, args.why, args.step)
    step_label = f" [{deviation_record['step']}]" if deviation_record.get("step") else ""
    print(f"deviation: recorded {deviation_record['type']}{step_label} — {deviation_record['what']}")
    return 0


def cmd_repair_runslog(args) -> int:
    workdir = _wd(args)
    repair_record = ledger.repair_runslog(workdir, args.call, args.why, args.session)
    print(f"repair-runslog: closed {repair_record['call']} ({repair_record['session']}) — deviation recorded; "
          "the footer discloses the repair")
    return 0


def cmd_footer(args) -> int:
    workdir = _wd(args)
    workdir.require_initialized()
    if args.check:
        path = Path(args.check)
        text = path.read_text(encoding="utf-8")
        short = args.short or footer.is_short_target(path.resolve())
        problems = footer.check(workdir, text, short=short)
        for problem in problems:
            print(f"FAIL {problem}")
        print("footer: ok" if not problems else "footer: FAILED")
        return 0 if not problems else 1
    skeleton_text = footer.skeleton(workdir, short=args.short)
    if not skeleton_text:
        raise DdaError("no lock yet; run `dda lock` first")
    sys.stdout.write(skeleton_text)
    return 0


def cmd_report(args) -> int:
    workdir = _wd(args)
    workdir.require_initialized()
    spec_lock_record = lockstate.read_lock(workdir)
    if not spec_lock_record:
        raise DdaError("no spec.lock (run `dda lock` first)")
    state, detail, _ = lockstate.quick_status(workdir)
    if state != "valid":
        raise DdaError(f"report: lock is not valid ({state}: {detail}); re-lock before reporting")
    # The slug is a bare filename confined to reports/: separators, absolute
    # paths, and '..' would write outside the reports directory (the same
    # confinement G8 applies to --report). Nested reports are rejected at
    # write time, and the G8 default scope is recursive, so no report can
    # hide in a subdirectory.
    slug = args.slug or ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", slug):
        raise DdaError("report: --slug must be a bare filename (letters, digits, '-', '_'; "
                       "no directories, separators, or '..')")
    reports_dir = workdir.root / "reports"
    reports_dir.mkdir(exist_ok=True)
    answer_path = workdir.analysis / "answer.md"
    if not answer_path.is_file():
        raise DdaError("no .analysis/answer.md to assemble the report from")
    text = read_text_raw(answer_path)
    if footer.extract(text) is None:
        # No provenance section yet: append a fresh full skeleton.
        footer_skeleton = footer.skeleton(workdir)
        if not footer_skeleton:
            raise DdaError("no lock footer available")
        text = footer.replace_footer(text, footer_skeleton)
        problems = footer.check(workdir, text)
        if problems:
            raise DdaError("report: footer does not verify: " + "; ".join(problems[:5]))
    else:
        problems = footer.check(workdir, text)
        if problems and not footer.is_short_footer(text):
            # A full provenance section that does not verify: forged or
            # tampered — never silently launder it into a fresh valid report.
            raise DdaError("report: footer does not verify: "
                           + "; ".join(problems[:5]))
        # Our own glance stamp (current or stale after an amendment), or a
        # valid full footer: rebuild it from the current lock.
        footer_skeleton = footer.skeleton(workdir)
        if not footer_skeleton:
            raise DdaError("no lock footer available")
        text = footer.replace_footer(text, footer_skeleton)
        problems = footer.check(workdir, text)
        if problems:
            raise DdaError("report: footer does not verify: "
                           + "; ".join(problems[:5]))
    # Keep the glance (short) footer on answer.md current: the G8 default
    # scope — which requires a verifiable footer on answer.md whenever it
    # exists — must see the current lock, never a stamp left from before an
    # amendment.
    try:
        answer_text = read_text_raw(answer_path)
    except DdaError:
        answer_text = ""
    if answer_text and (footer.extract(answer_text) is None or footer.is_short_footer(answer_text)):
        short_skeleton = footer.skeleton(workdir, short=True)
        if short_skeleton:
            candidate = footer.replace_footer(answer_text, short_skeleton)
            problems = footer.check(workdir, candidate, short=True)
            if problems:
                raise DdaError("report: cannot stamp a current glance footer on answer.md: "
                               + "; ".join(problems[:5]))
            if candidate != answer_text:
                answer_path.write_text(candidate, encoding="utf-8", newline="")
    report_path = reports_dir / (slug + ".md")
    text = _with_deviations(workdir, text)
    report_path.write_text(text, encoding="utf-8", newline="")
    print(f"report: wrote {report_path}")
    return 0


def _with_deviations(workdir, text: str) -> str:
    """Insert the honest record before the Provenance footer (§7.3)."""
    from . import deviations as _deviations
    entries = _deviations.lines(workdir)
    body = "\n".join(entries) if entries else "None."
    eol = footer._eol(text)
    section = ("## What the run did on its own\n\n" + body + "\n").replace("\n", eol)
    span = footer._provenance_span(text)
    if span is None:
        return text + ("" if not text or text.endswith(("\n", "\r")) else eol) + eol + section
    provenance_start = span[0]
    head, tail = text[:provenance_start], text[provenance_start:]
    gap = "" if not head or head.endswith(("\n", "\r")) else eol
    return head + gap + section + eol + tail


def cmd_gitcheck(args) -> int:
    workdir = _wd(args)
    workdir.require_initialized()
    from .ledger import git_safety_scan
    problems = git_safety_scan(workdir)
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("gitcheck: ok")
    return 0


def cmd_abandon(args) -> int:
    workdir = _wd(args)
    workdir.require_initialized()
    released = binding.release(workdir, cause="abandon", reason=args.reason)
    print(f"abandoned {workdir.root}: {len(released)} session(s) unbound; workdir inactive")
    return 0


def cmd_version(args) -> int:
    print(f"dda {__version__}")
    return 0


def _kind_artifact_workdir(args) -> tuple:
    """Split `approve(d) kind [artifact] [workdir]`: a lone path-like positional is the workdir."""
    kind, artifact, workdir = args.kind, args.artifact, args.workdir
    if artifact is not None and workdir is None and (
            os.sep in artifact or "/" in artifact or Path(artifact).is_dir()):
        workdir, artifact = artifact, None
    return kind, artifact, workdir


def cmd_approve(args) -> int:
    kind, artifact, workdir_arg = _kind_artifact_workdir(args)
    workdir = Workdir.at(workdir_arg or os.getcwd(), args.milestone)
    if not args.yes:
        raise DdaError("an approval IS the chat yes: pass the words you said, verbatim, "
                       'with --yes "..." (there is nothing else to record)')
    approval_result = approvals.do_approve(workdir, kind, artifact=artifact, who=args.who,
                               yes=args.yes, when=args.when, message=args.message)
    print(f"recorded {approval_result['kind']} {approval_result['digest'][:16]} — commit {approval_result['commit'][:12]} "
          f"(chat yes from {approval_result['who']} at {approval_result['when']})")
    print(f"  yes: {approval_result['yes']}")
    print(f"  run `dda approved {approval_result['kind']}` to record the reading of that yes")
    return 0


def cmd_approved(args) -> int:
    kind, artifact, workdir_arg = _kind_artifact_workdir(args)
    workdir = Workdir.at(workdir_arg or os.getcwd(), args.milestone)
    verdict = approvals.do_approved(workdir, kind, artifact=artifact)
    shown = (verdict.get("digest") or artifact or kind)[:16]
    # Typed state, uppercase for visibility (MISSING, UNCOMMITTED, STALE,
    # MALFORMED, RECORDED). The record always prints who said yes, when, and
    # the exact digest (and the words, when the record has them):
    # "RECORDED - chat yes from <name> at 2026-11-22".
    print(f"{args.kind} {shown}: {verdict['state'].upper()} - {approvals.method_label(verdict)}")
    if verdict.get("yes"):
        print(f"  yes: \"{verdict['yes']}\"")
    print(f"  {verdict['reason']}")
    return 0


def cmd_doctor(args) -> int:
    workdir = None
    if args.workdir or args.milestone:
        workdir = _wd(args)
    elif Path(os.getcwd(), ".analysis", "config.yaml").is_file():
        workdir = _wd(args)
    doctor_report = doctor.run(workdir)
    if args.json:
        print(json.dumps(doctor_report, indent=2))
        return 0 if doctor_report["ok"] else 1
    for section, checks in doctor_report["sections"].items():
        print(f"[{section}]")
        for check in checks:
            mark = {"pass": "ok", "fail": "FAIL", "warn": "warn", "skip": "skip"}[check["status"]]
            print(f"  {mark} {check['name']}" + (f": {check['detail']}" if check.get("detail") else ""))
    if doctor_report["failures"]:
        print("doctor: FAIL — " + ", ".join(doctor_report["failures"]))
        return 1
    if doctor_report.get("warnings"):
        print("doctor: ok (" + ", ".join(doctor_report["warnings"]) + " — reported, does not block a run)")
        return 0
    print("doctor: ok")
    return 0


def cmd_baseline(args) -> int:
    workdir = None
    if args.workdir or args.milestone:
        workdir = _wd(args)
        workdir.require_initialized()
    elif Path(os.getcwd(), ".analysis", "config.yaml").is_file():
        workdir = _wd(args)
    else:
        session_id = os.environ.get("HERMES_SESSION_ID") or ""
        if session_id:
            try:
                session_binding = binding.get_binding(session_id)
            except DdaError:
                session_binding = None
            if session_binding and session_binding.get("workdir") and Path(session_binding["workdir"], ".analysis", "config.yaml").is_file():
                workdir = Workdir.at(session_binding["workdir"], session_binding.get("milestone"))
    exit_code, lines = kernel.do_baseline_install(args.yes, wd=workdir)
    for line in lines:
        print(line)
    return exit_code


def cmd_meta(args) -> int:
    workdir = _wd(args)
    text, _run_record = kernel.do_meta(workdir, args.alias, session=args.session or os.environ.get("HERMES_SESSION_ID") or "")
    print(text, end="")
    return 0


def _parse_sets(pairs: list[str]) -> dict:
    header = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise DdaError(f"bad --set {pair!r} (want field=value; fields: {', '.join(kernel.HEADER_FIELDS)})")
        field_name, field_value = pair.split("=", 1)
        field_name = field_name.strip().lower().replace("-", "_")
        if field_name not in kernel.HEADER_FIELDS:
            raise DdaError(f"unknown header field {field_name!r} (fields: {', '.join(kernel.HEADER_FIELDS)})")
        header[field_name] = field_value.strip()
    return header


def cmd_variant(args) -> int:
    workdir = _wd(args)
    if args.list:
        variant_registrations = kernel.registrations(workdir)
        if not variant_registrations:
            print("no variants registered")
            return 0
        locked_variant = kernel.locked_variant_id(workdir)
        for variant_id in sorted(variant_registrations):
            variant_record = variant_registrations[variant_id]
            frozen = kernel.frozen_hash(workdir, variant_id)
            run_count = len(kernel.run_entries(workdir, variant_id))
            mark = " [locked]" if variant_id == locked_variant else ""
            print(f"{variant_id}{mark}: key={(variant_record.get('variant_key') or '')[:12]} label={variant_record.get('label')} "
                  f"frozen={frozen[:12] if frozen else '-'} runs={run_count} why={variant_record.get('why')}")
        return 0
    if args.locked:
        lock_entry = kernel.mark_locked(workdir, args.locked)
        print(f"locked variant: {lock_entry['variant']}")
        return 0
    if not args.id:
        raise DdaError("usage: `dda variant <id> --why \"...\" [--parent P] [--label L] [--set k=v ...]`; "
                       "`dda variant --locked <id>`; `dda variant --list`")
    variant_record = kernel.register_variant(workdir, args.id, parent=args.parent, why=args.why or "",
                                  label=args.label, header=_parse_sets(args.set))
    print(f"variant {variant_record['variant']}: key={variant_record['variant_key'][:12]} label={variant_record['label']}")
    return 0


def cmd_run(args) -> int:
    workdir = _wd(args)
    script_args = list(args.rest or [])
    if script_args[:1] == ["--"]:
        script_args = script_args[1:]
    run_record = kernel.do_run(workdir, args.variant, args.script, script_args,
                        session=args.session or os.environ.get("HERMES_SESSION_ID") or "",
                        seed=args.seed)
    print(f"run {run_record['run_id']} (variant {run_record['variant']}, seed {run_record['seed']}): "
          f"record runs/kernels/{run_record['run_id']}.json, blob {run_record['blob']}")
    return 0


def cmd_packet(args) -> int:
    from . import review as _review
    workdir = _wd(args)
    try:
        stage = _review.normalize_stage(args.stage)
    except DdaError as exc:
        print(f"dda: {exc}", file=sys.stderr)
        return 1
    try:
        packet_info = _review.do_packet(workdir, stage)
    except DdaError as exc:
        print(f"dda packet {stage}: {exc}", file=sys.stderr)
        return exc.code
    print(f"packet {stage}: {packet_info['packet_hash']} ({packet_info['files']} files, ~{packet_info['tokens']} tokens)")
    print(f"  {packet_info['dir']}")
    return 0


def cmd_review(args) -> int:
    from . import review as _review
    workdir = _wd(args)
    if args.review_cmd == "list":
        from pathlib import Path as _Path
        raw_stage_arg = args.stage
        if raw_stage_arg is not None and _Path(str(raw_stage_arg)).exists():
            workdir = Workdir.at(str(raw_stage_arg), getattr(args, "milestone", None))
            stage = None
        else:
            try:
                stage = _review.normalize_stage(raw_stage_arg) if raw_stage_arg else None
            except DdaError as exc:
                print(f"dda: {exc}", file=sys.stderr)
                return 1
        calls = _review.existing_calls(workdir, stage) if stage else (
            _review.existing_calls(workdir, "teardown") + _review.existing_calls(workdir, "post-result"))
        if not calls:
            print("no goldfish calls recorded")
            return 0
        for call_record in sorted(calls, key=lambda c: (str(c.get("stage")), str(c.get("round")), int(c.get("seq") or 0))):
            print(f"{call_record.get('stage')} round {call_record.get('round')} seq {call_record.get('seq')}: {call_record.get('verdict')} "
                  f"(req {call_record.get('provider_request_id')}, model {call_record.get('model')}, "
                  f"packet {str(call_record.get('packet_hash'))[:12]})")
        return 0
    try:
        review_info = _review.do_review_run(workdir, args.stage, round_=args.round, model=args.model)
    except DdaError as exc:
        print(f"dda review run: {exc}", file=sys.stderr)
        return exc.code
    print(f"goldfish {review_info['stage']}: {review_info['summary']}")
    return 0


def cmd_profile(args) -> int:
    from . import stage8 as _stage8
    workdir = _wd(args)
    try:
        profile_record = _stage8.do_profile(workdir)
    except DdaError as exc:
        print(f"dda profile: {exc}", file=sys.stderr)
        return exc.code
    snapshot_count = sum(1 for r in profile_record["aliases"].values() if r.get("kind") == "snapshot")
    live_only_count = sum(1 for r in profile_record["aliases"].values() if r.get("kind") == "live-only")
    print(f"profile: {len(profile_record['aliases'])} source(s) at {profile_record['asof']} "
          f"({snapshot_count} snapshot(s), {live_only_count} live-only fingerprint(s))")
    return 0


def cmd_verify(args) -> int:
    from . import stage8 as _stage8
    workdir = _wd(args)
    try:
        verify_record = _stage8.do_verify(workdir)
    except DdaError as exc:
        print(f"dda verify: {exc}", file=sys.stderr)
        return exc.code
    print(f"verify: locked variant {verify_record['variant']!r}: {verify_record['status']}")
    return 0


def cmd_evals(args) -> int:
    from . import evals as _evals
    workdir = _wd(args)
    if args.evals_cmd == "new":
        try:
            case_record = _evals.do_new(
                workdir, args.title, args.triggers,
                what_happened=args.what_happened or "",
                what_wrong=args.what_wrong or "",
                correct_behavior=args.correct_behavior or "",
                check_file=args.check_file,
                check_sha256=args.check_sha256,
                review_question=args.review_question or "",
                source=args.source or "")
        except DdaError as exc:
            print("dda evals new: " + str(exc), file=sys.stderr)
            return exc.code or 1
        print("drafted correction case " + case_record["case"] + ": " + case_record["path"])
        for warning in case_record["warnings"]:
            print("warning: " + warning, file=sys.stderr)
        print("next: get a signed correction approval "
              "(dda approve correction " + case_record["case"] + " + "
              "dda approved correction " + case_record["case"] + "), then dda evals run")
        return 0
    if args.evals_cmd == "match":
        try:
            matched = _evals.do_match(workdir)
        except DdaError as exc:
            print("dda evals match: " + str(exc), file=sys.stderr)
            return exc.code or 1
        if args.json:
            print(json.dumps(matched, indent=2, sort_keys=True))
            return 0
        if not matched:
            print("no correction evals matched (none binding for this spec)")
            return 0
        for match_entry in matched:
            binding_label = "bound" if match_entry["bound"] else "unbound (draft: needs a correction approval)"
            print(match_entry["case"] + ": " + binding_label + "; verified=" + str(match_entry["verified"])
                  + " triggers=" + ",".join(match_entry["triggers"]))
        return 0
    if args.evals_cmd == "run":
        try:
            eval_result = _evals.do_run(workdir)
        except DdaError as exc:
            print("dda evals run: " + str(exc), file=sys.stderr)
            return exc.code or 1
        if args.json:
            print(json.dumps(eval_result, indent=2, sort_keys=True))
            return 0 if eval_result["ok"] else 1
        if not eval_result["matched"]:
            print("no correction evals matched: nothing to run")
            return 0
        for case_result in eval_result["results"]:
            bound = "bound" if {m["case"]: m for m in eval_result["matched"]}.get(case_result["case"], {}).get("bound") else "unbound"
            note = (" -- " + case_result["note"]) if case_result.get("note") else ""
            print(case_result["case"] + " [" + bound + "]: " + case_result["status"] + note)
        for failed_case in eval_result["failed_unbound"]:
            print("note: " + failed_case["case"] + " failed but is unbound (draft); "
                  "bind it with a correction approval to enforce", file=sys.stderr)
        if not eval_result["ok"]:
            print("bound correction eval(s) failed (stop-and-ask case 5 at DECIDE+)",
                  file=sys.stderr)
            return 1
        return 0
    raise DdaError("unknown evals subcommand %r" % (args.evals_cmd,), code=3)


def cmd_pending(args) -> int:
    phase = PENDING[args.command]
    print(f"dda {args.command}: not implemented in this build (arrives in build phase {phase}, SPEC §14). "
          "Failing closed.", file=sys.stderr)
    return EXIT_NOT_IMPLEMENTED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dda", description="Disciplined data analysis CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparser = subparsers.add_parser("init", help="create the workdir layout")
    subparser.add_argument("path", nargs="?", default=".")
    subparser.add_argument("--force", action="store_true")
    subparser.set_defaults(func=cmd_init)

    subparser = subparsers.add_parser("status", help="active workdirs and bound sessions")
    subparser.add_argument("--json", action="store_true")
    subparser.set_defaults(func=cmd_status)

    subparser = subparsers.add_parser("start", help="bind this session to a workdir")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--session")
    subparser.add_argument("--rebind", action="store_true")
    subparser.set_defaults(func=cmd_start)

    subparser = subparsers.add_parser("release", help="unbind all sessions from a workdir and deactivate it")
    subparser.add_argument("workdir", nargs="?")
    subparser.set_defaults(func=cmd_release)

    subparser = subparsers.add_parser("hash", help="compute the lock hash for the current spec (no side effects)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--json", action="store_true")
    subparser.set_defaults(func=cmd_hash)

    subparser = subparsers.add_parser("install", help="print the Hermes hooks block (optionally create the plugin venv)")
    subparser.add_argument("--venv", action="store_true", help="create the shared SDDA home venv with uv first")
    subparser.add_argument("--print", action="store_true", help="print only (default)")
    subparser.set_defaults(func=cmd_install)

    subparser = subparsers.add_parser("baseline", help="the pinned kernel data stack (§10.1a)")
    baseline_subparsers = subparser.add_subparsers(dest="baseline_cmd", required=True)
    install_parser = baseline_subparsers.add_parser("install", help="install the whole pinned set after the user's yes, then verify each package")
    install_parser.add_argument("--yes", required=True, metavar="WORDS", help="the user's words agreeing to this install")
    install_parser.add_argument("workdir", nargs="?")
    install_parser.add_argument("--milestone")
    install_parser.set_defaults(func=cmd_baseline)

    subparser = subparsers.add_parser("lock", help="lock the spec (git commit + ledger entry)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--amend", metavar="REASON", help="re-lock a changed spec as an amendment")
    subparser.set_defaults(func=cmd_lock)

    subparser = subparsers.add_parser("verify-chain", help="merge spill files and verify every evidence chain")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--no-merge", action="store_true", help="verify only; unmerged spills count as faults")
    subparser.add_argument("--json", action="store_true")
    subparser.set_defaults(func=cmd_verify_chain)

    subparser = subparsers.add_parser("gate", help="run a gate check and write its Wayfinder line (G0-G9)")
    subparser.add_argument("gate")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--report", default=None, help="G8 only: check just this report file")
    subparser.set_defaults(func=cmd_gate)

    subparser = subparsers.add_parser("plan", help="build the plan packet, its digest, and the one-stop summary")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_plan)

    subparser = subparsers.add_parser("deviation", help="record what the run did on its own after the plan yes")
    deviation_subparsers = subparser.add_subparsers(dest="dev_cmd", required=True)
    for subcommand_name, subcommand_help in (("fix", "a repair the run made without asking"),
                         ("call", "a judgment call the run made without asking")):
        deviation_parser = deviation_subparsers.add_parser(subcommand_name, help=subcommand_help)
        deviation_parser.add_argument("what", help="one line: what was done")
        deviation_parser.add_argument("--why", required=True, help="one line: why it was the smallest correct act")
        deviation_parser.add_argument("--step", default=None, metavar="G6", help="the gate or step it happened at")
        deviation_parser.add_argument("workdir", nargs="?")
        deviation_parser.add_argument("--milestone")
        deviation_parser.set_defaults(func=cmd_deviation)

    subparser = subparsers.add_parser("repair-runslog",
                       help="close a dangling runs.log `seen` left by a lost worker (§6.8)")
    subparser.add_argument("--call", required=True, help="the dangling call id (seen without done)")
    subparser.add_argument("--why", required=True, help="human-recorded reason for the repair")
    subparser.add_argument("--session", default=None, help="session id when the call id is not unique")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_repair_runslog)

    subparser = subparsers.add_parser("profile", help="snapshot/fingerprint every locked source (SPEC §10.3)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_profile)

    subparser = subparsers.add_parser("verify", help="replay the locked variant against the snapshot (SPEC §10.3)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_verify)

    subparser = subparsers.add_parser("meta", help="metadata-only access to a data-root alias (names, types, counts)")
    subparser.add_argument("alias")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--session")
    subparser.set_defaults(func=cmd_meta)

    subparser = subparsers.add_parser("variant", help="register an analytic variant (freeze-on-first-run)")
    subparser.add_argument("id", nargs="?")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--why", default="")
    subparser.add_argument("--parent")
    subparser.add_argument("--label", choices=list(kernel.VARIANT_LABELS))
    subparser.add_argument("--set", action="append", default=[], metavar="FIELD=value")
    subparser.add_argument("--locked", metavar="ID")
    subparser.add_argument("--list", action="store_true")
    subparser.set_defaults(func=cmd_variant)

    subparser = subparsers.add_parser("run", help="run a variant script in the locked-down kernel")
    subparser.add_argument("--variant", required=True)
    subparser.add_argument("script", help="variant script; dda options must come before this path")
    subparser.add_argument("rest", nargs=argparse.REMAINDER, help="script arguments (after an optional `--`)")
    # NOTE: REMAINDER swallows a trailing positional, so the workdir is a flag here.
    subparser.add_argument("--workdir")
    subparser.add_argument("--milestone")
    subparser.add_argument("--session")
    subparser.add_argument("--seed", type=int)
    subparser.set_defaults(func=cmd_run)

    subparser = subparsers.add_parser("footer", help="print a provenance footer skeleton, or --check a report")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--check", metavar="FILE")
    subparser.add_argument("--short", action="store_true", help="glance footer (answer.md)")
    subparser.set_defaults(func=cmd_footer)

    subparser = subparsers.add_parser("abandon", help="record abandonment in the ledger and release the workdir")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--reason", required=True)
    subparser.set_defaults(func=cmd_abandon)

    subparser = subparsers.add_parser("report", help="assemble reports/<slug>.md from answer.md + footer")
    subparser.add_argument("--slug", required=True)
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_report)

    subparser = subparsers.add_parser("gitcheck", help="fail if data or secret files are tracked, staged, or untracked-in-git-reach")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_gitcheck)

    subparser = subparsers.add_parser("approve", help="record the user's chat yes for the current content and commit the record")
    subparser.add_argument("kind", help=f"approval kind: {', '.join(approvals.KINDS)}")
    subparser.add_argument("artifact", nargs="?", help="case/definition selector, or the digest itself (digests are computed by dda; free-form tokens are rejected)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--yes", required=True,
                   help="the words you said in chat, verbatim: this IS the approval")
    subparser.add_argument("--who", help="who said yes (default: the single configured approver)")
    subparser.add_argument("--when", help="when the yes was said: a date (2026-11-22), an ISO date-time, or now (default)")
    subparser.add_argument("-m", "--message", help="approval note recorded in the approval file")
    subparser.set_defaults(func=cmd_approve)

    subparser = subparsers.add_parser("approved", help="re-read a recorded yes and record the verdict in approvals.index.jsonl")
    subparser.add_argument("kind", help=f"approval kind: {', '.join(approvals.KINDS)}")
    subparser.add_argument("artifact", nargs="?", help="digest, digest prefix, or case/definition selector (defaults to the current digest)")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_approved)

    subparser = subparsers.add_parser("doctor", help="health checks: interpreter, hooks, approver keys, workdir, heartbeat")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.add_argument("--json", action="store_true")
    subparser.set_defaults(func=cmd_doctor)

    subparser = subparsers.add_parser("version")
    subparser.set_defaults(func=cmd_version)

    subparser = subparsers.add_parser("packet", help="assemble the goldfish review packet for a stage")
    subparser.add_argument("stage", help="teardown (pre-data) or post-result")
    subparser.add_argument("workdir", nargs="?")
    subparser.add_argument("--milestone")
    subparser.set_defaults(func=cmd_packet)

    subparser = subparsers.add_parser("review", help="one-shot goldfish review calls (no tools, no memory)")
    review_subparsers = subparser.add_subparsers(dest="review_cmd", required=True)
    review_run_parser = review_subparsers.add_parser("run", help="send one goldfish request for a stage")
    review_run_parser.add_argument("stage", help="teardown (pre-data) or post-result")
    review_run_parser.add_argument("workdir", nargs="?")
    review_run_parser.add_argument("--milestone")
    review_run_parser.add_argument("--round", default=None, help="re-run only this round (at most once per round)")
    review_run_parser.add_argument("--model", default=None, help="model id (default: config goldfish_models[0] or 'default')")
    review_run_parser.set_defaults(func=cmd_review)
    review_list_parser = review_subparsers.add_parser("list", help="list recorded goldfish calls")
    review_list_parser.add_argument("stage", nargs="?", default=None)
    review_list_parser.add_argument("workdir", nargs="?")
    review_list_parser.add_argument("--milestone")
    review_list_parser.set_defaults(func=cmd_review)

    subparser = subparsers.add_parser("evals", help="correction evals: draft, match, run (SPEC §9)")
    evals_subparsers = subparser.add_subparsers(dest="evals_cmd", required=True)
    evals_new_parser = evals_subparsers.add_parser("new", help="draft a correction case in evals/corrections/NNN")
    evals_new_parser.add_argument("--title", required=True)
    evals_new_parser.add_argument("--triggers", required=True,
                   help="comma-separated aliases, definition names, pattern tags")
    evals_new_parser.add_argument("--what-happened", default="")
    evals_new_parser.add_argument("--what-wrong", default="")
    evals_new_parser.add_argument("--correct-behavior", default="")
    evals_new_parser.add_argument("--check-file", default=None,
                   help="deterministic check file under outputs/ or derived/")
    evals_new_parser.add_argument("--check-sha256", default=None, help="64 hex digits of the expected file")
    evals_new_parser.add_argument("--review-question", default="")
    evals_new_parser.add_argument("--source", default="", help="date (UTC) + who reported the correction")
    evals_new_parser.add_argument("workdir", nargs="?")
    evals_new_parser.add_argument("--milestone")
    evals_new_parser.set_defaults(func=cmd_evals)
    evals_match_parser = evals_subparsers.add_parser("match", help="list every binding case matching this spec")
    evals_match_parser.add_argument("workdir", nargs="?")
    evals_match_parser.add_argument("--milestone")
    evals_match_parser.add_argument("--json", action="store_true")
    evals_match_parser.set_defaults(func=cmd_evals)
    evals_run_parser = evals_subparsers.add_parser("run", help="run deterministic checks for matched cases")
    evals_run_parser.add_argument("workdir", nargs="?")
    evals_run_parser.add_argument("--milestone")
    evals_run_parser.add_argument("--json", action="store_true")
    evals_run_parser.set_defaults(func=cmd_evals)

    for name in PENDING:
        subparser = subparsers.add_parser(name, help=f"(build phase {PENDING[name]}; fails closed)")
        subparser.add_argument("rest", nargs=argparse.REMAINDER)
        subparser.set_defaults(func=cmd_pending)
    return parser


def main(argv=None) -> int:
    # The reviewer key lives in ~/.hermes/dda/goldfish.yaml, not in the
    # environment: an exported key is readable through /proc/<ppid>/environ
    # by every child this process spawns — including the analysis kernel.
    # Scrub it before anything runs (no-op when it is already absent).
    review.scrub_provider_key_env()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except DdaError as exc:
        print(f"dda: {exc}", file=sys.stderr)
        return exc.code
    except chain.ChainBusy as exc:
        print(f"dda: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
