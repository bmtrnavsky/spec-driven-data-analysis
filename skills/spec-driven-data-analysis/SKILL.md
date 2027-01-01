---
name: spec-driven-data-analysis
description: Use on any data task (a number, metric, comparison, query, dataset or chart someone must trust). Offers the DDA loop, routes to the data analyst agent when one exists, otherwise asks and binds this session with `dda start`.
---

# spec-driven-data-analysis (orchestrator)

One job: make sure a data answer that matters runs under DDA, in the right
session, with the guardrails live from the first `dda start`.

`dda` below means `python <plugin dir>/scripts/dda.py` (Windows:
`<plugin dir>\scripts\dda.cmd`) unless `dda` is on PATH. Python 3.11+.
Run every `dda` command alone: no `&&`, `;`, or pipes. A chained command
is judged as ordinary shell, not as `dda`.

## 0. The plan stop

The run has **one** stop. After Define and Teardown, run `dda plan`. It prints
one screen (question, decision, tier and rung, sources, metric pins — registry
or proposed, cuts, thresholds, the config hash) and a 16-character digest.

Block `needs_input` **exactly once**, at that stop, with reason
`DDA plan stop: <digest16>`, carrying the summary and this command:
`dda approve plan <digest16> --yes "<their words>"`. Never block again during
the run unless `dda gate` exits 5 — then block with reason
`DDA major: <one line>` — or a hard rule below applies. A plan yes never
covers publishing: the G8 sign-off is its own block,
`DDA publish sign-off: <digest16>`.

Hard rules dda cannot see: no writes outside the workdir, no money, no
irreversible action, no publishing without the sign-off, no acting on a
credential you lack, and no second attempt at a step that already failed one
genuine fix — those stop and ask. Every fix or judgment call you make on your
own is logged with `dda deviation fix|call "<what>" --why "<why>"`, and the
report prints the entries.

## 1. Offer

On any data task, offer DDA once, in one line, before touching data:
"This is a data question. Run it under DDA (question locked before the
data opens, every number re-runnable)? Tier guess: EXPLORE / DECIDE / PUBLISH."
- No: do the task normally, and say once that the answer is not DDA-checked.
  Do not ask again in this task.
- Yes: go to 2.

## 2. Route

Look for a designated data analyst agent: your own instructions, roster,
or the profiles your board can assign to.
- **One exists and it is not you:** hand off. Do not open the data and do not
  run `dda start` yourself. Use the card opener in section 4. On a Hermes
  kanban board, assign the card to that profile.
- **None exists, or it is you:** go to 3.

## 3. Bind this session (single agent, or you are the analyst)

1. Pick the workdir: an absolute path inside a git repo. Use your setup's
   default location if it names one; otherwise ask the user.
2. Next tool call, before any data read: `dda start <ABS_WORKDIR>`.
   If it says the workdir is not a dda workdir (no `.analysis/config.yaml`):
   `dda init <ABS_WORKDIR>`, then `dda start <ABS_WORKDIR>`.
3. Then `dda status`. It must show this session bound to <ABS_WORKDIR>
   and `hooks: seen`. If it shows `hooks: NOT seen`, stop and tell the user
   plainly: the guardrails are not running in this agent's profile, and
   `dda install` prints the block to add to its config. Do not edit hook
   config yourself: the guarded agent never installs its own guards.
4. Kernel baseline, before the work starts: `dda doctor` must show
   `[kernel-baseline]` with no FAIL. A `FAIL` means a baseline package is
   missing or unimportable and `dda run` will refuse: do not start, and do not
   install anything yourself. First check `[interpreter]`: when `venv-home`
   warns, the shared interpreter is missing and baseline install refuses — the
   command is `dda install --venv`; baseline install applies only once the
   shared interpreter exists. Report what is missing, the pinned versions, the
   interpreter it targets, and the exact command the section names, and ask
   once. On a yes, run that command (`dda install --venv` when the shared
   interpreter is missing, otherwise `dda baseline install --yes "<their words>"`),
   then `dda doctor` again and read the per-package result back to them. A package
   still missing stops the work: say which one. Install only before a run,
   never during one. A `warn` line (`baseline-wrap:*`) is not that: the package
   is installed and the run proceeds, but that library's native guardrail is
   detect-only, so say so once and carry it into the report (§10.1b). Packages
   a project adds go in `.analysis/kernel.yaml`, not in the baseline.
5. Run the loop (SPEC.md §3):
   Intake -> Define -> Economy+Tier -> Teardown -> LOCK -> Profile -> Analyze -> Verify -> Report -> Archive.

## 4. Card opener (routed work)

Paste this at the top of the analyst's card, filled in:

    DDA card. Workdir: <ABS_WORKDIR> (inside a git repo).
    Question: <one sentence>. Decision it informs: <one sentence>. Tier guess: <tier>.
    1. First tool call, alone: dda start <ABS_WORKDIR>
       (not a dda workdir? dda init <ABS_WORKDIR>, then dda start <ABS_WORKDIR>)
    2. Second tool call: dda status. Confirm the workdir, and confirm "hooks: seen".
       Hooks not seen: block the card, "DDA guardrails are not running in this profile."
    3. Before any run: dda doctor. If [kernel-baseline] shows FAIL, report it and ask;
       on a yes run the command doctor names: dda install --venv first when the shared
       interpreter is missing (baseline install refuses without it), otherwise
       dda baseline install --yes "<their words>"; then dda doctor again.
       A warn on baseline-wrap:* does not block: note it and run.
    4. At each human stop (spec, tier, config, report), block the card with the exact
       `dda approve ...` command for the user to run in their own terminal.
    5. Keep every data read in this session. A subagent is a new, unbound session.
       The reviewer is `dda review run`, never a subagent.

## Hard rules

- Guardrails judge every call after the first `dda start`, not from session start.
  Say it that way. Never claim more.
- Never run `dda approve`, `dda release`, or `dda abandon`. They are the user's,
  typed in their own terminal (SPEC §4.5, §6.0). The hooks refuse them anyway.
- No data reads in subagents. Their reads are unbound and label the lock post-data.
- Never install baseline packages without a human yes, and never during a run.
- The user can say no to DDA. Respect it and disclose it once.
