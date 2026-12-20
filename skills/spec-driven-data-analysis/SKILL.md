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
4. Run the loop (SPEC.md §3):
   Intake -> Define -> Economy+Tier -> Teardown -> LOCK -> Profile -> Analyze -> Verify -> Report -> Archive.

## 4. Card opener (routed work)

Paste this at the top of the analyst's card, filled in:

    DDA card. Workdir: <ABS_WORKDIR> (inside a git repo).
    Question: <one sentence>. Decision it informs: <one sentence>. Tier guess: <tier>.
    1. First tool call, alone: dda start <ABS_WORKDIR>
       (not a dda workdir? dda init <ABS_WORKDIR>, then dda start <ABS_WORKDIR>)
    2. Second tool call: dda status. Confirm the workdir, and confirm "hooks: seen".
       Hooks not seen: block the card, "DDA guardrails are not running in this profile."
    3. At each human stop (spec, tier, config, report), block the card with the exact
       `dda approve ...` command for the user to run in their own terminal.
    4. Keep every data read in this session. A subagent is a new, unbound session.
       The reviewer is `dda review run`, never a subagent.

## Hard rules

- Guardrails judge every call after the first `dda start`, not from session start.
  Say it that way. Never claim more.
- Never run `dda approve`, `dda release`, or `dda abandon`. They are the user's,
  typed in their own terminal (SPEC §4.5, §6.0). The hooks refuse them anyway.
- No data reads in subagents. Their reads are unbound and label the lock post-data.
- The user can say no to DDA. Respect it and disclose it once.
