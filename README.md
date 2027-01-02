# A data analyst that shows its work

![Terminal demo: SDDA locks a spec before the data is opened, then finds the planted duplicate](docs/terminal-demo.gif)

![Spec Driven Data Analysis](docs/social-preview.png)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Hermes Plugin](https://img.shields.io/badge/Hermes-Plugin-teal.svg)](https://hermes-agent.nousresearch.com/docs)
[![Version](https://img.shields.io/badge/version-0.9.13-orange.svg)](docs/CHANGELOG.md)
[![Emerging in Awesome AI Agents](https://img.shields.io/badge/Emerging_in-Awesome_AI_Agents-0969da)](https://nipunaranasinghe.github.io/awesome-ai-agents/#emerging?q=spec-driven-data-analysis)

> **Updating from 0.9.11 or older?** Read [Upgrade, uninstall, or fix a lockout](#upgrade-uninstall-or-fix-a-lockout)
> first. The safety hooks fail closed, so an update that removes the interpreter they name blocks every tool in
> that profile until the hooks are fixed.

## What it does

Spec Driven Data Analysis makes an AI's data work checkable.

Ask an AI for a number and you get one, stated with confidence. You cannot see
which question it answered, which rows it dropped, or whether the method was
chosen before or after the first result looked good. This pack changes the
order of events. You write the question down, and the way it will be answered,
before the data is opened. The work then runs through one controlled path, and
a reviewer with no memory of the build checks it before the number reaches you.

The ordering is the point. A locked plan does not make a model honest. It makes
a convenient choice visible afterwards. So the question being checked is not
whether the model is clever. It is whether the answer was chosen before or
after the number appeared.

The pack is for anyone who has to hand a number to another person and defend
it, without being a data engineer. Strict checklists for analysis exist, but
they are written for engineers: gate codes, file trees, a pipeline you have to
operate yourself. This one is written for the person who stands behind the
result.

It is a plugin: built for Hermes, portable to any agent that can load skill
files.

## Run the demo

One command, under a minute, no data of your own and no API key:

```bash
python examples/run_demo.py
```

It builds a throwaway workdir with its own git repo, locks a short spec before
the sample data is opened, audits `examples/sample_orders.csv` (one planted
defect: `order_id` `A-1013` is exported twice), snapshots and fingerprints the
file, then writes a provenance report and checks it line by line. The run stays
at EXPLORE, so no approval is needed and nothing is published. Real output, trimmed to the main lines:

```text
lock        v1 6710dfe1d46b — pre-data
            committed 724c70999bf7 (the lock is a git commit, not a note)
audit       25 rows — 24 distinct order_id, 1 duplicated (A-1013), 0 blank amount
            table orders.csv: 5 columns, ~25 rows
profile     orders.csv sha256 add4615eb126 — 25 rows, 5 columns
provenance  provenance.md — footer: ok
chain       chains: ok

demo ok in 6.7s — lock 6710dfe1d46b, defect A-1013 found, footer verified
```

`demo ok` is a result, not a claim: the script exits non-zero if the lock label,
the row count, the planted defect, the snapshot hash, the footer, or the chain
disagrees. `--keep` leaves the workdir on disk. The script runs the same CLI as
a subprocess and never touches this repo's git history.

## How it works

One loop per question, or per milestone of a larger analysis:

    Intake -> Define -> Economy+Tier -> Teardown -> LOCK -> Profile -> Analyze -> Verify -> Report -> Archive

In plain words:

**Before the lock** you and the agent work in the open. Research, read
documentation, shape the question. Nothing is frozen and nothing is at risk.

**The lock is the hinge.** The spec — the question, the definitions, the
sources, and the plan for answering it — is fingerprinted and committed to
git. A fingerprint is a short code computed from the text, so any later edit
produces a different one. From that moment the question is fixed, and so is the
evidence about it.

**After the lock the runner is closed.** Data reads go through a single
controlled path. Every run gets an id. Each version of the analysis script (one
version is called a variant) freezes the first time it runs. Research access is
gone, because the point is that you can no longer go looking for a friendlier
answer.

**The reviewer has no memory of the build.** The project calls it the goldfish.
At teardown, and again after results, a separate context reads a packet of
evidence and reports what it sees. It cannot edit the spec, cannot run
anything, and cannot approve its own work. Forgetting is the point.

**The evidence is append-only.** It lives in `.analysis/`. Each entry records
its position in the list and the fingerprint of the entry before it. Entries
can be added, never edited. Change something in the middle and the chain says
so.

What the loop refuses: no changing the question after seeing the answer, no
number that cannot be re-run, no self-grading by the builder, no dropped failed
approaches. It also refuses re-running until something looks green, an approval
without a recorded yes, data reads around the runner, and any chart without a
path back to a locked spec and a recorded yes.

Each refusal is tested, not asserted: `python scripts/test.py fast` (product
tier), `python scripts/test.py full` (the whole suite), `python redteam/run.py`
(GREEN means every prevention held), `python -m tests.revert validate --matrix`
(probe certifications). Full pipeline, checkpoint table, and the reasoning
behind each rule: [SPEC.md](SPEC.md).

## Stakes-aware, not one-size-fits-all

Every job gets a tier. **EXPLORE** means looking around, nothing at risk.
**DECIDE** means a choice gets made on this answer. **PUBLISH** means it goes to
someone else. The tier sets how much review is required, whether you have to
say yes first, and how much evidence has to exist. A glance gets one line of
plan. A decision that costs real money gets the full chain and an independent
second opinion.

The agent cannot lower its own tier to skip the reviewer. Setting the tier too
low is the cheat that matters most, so it is the one the checks watch hardest.

## How to use it

**One stop.** The agent writes the spec and the metric definitions, then runs
`dda plan`. You get one screen and one command: `dda approve plan <digest>
--yes "<your words>"`. That single yes covers the tier, the spec, the config,
and the definitions, and the run then goes to completion without asking again.
The only other stops are a major issue — something that changes what the plan
says the answer is — and the publish sign-off at PUBLISH tier, which is always
a separate yes. Every fix or judgment call the run makes on its own goes in the
deviation log, and the report prints it. The log is self-reported: the
cross-checks are the ones the footer already prints (amendments, variants
tried, the gate history in wayfinder).

**Install.** Paste this to your agent:

> Install the spec-driven-data-analysis plugin, then use it for my next
> analysis. Write the question down first, and do not open the data until I say
> the spec is right.

Or install it yourself with `hermes plugins install spec-driven-data-analysis`.
Update with `hermes plugins update spec-driven-data-analysis`. Never copy a
folder over an install: that moves you off the reviewed version.

**Ask your question.** Say what number you need and who it is for, in one
sentence. The agent runs the loop and stops wherever a person has to be on the
hook: the spec, the tier, the setup, the report. It does not pass one of those
on its own say-so.

**Say yes.** When the run stops for you, the agent shows one command and waits.
You run that command in your own terminal, quoting the words you said:

```bash
python scripts/dda.py approve spec --yes "yes, lock it"
```

What gets recorded is the exact wording, who said it, when, and the fingerprint
of the exact thing approved. That record is the approval. There is no password
and no signing key. The trade is deliberate and written down in
[SPEC.md](SPEC.md) §4.5: a record cannot prove who typed it, but a deleted
record shows up in the chain. Until you say yes the run parks, and it resumes
from the point where it stopped. The agent never approves its own work.

**Set up the reviewer.** The goldfish needs its own key. Put it in
`~/.hermes/dda/goldfish.yaml` — in your real home directory, owner-only:

```yaml
base_url: https://api.openai.com/v1
api_key: sk-...
```

```bash
chmod 600 ~/.hermes/dda/goldfish.yaml
```

Do not export the key and do not persist it with `setx`: an environment copy is
readable by every child the session spawns — including the analysis kernel, via
`/proc/<pid>/environ` on Linux — so `dda` removes it from its own environment at
startup and reads the value from the file only when it calls the reviewer.
`DDA_HOME` does not relocate this file: the path is pinned to your home
directory so a session cannot hand the reviewer a config it wrote itself. The
file must not be group- or world-writable, and `dda` refuses to read it if it
is.

**What good output looks like.** `dda verify-chain` reports `chains: ok`. `dda
verify` re-runs the locked script against the snapshot (the frozen copy of the
data taken at lock time) and compares the results. `dda approved` reads your
recorded yes back and prints the verdict for the exact thing you approved.

Here is a small one end to end. This is a trimmed slice of what a DECIDE-tier
run leaves behind — the row-count checks, the assumptions it had to write down,
and the one round where the goldfish caught something:

<details>
<summary><b>Sample provenance report</b> — row-count checks, assumption log, goldfish catch</summary>

```text
question    Which transport mode carries the most margin per order?     tier DECIDE (confirmed)
lock        spec v3 - 4f2a91c7 - 2026-11-22 09:14 - pre-data
data        orders.csv  as-of 2026-11-21  rows 48,120 / expected 48,120  ok
            lanes.csv   as-of 2026-11-21  rows  1,204 / expected  1,204  ok
            join grain order_id: 48,120 in -> 48,120 out, 0 dropped;
            312 rows matched no lane and are reported "unassigned", not filtered
snapshot    sha256 43d21c2a...a26ae (full copy, not a fingerprint)
assumptions A1 margin = landed cost, not list price (asked, recorded, in spec)
            A2 partial weeks excluded; 3 weeks dropped, each listed in ledger.jsonl
            A3 FX at month-end rate; rate table pinned in definitions
variants    2 tried - v2 reported - v1 dropped (double-counted returns, kept in ledger)
goldfish    ROUND 3: FAIL - objection: spec section Metrics defines margin_rate on
            shipped orders; the draft counts cancelled. Resolve: filter or amend.
            ROUND 4: PASS - packet shows cancelled excluded in v2 and counts line up.
verify      v2 re-run in a fresh kernel against the snapshot: 48,120 rows in,
            48,120 out, output sha256 identical
chain       chains: ok - 7 entries - approvals: 2 (spec, config)
```

Sample only: the names and counts are trimmed from a real hand test. The shape is
the point — every report carries these fields, and `dda footer --check` verifies
them against the ledger, the snapshot, and the approval records.

</details>

Every command and every gate: [SPEC.md](SPEC.md). Engineers: gates, build
phases, and accepted risks live in [docs/HARDENING.md](docs/HARDENING.md).

Sibling project:
[disciplined-vibe-coding](https://github.com/bmtrnavsky/disciplined-vibe-coding)
applies the same discipline to code: define before building, test before
shipping, verify before claiming done.

## Upgrade, uninstall, or fix a lockout

The safety hooks are fail-closed. If the interpreter or hook script they name is
gone, every tool call in that profile is blocked until the hooks are fixed.
That is why the hooks come off first in both procedures below.

### Upgrade from 0.9.11 or older

Run these in order, in the profile that has the SDDA hooks:

1. Back up `config.yaml` (for example, copy it to `config.yaml.bak-sdda-upgrade`).
2. Remove the SDDA hook block from `config.yaml`. The old hooks point at
   `<plugin>/.venv`. A plugin update can replace that folder, and a missing
   interpreter makes the fail-closed hooks block every tool, including the tools
   you would need to finish the upgrade.
3. Update the plugin: `hermes plugins update spec-driven-data-analysis` (or
   install it again from the catalog).
4. Run `dda install --venv` in the plugin folder (or
   `python scripts/dda.py install --venv`). This creates the shared venv in SDDA's home folder
   (`<DDA_HOME>/venvs/baseline-<lock>`, by default under `~/.hermes/dda` or
   `<HERMES_HOME>/dda`), not inside the plugin folder.
5. Add the new hooks block that `dda install --venv` prints to `config.yaml`.
   Blocking hooks need first-use approval; gateway and cron need
   `hooks_auto_accept: true`.
6. Run `dda doctor`. If it says the old plugin venv is still there
   (`legacy-plugin-venv`), it prints the exact removal command and the switch
   steps. If it says baseline packages are missing, run
   `dda baseline install --yes "<your words>"` once to install the pinned stack
   into the home venv.

Several profiles can share one SDDA home. The venv is keyed by the pinned
package list, and `dda install --venv` reuses an existing venv rather than
wiping it, so updating one bot leaves another bot's interpreter alone.

### Uninstall

1. Back up `config.yaml`.
2. Remove the SDDA hook block from `config.yaml`. Do this before removing the
   plugin: fail-closed hooks that name a removed hook script block every tool in
   that profile.
3. Remove the plugin: `hermes plugins remove spec-driven-data-analysis`.
4. Confirm tools work in that profile. `hermes hooks doctor` should list no SDDA
   hooks. Leave the shared SDDA home venv in place if another profile uses the
   same SDDA home.

### Locked out: no tool will run

When a fail-closed hook cannot start, the agent in that profile is blocked from
every tool, including the ones that would fix it. Fix it by hand, outside the
agent:

1. Open the profile's `config.yaml` in a text editor. Copy it first if you want
   a backup.
2. Remove the SDDA `hooks:` block (the `pre_tool_call`, `post_tool_call`, and
   `pre_llm_call` entries that call `dda_hook.py`).
3. Reload the profile's Hermes session or gateway so it reads `config.yaml`
   again. Tools work again.
4. Repair SDDA from a normal terminal. Set `HERMES_HOME` to the profile's Hermes
   home folder so `dda` uses that profile's SDDA home (`<HERMES_HOME>/dda`), not
   `~/.hermes/dda`. Then run `python scripts/dda.py install --venv` in the plugin
   folder, replace the hooks block with what it prints, and run
   `python scripts/dda.py doctor`.

## Several agents, or one

If one agent is your data analyst, install the hooks in **that** agent's profile
only — `dda install` prints the block. Routers and other agents need only the
plugin, so they can load the orchestrator skill. With a single agent, install
the hooks there. Plugin skills may show up in your agent's skill index by name
only, so add one line to each agent's instructions: "On any data task, load
`spec-driven-data-analysis:spec-driven-data-analysis` first."

## Layout

Python 3.11 or newer, standard library only. A workdir (the folder holding one
analysis) must live inside a git repo, because that is where the lock is
committed.

    SPEC.md               the design, the checkpoint table, and the reasoning behind each rule
    __init__.py           plugin entry point: registers every skills/*/SKILL.md
    scripts/dda.py        the command line tool; Python 3.11+, standard library only
    scripts/dda.cmd       the same commands on Windows
    scripts/ddalib/       gates, evidence chains, the runner, reviews, approvals
    templates/            spec, config, review packet, wayfinder, correction case
    examples/             60-second demo: sample CSV with one planted defect, plus the lock/audit/provenance script
    skills/correct/       the correction skill used by evals
    skills/spec-driven-data-analysis/  the orchestrator skill: offer, route, bind
    hooks/                optional Hermes hook wiring
    tests/                product tiers, adversarial probes, probe certifications
    redteam/              prevention harness; GREEN means every prevention held
    docs/TESTING.md       what each test tier answers and when to run it

## More in this suite

Four public MIT projects, each usable on its own:

| Project | What it gives you |
|---|---|
| [storm-fusion-research-pipeline](https://github.com/bmtrnavsky/storm-fusion-research-pipeline) | Multi-model research panel: seats retrieve and cite, a verifier checks every quote, a human holds the gates. |
| [spec-driven-data-analysis](https://github.com/bmtrnavsky/spec-driven-data-analysis) | This repo: data analysis that shows its work, question locked before the data opens, evidence append-only, a fresh reviewer checks it. |
| [scire-sensus](https://github.com/bmtrnavsky/scire-sensus) | Personal knowledge RAG on Postgres/pgvector: hybrid search where every hit carries its file path and page. |
| [deepseek-whale](https://github.com/bmtrnavsky/deepseek-whale) | DeepSeek peak/off-peak pricing in the Hermes desktop titlebar, so you never pay full price by accident. |

## Built by

Spec Driven Data Analysis was built by [Brad Trnavsky](https://bradtrnavsky.com), an operations leader and solutions architect who designs AI systems that hold up in real operations. The [project page on bradtrnavsky.com](https://bradtrnavsky.com/projects/spec-driven-data-analysis/) tells the story behind it, including how it evolved and why each design choice was made, and the rest of my open-source work is on the [Projects page](https://bradtrnavsky.com/projects/).

## License

MIT. See [LICENSE](LICENSE).
