# Changelog

## Unreleased

- README: the upgrade, uninstall and lockout steps moved below "How to use it". A banner at the top links to them,
  so the page now opens with what SDDA does and a terminal demo.
- README: added a terminal demo built from real output of `python examples/run_demo.py` (see
  `docs/terminal-demo.md`).

## 0.9.13 - 2027-01-01

- **Baseline install never installs into the launcher's Python.** When the shared
  home interpreter is missing, `dda baseline install` now refuses before any
  installer command runs and names `dda install --venv`; it no longer falls back
  to `sys.executable` for installing (uv and pip backends both). `dda doctor`'s
  missing-package check and `skills/spec-driven-data-analysis/SKILL.md` give the
  same guidance: `dda install --venv` first, baseline install only once the
  shared interpreter exists.
- Version 0.9.13; `plugin.yaml`, `scripts/ddalib/__init__.py`, the README badge
  and this changelog agree.

## 0.9.12 - 2026-12-26

The venv that runs the safety hooks now lives in SDDA's home folder, so plugin
updates no longer copy it or drop it. Upgrade, uninstall, and lockout steps are
at the top of the README. A source file named `manifest.json` keeps its snapshot
copy.

- **Home venv instead of `<plugin>/.venv`.** `dda install --venv` creates
  `<dda_home>/venvs/baseline-<lock12>` under `dda_home()/venv.lock`, reuses it
  when present, and never wipes it. Bots sharing a home share one venv; a
  baseline lock change gets a new folder and leaves older bots' interpreter
  alone. `dda install`, `dda doctor`, the printed hook commands, and the kernel
  baseline use this interpreter. `dda doctor` reports the old `<plugin>/.venv`
  with the exact six-step switch and removal command.
- **Why the new location is safer.** The venv sits inside `dda_home()`, which
  `evidenceguard` already write-blocks for a bound agent; the old plugin
  `.venv` was not covered by that rule.
- **Updates stop paying for 700 MB.** A git update no longer copies and hashes
  a populated plugin `.venv`; a catalog-style replacement leaves the home venv
  and hooks working.
- **`manifest.json` source collision fixed.** A source file named
  `manifest.json` (any letter case) is snapshot as `manifest-2.json` using the
  existing duplicate-name pattern, so SDDA's own `manifest.json` does not
  overwrite the copy (`scripts/ddalib/stage8.py`).
- **README lifecycle.** Upgrade from 0.9.11 or older, uninstall, and the
  locked-out hand fix are at the top of the README, with why the hooks come off
  first.
- Version 0.9.12; `plugin.yaml`, `scripts/ddalib/__init__.py`, the README badge
  and this changelog agree. Release notes:
  [RELEASE-NOTES-0.9.12.md](RELEASE-NOTES-0.9.12.md).

## 0.9.11 - 2026-12-25

The evidence log keeps its entry on every platform, several analysis runs
can share one machine, and a folder reached through a link keeps one
identity.

- **Windows lock-open retries as busy.** `FileLock.__enter__` opened
  `<file>.lock` before its retry loop; on Windows a `PermissionError` from
  that open escaped `append()` and skipped the spill path, so the record was
  lost. Windows now retries the open until the shared deadline and then
  raises `ChainBusy`, letting `append(spill_on_busy=True)` write
  `<file>.spill/` for `dda` to merge (`scripts/ddalib/chain.py`).
- **Mac and Linux log locking is fixed.** On POSIX the holder unlinks the
  sidecar while the lock is still held. A waiter confirms the locked file is
  still the file at the lock path, and reopens it if it was replaced, so a
  later writer cannot take a second lock on the new file
  (`scripts/ddalib/chain.py`).
- **Several analysis runs can go at once.** Each kernel run holds its own
  lock file under `DDA_HOME/kernel-runs`. A baseline install refuses while
  any run lock is active, and a run refuses while an install holds
  `kernel-install.lock`. A crashed process releases its OS lock, and stale
  lock files are ignored and cleaned when probed
  (`scripts/ddalib/kernel.py`).
- **A folder reached through a link counts as the same folder.** A symlink,
  `/var` vs `/private/var`, or a Windows short name gives one workdir id and
  one chain path. Locks, heads mirrors, and id-keyed records written under
  the old spelling stay matched (`scripts/ddalib/layout.py`,
  `scripts/ddalib/binding.py`, `scripts/ddalib/chain.py`,
  `scripts/ddalib/hooks.py`, `scripts/ddalib/ledger.py`).
- **Mac and Linux snapshot paths keep their letter case.**
  `stage8.do_verify` and `gates8.gate_g7` use the real-case snapshot path
  as the overlay value, while the lookup key stays lower-case for the
  child, so a snapshot stored under a mixed-case folder is found.
- **Verify always removes its temp folder.** `dda verify` removes its temp
  folder in a `finally` block on every exit, including when a replay
  crashes.
- **Behavior change: case-colliding source files are refused.** `dda
  profile` scans every locked alias source and refuses, naming both paths,
  when two sources differ only by letter case. `dda verify` refuses an
  existing profile with the same collision, across aliases too, before
  building the overlay. Rename one source and re-run `dda profile`.
- **Readability refactor.** Locals and helpers have clearer names, comments
  and docstrings state the reason for a guard, four large functions
  (`ledger.exposure`, `footer.check`, `stage8.do_verify`, `kernel.do_run`)
  are split into named helpers, and unused imports, locals, and functions
  are removed. Characterization tests cover the split behavior, and premise
  records were re-certified.
- **CI runs on Windows, macOS, and Linux.** GitHub Actions runs
  `python scripts/test.py check`, `python scripts/test.py fast`, and
  `python redteam/run.py` on all three systems.
- **New Windows lock tests** (`tests/test_filelock_win.py`): permanent and
  transient open errors, no-spill `ChainBusy`, the POSIX no-retry path, and
  an 8-process x 200-entry concurrency run.
- Version 0.9.11; `plugin.yaml`, `scripts/ddalib/__init__.py`, the README
  badge and this changelog agree. Release notes:
  [RELEASE-NOTES-0.9.11.md](RELEASE-NOTES-0.9.11.md).

## 0.9.10 - 2026-12-20

A run now stops once. `dda plan` puts the spec, the metric definitions, the
config, and the tier in one packet with one digest; `dda approve plan <digest>
--yes "<words>"` covers all of it, merges the pinned proposals, and the run
then goes to completion. Every fix or judgment call made on the run's own
authority goes in `dda deviation`, and the report prints it.

- **One plan approval.** New kind `plan`. The digest binds every spec section
  except the preamble, Known risks, and Assumptions, plus the config and every
  pinned definition. A plan yes satisfies G2, G3, and G4 at every tier; it
  never satisfies G8.
- **`dda approve plan` merges the proposals it pinned**, in its own commit, so
  `defguard` still keeps the agent out of `definitions/`.
- **`dda plan` preflights the run**: G0, G1, the §2.2 tier rules, the kernel
  baseline, the hooks, the evidence chains, git, and the PUBLISH reviewer key
  — before the stop, while the user is already being asked.
- **Breakage is labelled.** A gate failure is `simple` (fix it, log it, re-run)
  or `MAJOR` (stop and ask). `dda gate` exits 5 for major and says why.
- **`dda deviation fix|call`** records what the run did on its own; `dda
  report` prints the entries before the footer and the footer counts them.
- Trial defects fixed, each keeping its guard: `dda run --help` no longer logs
  a data read (D1a); G6 skips its own in-flight hook call and the footer
  reports the real fault count from one shared check (D1b, D4); tolerance
  prose after the grammar token is ignored (D2); no footer placeholder passes
  `--check` (D3); the G9 credential regex no longer matches its own templates
  (D5); the missing-heads-mirror message names the current DDA_HOME (D6); the
  parent-directory rule ignores a path used only to set the working directory
  and never applies to tools that cannot read files (G-a, G-b); `dda start
  <path>` counts as setting a workdir, not as naming a path, so a run's first
  call no longer logs an unbound hit.
- **Re-reporting after an amendment re-stamps the glance footer** in
  `answer.md` from the current lock instead of refusing; a full footer that
  does not verify is still refused (0.9.10 final build report, open item 2).


## 0.9.9 - 2026-12-19

The guards stop counting the binding call as a data read, `dda status` says
whether they are running, and the orchestrator skill ships.

- **`api_key_file` is removed.** It let `~/.hermes/dda/goldfish.yaml` name any
  file on the machine as the reviewer credential, so an arbitrary user-owned
  file (one a session could get written, or an existing key) became the secret
  sent to the configured endpoint. The key now lives inline as `api_key:` in
  that one file; a `goldfish.yaml` that still carries `api_key_file:` is
  rejected with an error that names the removal.
- **The user file may not be a symlink.** Its path is fixed, so a link there
  can only re-point the credential at a file the ownership/mode check never
  inspected. The value is still re-read at call time, never cached.
- **An unbound `dda start` is not unbound data access.** The binding call is a
  session's first tool call, so the hooks judge it before the binding exists.
  `runlog` no longer logs a clean `dda start <wd>` as a root match when a data
  root sits directly inside the workdir (`<wd>/data`, the demo layout) and the
  call names its parent. A chained or piped call, and `background: true`, are
  still logged.
- **`dda status` says whether the guardrails are running.** For the current
  session it prints the binding and one of `hooks: seen`, `hooks: NOT seen`
  (bound with no heartbeat, so the hooks are not installed in this profile),
  or `hooks: not checked (session unbound)`. `--json` carries the same under
  `this_session`. Advisory: G6 stays the check.
- **The orchestrator skill ships.** `skills/spec-driven-data-analysis/SKILL.md`
  offers DDA once on a data task, routes to a designated analyst agent when one
  exists, otherwise binds this session with `dda start` and requires
  `dda status` to show `hooks: seen` before any data read. It never runs
  `dda approve` / `release` / `abandon` for the user and allows no data reads
  in subagents. Registered by the existing `skills/*/SKILL.md` loop, no
  `__init__.py` change. SPEC §12 and the README now give the plugin's real
  namespace (`spec-driven-data-analysis:<skill>`) and skill path instead of the
  old `disciplined-data-analysis` ones.

## 0.9.8 - 2026-12-11

The reviewer credential stops leaking by side channel.

- **The user config is pinned to the real home directory.** The endpoint and
  key file are `~/.hermes/dda/goldfish.yaml`, resolved from the OS user home.
  `DDA_HOME` / `HERMES_HOME` are per-command environment overrides, so they are
  ignored for this one file: otherwise a session could point the reviewer at a
  `goldfish.yaml` it wrote itself. The file must be owned by the current user
  and not writable by group/others (checked exactly on POSIX, best effort via
  the DACL on Windows), or `dda` refuses to read it.
- **The key lives in that file, not in the environment.** `api_key:` (or
  `api_key_file:`) is read lazily inside the provider call, so the value never
  sits in a config dict, a log line, or a child's environment. `dda` scrubs
  `DDA_GOLDFISH_API_KEY` from its own environment at startup and again before
  spawning the analysis kernel — a child can read its parent's environment via
  `/proc/<ppid>/environ`, so the child env allowlist alone was not enough.
  Persisting the key with `setx` / the registry is unsupported and documented
  as such.
- **Proxies are ignored.** The reviewer opener installs an empty
  `ProxyHandler`: `HTTP(S)_PROXY` / `ALL_PROXY` (and the WinINET registry
  proxy on Windows) can no longer route a request that carries
  `Authorization: Bearer` through a proxy the session chose.
- **TLS trusts the OS store only.** The context is built without
  `create_default_context`/`set_default_verify_paths`, so `SSL_CERT_FILE` and
  `SSL_CERT_DIR` cannot swap in a session-generated CA; Windows reads the OS
  certificate stores, other systems load fixed absolute bundles, and no store
  found means fail closed.
- `dda review run` accepts a key in the user file even when no key is exported.

## 0.9.7 - 2026-12-11

The reviewer credential can no longer be steered by the analysis workdir.

- **The goldfish key variable is fixed.** `dda` reads the key from
  `DDA_GOLDFISH_API_KEY` only. `goldfish_api_key_env` is gone from
  `config.yaml`: the file is written by the agent, so it must not be able to
  name which secret leaves the machine.
- **The endpoint is a user-level setting.** `goldfish_base_url` now comes from
  `$DDA_HOME/goldfish.yaml`, which must live outside the workdir. It must be an
  `https://` URL with no credentials, query, or fragment; `http://` is refused.
  The same keys in a workdir `config.yaml` are ignored.
- **Redirects are refused.** The provider request carries
  `Authorization: Bearer`, so a `3xx` now fails the call closed instead of
  replaying the header and body at whatever URL the response names.
- **The kernel child gets an allowlist.** Analysis code runs with `PATH`,
  `HOME`, `LANG`, the temp vars, a few Windows essentials, and the `DDA_*`
  values `dda` sets — never a copy of the parent environment, so the reviewer
  key and other credentials never reach the code under review.
- **Default home is `~/.hermes/dda`** (was `~/.hermes-home/dda`), matching the
  Hermes default home. `DDA_HOME` still wins.
- User-facing hook and CLI text says "you"/"the user" instead of naming one
  person as the approver.

## 0.9.6 - 2026-11-26

Every version number now says the same thing.

- The plugin manifest, the CLI version string, the README badge, this changelog,
  and the git tag all read 0.9.6. Before this, the manifest and the CLI still
  said 0.9.4 after the 0.9.5 license fix shipped, so anyone who read the version
  from the manifest, or from a pin taken off it, named a release that was no
  longer current.
- No behavior changed. Nothing in the analysis path moved.

## 0.9.5 - 2026-11-26

The license is plain MIT again.

- `LICENSE` is the standard MIT text with one copyright line. Earlier drafts
  pointed at attribution files that were never in the repo, which made the
  license unreadable on its own. Nothing else changed.

## 0.9.4 - 2026-11-26

Approval got simpler by owner decision, and three ways around the checks were
closed.

- **An approval is now your yes in chat, recorded word for word.** The record
  holds the words, who said them, when, and a fingerprint of the exact thing
  approved. Passwords, signing keys, passphrases, Telegram message ids, and the
  approver chain are gone, along with `scripts/dda_relay.py`, the script that
  used to carry a Telegram confirmation in. Old signed records are refused as
  legacy; they are never read as a yes. The trade (a record cannot prove who
  typed it) is written down in SPEC section 4.5. Owner order, 2026-11-25.
- **A fake review can no longer pass.** Reviews produced by the test stub were
  noted and then counted. Now the gate refuses the stub call itself, however the
  session set its environment.
- **A shell wrapper can no longer hide a git command.** A command line passed
  through `bash -c "…"` used to slip past the git guard as one opaque token. It
  is now re-parsed, and name matching ignores case, path, `.exe`, and empty shell
  quotes, so `g""it clean -fdx` is still git.
- **README in plain language.** What it does comes first, jargon is defined where
  it appears, and the approval section matches the new model.
- **The correction skill now loads.** The pack shipped `skills/correct/` but had
  no entry point, so the host never registered it. A 15-line root `__init__.py`
  registers every `skills/*/SKILL.md`, and the plugin is loadable for catalog
  admission.
- Tests: 425 green on the full run, redteam GREEN, probe certifications
  re-minted.

## 0.9.3 - 2026-11-08

Approval relay hardened against the Opus review findings, plus a second approval channel.

- Digest pinning: an approval records the artifact digest it was granted against, so a
  changed artifact no longer reads as CONFIRMED.
- Replay gate: a reused message id or a replayed record reads as a bad signature, and a
  stale confirmation names no channel in the footer.
- Planted trailers are refused: the artifact must be the only file the record adds.
- Lockguard coverage extended across the relay paths.
- Chat channel: approvals confirm via Telegram or regular chat; signing keys stay
  reserved for the reviewer identity (SPEC section 15, decision 7 redirect).
- Reviewer independence wired: the approving identity cannot be the builder.
- Tests: approval relay and phase 2 suites extended for each finding.

## 0.9.2 - 2026-11-02

Product release. All ten build phases (SPEC section 14) complete and green:
full suite 386 tests OK, redteam GREEN, verify-chain ok.

- Sales README: product page up top, hardening detail in docs/HARDENING.md.
- Manifest: plugin.yaml so the repo installs and registers.
- Phases 0-9 built across the weekend plus three rework sessions and the
  redteam GREEN repairs; closeout at 70f13cb.

Pending final gates (not blocking use): a genuine Opus review and Brad's
hands-on test.
