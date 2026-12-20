# Changelog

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
