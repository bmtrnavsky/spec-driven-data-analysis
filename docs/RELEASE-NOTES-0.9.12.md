# SDDA 0.9.12 release notes

Release date: 2026-12-26

## Summary

0.9.12 moves the venv that runs the safety hooks out of the plugin folder and
into SDDA's home folder. Git updates stop copying and hashing that venv, and a
catalog-style replacement no longer leaves the fail-closed hooks pointing at a
missing interpreter. The README now has upgrade, uninstall, and lockout steps
at the top, and a source file named `manifest.json` keeps its snapshot copy.

## What changed

- **Home venv.** `dda install --venv` creates the shared home venv at
  `<dda_home>/venvs/baseline-<lock12>` (the first 12 hex of SHA-256 over
  `scripts/ddalib/kernel-baseline.lock`). Creation is serialized by
  `dda_home()/venv.lock`; an existing venv is reused and never wiped. A
  baseline lock change gets a new folder, so bots sharing one SDDA home keep
  working when another bot updates (`scripts/ddalib/layout.py`,
  `scripts/ddalib/cli.py`).
- **Hooks and kernel use it.** `dda install` prints the absolute home venv
  interpreter path in every hook command. `dda doctor` reports the home venv,
  dry-runs each hook with it, and fails with exact switch and removal steps
  when it finds the old `<plugin>/.venv`. Baseline install, preflight, and the
  kernel run under the home venv when it exists (`scripts/ddalib/doctor.py`,
  `scripts/ddalib/kernel.py`).
- **Stronger protection than before.** The home folder is owned by the same
  user as the plugin folder, and `evidenceguard` already blocks agent writes
  anywhere under `dda_home()`. The old `<plugin>/.venv` was not covered by
  that rule (`scripts/ddalib/hooks.py`; test added in `tests/test_phase2.py`).
- **README lifecycle at the top.** Upgrade from 0.9.11 or older (back up the
  config, remove the hooks, update, run `dda install --venv`, add the new
  hooks, run `dda doctor`), uninstall, and the locked-out hand fix. The old
  hooks come off first because a fail-closed hook with a missing interpreter
  blocks every tool (`README.md`).
- **`manifest.json` snapshot collision.** Snapshot names reserve
  `manifest.json` for SDDA's own manifest and compare names without regard to
  letter case, so a source file named `manifest.json` (or any spelling of it)
  is copied as `manifest-2.json` using the existing duplicate-name pattern.
  Normal analyses keep their snapshot names (`scripts/ddalib/stage8.py`,
  `tests/test_phase8.py`).
- **SPEC updated.** §6.9 now describes the home venv, its sharing rule, and
  the doctor checks (`SPEC.md`).
- **Version agreement.** `plugin.yaml`, `scripts/ddalib/__init__.py`, the
  README badge, and `docs/CHANGELOG.md` all read 0.9.12.

## Upgrade notes

- Upgrading from 0.9.11 or older: follow "Upgrade from 0.9.11 or older" at the
  top of the README. Remove the old hooks before updating the plugin, then run
  `dda install --venv` and add the new hooks block.
- The old `<plugin>/.venv` is not used any more. `dda doctor` finds it and
  prints the exact command to remove it.
- If the new home venv has no baseline packages yet, `dda doctor` reports them
  missing and names `dda baseline install --yes "<your words>"`.
- No new dependency. Python 3.11+ standard library only, as before.
