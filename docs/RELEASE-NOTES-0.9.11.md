# SDDA 0.9.11 release notes

Release date: 2026-12-25

## Summary

0.9.11 makes the evidence log hold up on every platform and under
concurrent use. On Windows a busy lock sidecar could lose a log entry
instead of spilling it. Mac and Linux lock handoff had a separate race.
Several analysis runs can now share one machine, a folder reached through a
link keeps one identity, and verify always removes its temp folder.

## What changed

- **The Windows lock open now waits instead of escaping.** `FileLock.__enter__`
  in `scripts/ddalib/chain.py` used to open `<file>.lock` before its retry
  loop. On Windows that open can raise `PermissionError` while another writer
  holds or unlinks the sidecar; the error escaped `append()` and skipped the
  spill path, so the record was lost. Windows now retries the open until the
  shared deadline and then raises `ChainBusy`, so
  `append(spill_on_busy=True)` writes `<file>.spill/` for `dda` to merge.
- **Mac and Linux log locking is fixed.** On POSIX the holder unlinks the
  sidecar while the lock is still held. A waiter confirms the locked file is
  still the file at the lock path, and reopens it if it was replaced, so a
  later writer cannot take a second lock on the new file
  (`scripts/ddalib/chain.py`).
- **Several analysis runs can go at once.** Each kernel run holds a lock
  file of its own under `DDA_HOME/kernel-runs`. A baseline install refuses
  while any run lock is active, and a run refuses while an install holds
  `kernel-install.lock`. A crashed process releases its OS lock, and stale
  lock files are ignored and cleaned when probed (`scripts/ddalib/kernel.py`).
- **A folder reached through a link counts as the same folder.** A symlink,
  `/var` vs `/private/var`, or a Windows short name now gives one workdir id
  and one evidence chain. Locks, heads mirrors, and id-keyed records written
  under the old spelling stay matched (`scripts/ddalib/layout.py`,
  `scripts/ddalib/binding.py`, `scripts/ddalib/chain.py`,
  `scripts/ddalib/hooks.py`, `scripts/ddalib/ledger.py`).
- **Mac and Linux snapshot paths keep their letter case.**
  `stage8.do_verify` and `gates8.gate_g7` use the real-case snapshot path
  as the overlay value, while the lookup key stays lower-case for the
  child, so a snapshot stored under a mixed-case folder is found.
- **Verify always cleans up its temp folder.** `dda verify` removes its temp
  folder in a `finally` block on every exit, including when a replay
  crashes (`scripts/ddalib/stage8.py`).
- **Behavior change: profile and verify refuse case-colliding source
  files.** If two source files differ only by letter case, `dda profile`
  refuses and names both paths. `dda verify` refuses an existing profile
  with the same collision, across aliases too, before building the overlay.
  Rename one source and re-run `dda profile`.
- **Readability refactor.** Clearer local names, comments and docstrings
  that state the reason for a guard, four large functions
  (`ledger.exposure`, `footer.check`, `stage8.do_verify`, `kernel.do_run`)
  split into named helpers, and unused code removed. Characterization
  tests cover the split behavior, and premise records were re-certified.
- **CI runs on Windows, Mac, and Linux.** GitHub Actions runs
  `python scripts/test.py check`, `python scripts/test.py fast`, and
  `python redteam/run.py` on all three systems.
- **Tests for the lock paths.** `tests/test_filelock_win.py` covers a
  permanent open error (spills, then merges cleanly), a transient open error
  (retries and appends), a permanent error without spill (`ChainBusy`), the
  POSIX no-retry rule for an open error, and eight worker processes writing
  200 entries each with no lost entries.
- **Version agreement.** `plugin.yaml`, `scripts/ddalib/__init__.py`, the
  README badge, and `docs/CHANGELOG.md` all read 0.9.11.

## Upgrade notes

- Existing workdirs, locks, and evidence logs keep working in place. Records
  written under the older path spelling are matched to the same folder.
- A profile whose source files differ only by letter case is refused until
  one source is renamed and `dda profile` runs again.
- No new dependencies. Python 3.11+ standard library only, as before.
- The last GitHub release was 0.9.6. Changes in 0.9.7 through 0.9.10 are
  recorded in [CHANGELOG.md](CHANGELOG.md).
