# SDDA 0.9.11 release notes

Release date: 2026-12-25
Branch: `fix/windows-lock-open` (PR #3)

## Summary

0.9.11 fixes a Windows-only evidence-log bug: when another writer held the
lock sidecar, a post-tool hook could lose its log entry instead of spilling
it for the next merge.

## What changed

- **The Windows lock open now waits instead of escaping.** `FileLock.__enter__`
  in `scripts/ddalib/chain.py` used to open `<file>.lock` before its retry
  loop. On Windows that open can raise `PermissionError` while another writer
  holds or unlinks the sidecar; the error escaped `append()` and skipped the
  spill path, so the record was lost. Windows now retries the open until the
  shared deadline and then raises `ChainBusy`, so
  `append(spill_on_busy=True)` writes `<file>.spill/` for `dda` to merge.
  The POSIX path is unchanged.
- **Tests for the Windows path.** `tests/test_filelock_win.py` covers a
  permanent open error (spills, then merges cleanly), a transient open error
  (retries and appends), a permanent error without spill (`ChainBusy`), the
  POSIX no-retry path, and eight worker processes writing 200 entries each
  with no lost entries.
- **Version agreement.** `plugin.yaml`, `scripts/ddalib/__init__.py`, the
  README badge, and `docs/CHANGELOG.md` all read 0.9.11.

## Upgrade notes

- No data format or evidence-chain change. Existing logs verify as before;
  there is nothing to migrate.
- No new dependencies. Python 3.11+ standard library only, as before.

## Not included

- No merge, tag, or publication is part of this branch; release promotion is
  a separate Gate 2 decision.
