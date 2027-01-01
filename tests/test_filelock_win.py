"""Defect B: on Windows, FileLock.__enter__ must treat PermissionError from
opening the lock sidecar as busy: retry until the existing deadline, then
raise ChainBusy so append(spill_on_busy=True) writes the spill file instead of
losing the log entry.

Run: python -m pytest tests/test_filelock_win.py -v
"""

from __future__ import annotations

import builtins
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import chain  # noqa: E402

WORKER = """
import sys
from pathlib import Path
from ddalib import chain

log = Path(sys.argv[1])
worker = int(sys.argv[2])
for i in range(200):
    chain.append(log, {"type": "t", "worker": worker, "i": i}, spill_on_busy=True, timeout=0.05)
"""


def _lock_open_patch(lock_path: Path, failures):
    """Patch builtins.open: raise PermissionError on `lock_path` for the first
    `failures` opens (None = always); every other open behaves normally."""
    real_open = builtins.open
    remaining = {"n": failures}
    target = os.path.normcase(str(lock_path))

    def guarded_open(file, *args, **kwargs):
        if os.path.normcase(str(file)) == target:
            if remaining["n"] is None or remaining["n"] > 0:
                if remaining["n"] is not None:
                    remaining["n"] -= 1
                raise PermissionError(13, "Access is denied")
        return real_open(file, *args, **kwargs)

    return mock.patch("builtins.open", side_effect=guarded_open)


@unittest.skipUnless(os.name == "nt", "Windows FileLock open semantics only")
class TestFileLockWindows(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-wlock-"))
        self._env = dict(os.environ)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        self.log = self.tmp / "home" / "runs.jsonl"
        self.lock_path = Path(str(self.log) + ".lock")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_permission_error_on_lock_open_spills_instead_of_losing_entry(self):
        escaped = None
        result = None
        with _lock_open_patch(self.lock_path, failures=None):
            try:
                result = chain.append(self.log, {"type": "done", "call": "c1"},
                                      spill_on_busy=True, timeout=0.05)
            except PermissionError as exc:
                escaped = exc
        self.assertIsNone(
            escaped,
            "PermissionError escaped append(), skipping the spill path; the entry is lost")
        self.assertIn("spilled", result)
        spills = chain.pending_spills(self.log)
        self.assertEqual(len(spills), 1)
        self.assertEqual(json.loads(spills[0].read_text(encoding="utf-8"))["call"], "c1")
        self.assertEqual(chain.merge_spills(self.log), 1)
        self.assertEqual(chain.verify(self.log), [])
        done = [r for r in chain.read_records(self.log) if r.get("type") == "done"]
        self.assertEqual([r["call"] for r in done], ["c1"])

    def test_transient_permission_error_retries_and_appends(self):
        with _lock_open_patch(self.lock_path, failures=3):
            rec = chain.append(self.log, {"type": "t"}, timeout=0.5)
        self.assertEqual(rec["seq"], 1)
        self.assertEqual(chain.pending_spills(self.log), [])
        self.assertEqual(chain.verify(self.log), [])

    def test_permission_error_without_spill_raises_chain_busy(self):
        with _lock_open_patch(self.lock_path, failures=None):
            with self.assertRaises(chain.ChainBusy):
                chain.append(self.log, {"type": "t"}, timeout=0.05)
        self.assertEqual(chain.pending_spills(self.log), [])

    def test_non_nt_does_not_retry_permission_error(self):
        # Replace chain's os reference only; changing the real os.name breaks
        # pathlib's platform flavour selection.
        fake_os = SimpleNamespace(name="posix")
        with _lock_open_patch(self.lock_path, failures=None), \
                mock.patch.object(chain, "os", fake_os):
            with self.assertRaises(PermissionError):
                with chain.FileLock(self.lock_path, timeout=0.5):
                    pass

    def test_eight_processes_200_entries_no_loss(self):
        env = {**os.environ, "PYTHONPATH": str(REPO / "scripts"),
               "DDA_HOME": str(self.tmp / "home")}
        procs = [subprocess.Popen(
            [sys.executable, "-c", WORKER, str(self.log), str(worker)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env) for worker in range(8)]
        outputs = [proc.communicate(timeout=180) for proc in procs]
        failures = [(proc.returncode, out, err)
                    for proc, (out, err) in zip(procs, outputs) if proc.returncode != 0]
        self.assertEqual(failures, [], "worker process failed")
        spilled_before = len(chain.pending_spills(self.log))
        merged = chain.merge_spills(self.log, timeout=30.0)
        self.assertEqual(merged, spilled_before)
        self.assertEqual(chain.pending_spills(self.log), [])
        self.assertEqual(chain.verify(self.log), [])
        records = chain.read_records(self.log)
        entries = [(r["worker"], r["i"]) for r in records if r.get("type") == "t"]
        self.assertEqual(len(entries), 1600)
        self.assertEqual(set(entries), {(w, i) for w in range(8) for i in range(200)})
        seqs = [r["seq"] for r in records]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
        print(f"\nPROOF: 8 workers x 200 = {len(entries)} entries; "
              f"spills_merged={merged}; verify={chain.verify(self.log)}")


if __name__ == "__main__":
    unittest.main()
