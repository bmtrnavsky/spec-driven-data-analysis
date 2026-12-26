"""Defect A: on POSIX, FileLock must unlink its sidecar while still holding the
lock and verify the opened fd is still the file at that path after acquiring.

Two real processes: one holds the lock; a waiter is blocked on the old inode;
the holder exits (unlink + unlock). Without the fix the waiter acquires the old
unlinked inode while a third acquisition would create and lock a new file, so
two writers hold "the lock" at once.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

HOLDER = """
import sys
from pathlib import Path
from ddalib.chain import FileLock
path = Path(sys.argv[1])
lock = FileLock(path, timeout=5)
lock.__enter__()
print("READY", flush=True)
sys.stdin.readline()
lock.__exit__(None, None, None)
"""

WAITER = """
import os, sys, time
from pathlib import Path
from ddalib.chain import FileLock
path = Path(sys.argv[1])
lock = FileLock(path, timeout=5)
lock.__enter__()
st, fd = os.stat(path), os.fstat(lock.fh.fileno())
print("ACQUIRED", os.path.exists(path),
      (st.st_dev, st.st_ino) == (fd.st_dev, fd.st_ino), flush=True)
time.sleep(2.0)
lock.__exit__(None, None, None)
"""


@unittest.skipIf(os.name == "nt", "POSIX flock/unlink semantics only")
class TestFileLockPosix(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dda-lock-")
        self.path = Path(self.tmp) / "chain.jsonl.lock"
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _spawn(self, code):
        env = {**os.environ, "PYTHONPATH": str(REPO / "scripts")}
        p = subprocess.Popen([sys.executable, "-c", code, str(self.path)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env)
        self.procs.append(p)
        return p

    def test_waiter_reopens_replaced_path_and_keeps_mutual_exclusion(self):
        from ddalib.chain import ChainBusy, FileLock
        holder = self._spawn(HOLDER)
        self.assertEqual(holder.stdout.readline().strip(), "READY")
        waiter = self._spawn(WAITER)
        # Let the waiter open the old inode and block on flock.
        time.sleep(0.6)
        holder.stdin.write("\n")
        holder.stdin.flush()
        line = waiter.stdout.readline().strip()
        self.assertTrue(line.startswith("ACQUIRED"), f"waiter never acquired: {line!r}")
        fields = line.split()
        self.assertEqual(fields[1:], ["True", "True"],
                         "waiter holds a lock on an unlinked/replaced file: " + line)
        # While the waiter holds the current path, a third writer must be busy.
        with self.assertRaises(ChainBusy):
            with FileLock(self.path, timeout=0.3):
                pass


if __name__ == "__main__":
    unittest.main()
