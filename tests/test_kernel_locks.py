"""Defect C: many simultaneous kernel runs; baseline install stays exclusive.

Real separate processes: two runs overlap, an install refuses while a run is
active, a run refuses while an install is active, and a killed run leaves no
permanent block. Windows has no shared lock, so per-run lock files plus a short
gate lock are used.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from tests.test_kernel import Base  # noqa: E402
from ddalib import chain, kernel  # noqa: E402
from ddalib.layout import DdaError  # noqa: E402

SLOW = (
    "import os, time\n"
    "rid = os.environ.get('DDA_RUN_ID', '')\n"
    "os.makedirs('outputs', exist_ok=True)\n"
    "open('outputs/' + rid + '.start', 'w').write('x')\n"
    "time.sleep(4)\n"
)

SHORT = (
    "import os, time\n"
    "rid = os.environ.get('DDA_RUN_ID', '')\n"
    "os.makedirs('outputs', exist_ok=True)\n"
    "open('outputs/' + rid + '.start', 'w').write('x')\n"
    "time.sleep(1.0)\n"
    "open('outputs/' + rid + '.done', 'w').write('x')\n"
)

QUICK = (
    "import os\n"
    "rid = os.environ.get('DDA_RUN_ID', '')\n"
    "os.makedirs('outputs', exist_ok=True)\n"
    "open('outputs/' + rid + '.quick', 'w').write('x')\n"
)


class KernelLockBase(Base):
    def setUp(self):
        super().setUp()
        self.stub_baseline()
        self.lock()
        self.profile()
        for vid in ("v1", "v2", "v3", "v4"):
            self.register(vid, header={"population": "all", "model": "diff"})
        self.write_variant_script("v1", SLOW)
        self.write_variant_script("v2", SLOW)
        self.write_variant_script("v3", QUICK)
        self.write_variant_script("v4", SHORT)

    def run_env(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO / "scripts")
        env["DDA_HOME"] = str(self.tmp / "home")
        env["DDA_BASELINE_DIR"] = str(self.tmp / "stubs")
        return env

    def spawn_run(self, vid):
        sp = self.wd.analysis / "variants" / f"{vid}.py"
        return subprocess.Popen(
            [sys.executable, "-m", "ddalib.cli", "run", "--variant", vid,
             "--workdir", str(self.wd.root), "--seed", "1", str(sp)],
            cwd=str(self.wd.root), env=self.run_env(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def wait_starts(self, n=1, timeout=20.0):
        out = self.wd.root / "outputs"
        deadline = time.time() + timeout
        while time.time() < deadline:
            if out.is_dir() and len(list(out.glob("*.start"))) >= n:
                return True
            time.sleep(0.05)
        return False


class TestKernelConcurrency(KernelLockBase):
    def test_two_runs_overlap(self):
        p1, p2 = self.spawn_run("v1"), self.spawn_run("v2")
        try:
            self.assertTrue(self.wait_starts(2, timeout=12.0),
                            "second kernel run did not start while the first was running")
            o1, e1 = p1.communicate(timeout=40)
            o2, e2 = p2.communicate(timeout=40)
        finally:
            for p in (p1, p2):
                if p.poll() is None:
                    p.kill()
                    p.wait()
        self.assertEqual(p1.returncode, 0, o1 + e1)
        self.assertEqual(p2.returncode, 0, o2 + e2)

    def test_install_refused_while_run_active(self):
        marker = self.tmp / "installer-ran.marker"
        probe = self.tmp / "installer_probe.py"
        probe.write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
            encoding="utf-8")
        real = kernel.baseline_install_argv
        kernel.baseline_install_argv = lambda: [sys.executable, str(probe)]
        self.addCleanup(setattr, kernel, "baseline_install_argv", real)
        p = self.spawn_run("v1")
        try:
            self.assertTrue(self.wait_starts(1, timeout=20.0), "run never started")
            with self.assertRaises(DdaError) as cm:
                kernel.do_baseline_install("go ahead", self.wd)
            self.assertIn("baseline install refused while a kernel run is active",
                          str(cm.exception))
            self.assertFalse(marker.exists(), "installer ran during an active run")
        finally:
            if p.poll() is None:
                p.wait(timeout=30)

    def test_run_refused_while_install_active(self):
        helper = self.tmp / "hold_install.py"
        helper.write_text(
            "import sys, time\n"
            f"sys.path.insert(0, {str(REPO / 'scripts')!r})\n"
            "from ddalib import kernel\n"
            "with kernel.kernel_install_slot():\n"
            "    print('READY', flush=True)\n"
            "    time.sleep(6)\n",
            encoding="utf-8")
        env = self.run_env()
        holder = subprocess.Popen([sys.executable, str(helper)], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), "READY")
            p = self.spawn_run("v3")
            out, err = p.communicate(timeout=30)
            self.assertNotEqual(p.returncode, 0, "run started during an active baseline install")
            self.assertIn("a baseline install is in progress", out + err)
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait()

    def test_killed_run_leaves_no_permanent_block(self):
        p = self.spawn_run("v4")
        self.assertTrue(self.wait_starts(1, timeout=20.0), "run never started")
        p.kill()
        p.wait()
        # Let the killed run's kernel child finish its short sleep before cleanup.
        outdir = self.wd.root / "outputs"
        deadline = time.time() + 10.0
        while time.time() < deadline and not list(outdir.glob("*.done")):
            time.sleep(0.05)
        deadline = time.time() + 2.0
        while True:
            try:
                with kernel.kernel_install_slot():
                    pass
                break
            except chain.ChainBusy:
                if time.time() >= deadline:
                    self.fail("a killed run left a permanent block on baseline install")
                time.sleep(0.05)
        q = self.spawn_run("v3")
        try:
            out, err = q.communicate(timeout=30)
        finally:
            if q.poll() is None:
                q.kill()
                q.wait()
        self.assertEqual(q.returncode, 0, out + err)

    def test_lock_held_from_version_check_through_kernel_exit(self):
        # Defect D: preflight checks versions; the run's lock must already be
        # held there so an install cannot swap packages between check and run.
        (self.tmp / "stubs" / "pandas.py").write_text(
            "import time\ntime.sleep(2.0)\n", encoding="utf-8")
        marker = self.tmp / "installer-ran.marker"
        probe = self.tmp / "installer_probe.py"
        probe.write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
            encoding="utf-8")
        real = kernel.baseline_install_argv
        kernel.baseline_install_argv = lambda: [sys.executable, str(probe)]
        self.addCleanup(setattr, kernel, "baseline_install_argv", real)
        p = self.spawn_run("v1")
        try:
            runs_dir = self.tmp / "home" / "kernel-runs"
            deadline = time.time() + 5.0
            held = []
            while time.time() < deadline:
                held = list(runs_dir.glob("*.lock")) if runs_dir.is_dir() else []
                if held:
                    break
                time.sleep(0.05)
            self.assertTrue(held, "no per-run lock file during baseline preflight")
            self.assertFalse(list((self.wd.root / "outputs").glob("*.start")),
                             "child already running; preflight delay did not happen")
            with self.assertRaises(DdaError) as cm:
                kernel.do_baseline_install("go ahead", self.wd)
            self.assertIn("baseline install refused while a kernel run is active",
                          str(cm.exception))
            self.assertFalse(marker.exists(), "installer ran during preflight")
            self.assertTrue(self.wait_starts(1, timeout=15.0))
            self.assertTrue(kernel._kernel_runs_active(), "run lock not held while kernel active")
            out, err = p.communicate(timeout=40)
            self.assertEqual(p.returncode, 0, out + err)
            self.assertFalse(kernel._kernel_runs_active(), "run lock left held after kernel exit")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


if __name__ == "__main__":
    unittest.main()
