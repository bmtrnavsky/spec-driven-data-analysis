"""§10.1a baseline tests: `dda doctor` sees the gap, and `dda baseline install`
installs the pinned set after a yes and verifies each package.

Host-independent: the stub channel (DDA_BASELINE_DIR) makes "all present" and
"one missing" reproduce on any machine, with or without the real stack.
Run: python -m unittest discover -s tests -v
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import doctor, kernel  # noqa: E402
from ddalib.layout import DdaError  # noqa: E402

# Importable stubs for the whole baseline. `connect` and `get_ipython` are the
# two attributes the wrappers touch at wrap time; the rest only has to import.
STUBS = {name: "" for name in kernel.BASELINE}
STUBS["duckdb"] = "def connect(*a, **k):\n    raise RuntimeError('stub')\n"
STUBS["IPython"] = "def get_ipython():\n    return None\n"


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-baseline-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._old_env = os.environ.get(kernel.BASELINE_DIR_ENV)

        def restore():
            if self._old_env is None:
                os.environ.pop(kernel.BASELINE_DIR_ENV, None)
            else:
                os.environ[kernel.BASELINE_DIR_ENV] = self._old_env

        self.addCleanup(restore)
        self._saved_argv = kernel.baseline_install_argv
        self.addCleanup(setattr, kernel, "baseline_install_argv", self._saved_argv)

    def stack(self, missing: str | None = None) -> Path:
        d = self.tmp / "stubs"
        d.mkdir(exist_ok=True)
        for name, body in STUBS.items():
            body = "raise ImportError('blocked for test: baseline package is missing')" if name == missing else body
            (d / f"{name}.py").write_text(body, encoding="utf-8")
        os.environ[kernel.BASELINE_DIR_ENV] = str(d)
        return d

    def test_lockfile_pins_the_whole_baseline(self):
        pins = kernel.baseline_lock()
        self.assertEqual(sorted(pins), sorted(kernel.dist_name(p) for p in kernel.BASELINE))
        for dist, ver in pins.items():
            self.assertRegex(ver, r"^\d+\.", dist)

    def test_all_present_is_a_clean_section(self):
        self.stack()
        rep = kernel.baseline_report()
        self.assertEqual(rep["missing"], [])
        checks = doctor.baseline_checks()
        self.assertEqual([c for c in checks if c["status"] == "fail"], [])
        names = {c["name"] for c in checks}
        for pkg in kernel.BASELINE:
            self.assertIn(f"baseline:{pkg}", names)
        # A complete stack never tells the reader to install anything.
        self.assertNotIn("kernel-baseline-install", names)

    def test_missing_package_fails_and_names_the_install_command(self):
        self.stack(missing="pyarrow")
        rep = kernel.baseline_report()
        self.assertEqual(rep["missing"], ["pyarrow"])
        checks = {c["name"]: c for c in doctor.baseline_checks()}
        self.assertEqual(checks["baseline:pyarrow"]["status"], "fail")
        self.assertIn("missing", checks["baseline:pyarrow"]["detail"])
        self.assertEqual(checks["baseline:pandas"]["status"], "pass")
        install = checks["kernel-baseline-install"]
        self.assertEqual(install["status"], "fail")
        self.assertIn("1 of 15 missing", install["detail"])
        self.assertIn('dda baseline install --yes "<their words>"', install["detail"])

    def test_partial_failure_reports_each_package_and_stops(self):
        # The install runs without error but the stack stays incomplete: the
        # one case a reader must never see reported as a pass.
        self.stack(missing="pyarrow")
        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]
        rc, lines = kernel.do_baseline_install("go ahead")
        text = "\n".join(lines)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL pyarrow", text)
        self.assertTrue([l for l in lines if "pandas" in l and "ok" in l], text)
        self.assertIn("baseline NOT complete: 1 of 15 failed (pyarrow)", text)
        self.assertNotIn("baseline complete", text)

    def test_a_failed_install_verifies_nothing(self):
        self.stack()
        boom = self.tmp / "boom.py"
        boom.write_text("raise SystemExit(3)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(boom)]
        rc, lines = kernel.do_baseline_install("go ahead")
        self.assertEqual(rc, 3)
        self.assertIn("FAIL install exited 3; nothing was verified:", "\n".join(lines))
        self.assertFalse([l for l in lines if "pandas" in l and "ok" in l])

    def test_a_working_stack_off_the_pins_still_starts(self):
        # A complete stack at the wrong versions must read as "it starts, hash
        # differs", never as a failed install: only a missing package refuses
        # the kernel. The report is injected because importlib.metadata reads
        # the real site-packages, so this cannot be forced through the stubs.
        self.stack()
        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {
            "versions": {p: "0.0.1" for p in kernel.BASELINE}, "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        rc, lines = kernel.do_baseline_install("go ahead")
        text = "\n".join(lines)
        self.assertEqual(rc, 0, text)
        self.assertIn("baseline complete;", text)
        self.assertIn("off the pinned version", text)
        self.assertNotIn("baseline NOT complete", text)

    def test_a_stack_at_the_pins_is_a_clean_pass(self):
        self.stack()
        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]
        real = kernel.baseline_report
        pins = kernel.baseline_lock()
        kernel.baseline_report = lambda: {
            "versions": {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE},
            "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        rc, lines = kernel.do_baseline_install("go ahead")
        text = "\n".join(lines)
        self.assertEqual(rc, 0, text)
        self.assertIn("baseline complete: 15 of 15 at the pinned versions", text)

    def test_install_without_a_yes_is_refused(self):
        self.stack()
        with self.assertRaises(DdaError):
            kernel.do_baseline_install("   ")

    def test_a_wrapper_gap_warns_without_blocking_the_run(self):
        # §10.1b accepts detect-only, and `dda run` starts anyway and discloses
        # it in the footer. A wrapper gap must never read like a missing
        # package, which is the one thing that refuses the kernel.
        self.stack()
        real = kernel.baseline_report

        def gap():
            rep = real()
            rep["wrappers"] = {"pyarrow": "detect-only (wrap failed: immutable type)"}
            return rep

        kernel.baseline_report = gap
        self.addCleanup(setattr, kernel, "baseline_report", real)
        wrap = [c for c in doctor.baseline_checks() if c["name"] == "baseline-wrap:pyarrow"]
        self.assertTrue(wrap)
        self.assertEqual(wrap[0]["status"], "warn")
        self.assertIn("detect-only", wrap[0]["detail"])
        rep = doctor.run()
        self.assertNotIn("baseline-wrap:pyarrow", rep["failures"])
        self.assertIn("baseline-wrap:pyarrow", rep["warnings"])
        self.assertTrue(rep["ok"])

    def test_a_missing_package_fails_the_section(self):
        # The contrast that matters: a missing package is a FAIL and blocks.
        self.stack(missing="pyarrow")
        rep = doctor.run()
        self.assertFalse(rep["ok"])
        self.assertIn("kernel-baseline-install", rep["failures"])

    def test_doctor_runs_the_section(self):
        self.stack()
        rep = doctor.run()
        self.assertIn("kernel-baseline", rep["sections"])
        self.assertEqual([c for c in rep["sections"]["kernel-baseline"] if c["status"] == "fail"], [])


if __name__ == "__main__":
    unittest.main()
