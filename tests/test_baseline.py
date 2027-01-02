"""§10.1a baseline tests: `dda doctor` sees the gap, and `dda baseline install`
installs the pinned set after a yes and verifies each package.

Host-independent: the stub channel (DDA_BASELINE_DIR) makes "all present" and
"one missing" reproduce on any machine, with or without the real stack.
Run: python -m unittest discover -s tests -v
"""
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import chain, cli, doctor, kernel, ledger  # noqa: E402
from ddalib.layout import DdaError, Workdir  # noqa: E402

# Importable stubs for the whole baseline. `connect`, `read_csv`, the pyarrow
# dataset entry point and `get_ipython` are the attributes the wrappers touch
# at wrap time; the rest only has to import.
STUBS = {name: "" for name in kernel.BASELINE}
STUBS["duckdb"] = "def connect(*a, **k):\n    raise RuntimeError('stub')\n"
STUBS["IPython"] = "def get_ipython():\n    return None\n"
STUBS["polars"] = "def read_csv(*a, **k):\n    return None\n"
STUBS["pyarrow"] = ("class _NS:\n    def dataset(self, *a, **k):\n        return None\n"
                    "dataset = _NS()\n")


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-baseline-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._old_env = os.environ.get(kernel.BASELINE_DIR_ENV)
        self._old_home = os.environ.get("DDA_HOME")
        os.environ["DDA_HOME"] = str(self.tmp / "home")

        def restore():
            if self._old_env is None:
                os.environ.pop(kernel.BASELINE_DIR_ENV, None)
            else:
                os.environ[kernel.BASELINE_DIR_ENV] = self._old_env
            if self._old_home is None:
                os.environ.pop("DDA_HOME", None)
            else:
                os.environ["DDA_HOME"] = self._old_home

        self.addCleanup(restore)
        self._saved_argv = kernel.baseline_install_argv
        self.addCleanup(setattr, kernel, "baseline_install_argv", self._saved_argv)

    def shared_interpreter(self) -> Path:
        """A fake shared-interpreter file for tests where the venv exists (never executed)."""
        fake = self.tmp / "shared-python"
        fake.write_text("", encoding="utf-8")
        return fake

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

    def test_preflight_reports_kernel_python_version(self):
        self.stack()
        rep = kernel.baseline_report()
        self.assertEqual(rep["python"], sys.version.split()[0])

    def test_missing_package_fails_and_names_the_install_command(self):
        self.stack(missing="pyarrow")
        rep = kernel.baseline_report()
        self.assertEqual(rep["missing"], ["pyarrow"])
        # With the shared interpreter present, the baseline-install guidance stays.
        with mock.patch.object(doctor, "venv_python", return_value=self.shared_interpreter()):
            checks = {c["name"]: c for c in doctor.baseline_checks()}
        self.assertEqual(checks["baseline:pyarrow"]["status"], "fail")
        self.assertIn("missing", checks["baseline:pyarrow"]["detail"])
        self.assertEqual(checks["baseline:pandas"]["status"], "pass")
        install = checks["kernel-baseline-install"]
        self.assertEqual(install["status"], "fail")
        self.assertIn("1 of 15 missing", install["detail"])
        self.assertIn('dda baseline install --yes "<their words>"', install["detail"])

    def test_missing_package_and_missing_interpreter_directs_to_install_venv(self):
        self.stack(missing="pyarrow")
        checks = {c["name"]: c for c in doctor.baseline_checks()}
        install = checks["kernel-baseline-install"]
        self.assertEqual(install["status"], "fail")
        self.assertIn("dda install --venv", install["detail"])
        self.assertNotIn("dda baseline install", install["detail"])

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

    def test_preflight_failure_reports_preflight_error_not_missing_packages(self):
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {
            "versions": {}, "missing": ["preflight did not complete"], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        checks = doctor.baseline_checks()
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["status"], "fail")
        self.assertEqual(checks[0]["name"], "kernel-baseline-preflight")
        self.assertIn("preflight did not complete", checks[0]["detail"])
        self.assertFalse(any(c["name"].startswith("baseline:") for c in checks))
        self.assertNotIn("kernel-baseline-install", [c["name"] for c in checks])
        rep = doctor.run()
        self.assertFalse(rep["ok"])
        self.assertIn("kernel-baseline-preflight", rep["failures"])

        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]
        rc, lines = kernel.do_baseline_install("go ahead")
        text = "\n".join(lines)
        self.assertEqual(rc, 1)
        self.assertIn("preflight did not complete", text)
        self.assertNotIn("FAIL pandas missing", text)

    def test_empty_or_unknown_wrappers_in_doctor_warn_as_gap(self):
        pins = kernel.baseline_lock()
        full_versions = {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE}
        real = kernel.baseline_report
        self.addCleanup(setattr, kernel, "baseline_report", real)

        for bad_wrappers in ({}, None):
            kernel.baseline_report = lambda w=bad_wrappers: {
                "versions": dict(full_versions), "missing": [], "wrappers": w}
            checks = {c["name"]: c for c in doctor.baseline_checks()}
            self.assertIn("baseline-wrap:wrappers", checks)
            self.assertEqual(checks["baseline-wrap:wrappers"]["status"], "warn")
            rep = doctor.run()
            self.assertIn("baseline-wrap:wrappers", rep["warnings"])
            self.assertEqual(rep["failures"], [])
            self.assertTrue(rep["ok"])

        kernel.baseline_report = lambda: {
            "versions": dict(full_versions), "missing": [],
            "wrappers": {"duckdb": "enforced", "pyarrow": "unrecognized-state", "pandas": "via-audit-hook"}}
        checks = {c["name"]: c for c in doctor.baseline_checks()}
        self.assertEqual(checks["baseline-wrap:duckdb"]["status"], "pass")
        self.assertEqual(checks["baseline-wrap:pandas"]["status"], "pass")
        self.assertEqual(checks["baseline-wrap:pyarrow"]["status"], "warn")

    def test_real_check_baseline_returns_wrapper_states(self):
        d = self.stack()
        rep = kernel.baseline_report()
        self.assertEqual(rep["missing"], [])
        self.assertTrue({"duckdb", "polars", "pyarrow", "pandas"} <= set(rep["wrappers"]), rep["wrappers"])
        for lib, state in rep["wrappers"].items():
            self.assertFalse(kernel.wrapper_gap(state), f"{lib}: {state}")
        checks = {c["name"]: c for c in doctor.baseline_checks()}
        for lib in ("duckdb", "polars", "pyarrow", "pandas"):
            self.assertEqual(checks[f"baseline-wrap:{lib}"]["status"], "pass")

        (d / "pyarrow.py").write_text(
            "def __getattr__(name):\n    raise RuntimeError('broken wrap in check-baseline')\n",
            encoding="utf-8")
        # A same-second rewrite with equal size leaves a stale .pyc in __pycache__;
        # drop it so the second preflight actually imports the broken stub.
        shutil.rmtree(d / "__pycache__", ignore_errors=True)
        rep2 = kernel.baseline_report()
        self.assertEqual(rep2["missing"], [])
        self.assertTrue(rep2["wrappers"]["pyarrow"].startswith("detect-only"), rep2["wrappers"])
        self.assertIn("broken wrap in check-baseline", rep2["wrappers"]["pyarrow"])
        checks2 = {c["name"]: c for c in doctor.baseline_checks()}
        self.assertEqual(checks2["baseline-wrap:pyarrow"]["status"], "warn")
        self.assertEqual(checks2["baseline-wrap:duckdb"]["status"], "pass")

    def test_install_records_yes_interpreter_and_versions_in_workdir_ledger(self):
        self.stack()
        pins = kernel.baseline_lock()
        full_versions = {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE}
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {
            "versions": dict(full_versions), "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]

        wdir = self.tmp / "wd"
        wdir.mkdir()
        rc_init = cli.main(["init", str(wdir)])
        self.assertEqual(rc_init, 0)
        wd = Workdir.at(wdir)
        rc, lines = kernel.do_baseline_install("yes, install the baseline", wd=wd)
        self.assertEqual(rc, 0, "\n".join(lines))
        self.assertEqual(chain.verify(ledger.ledger_path(wd)), [])
        recs = chain.read_records(ledger.ledger_path(wd))
        rec = recs[-1]
        self.assertEqual(rec["type"], "baseline-install")
        self.assertEqual(rec["yes"], "yes, install the baseline")
        self.assertEqual(rec["interpreter"], sys.executable)
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["versions"], full_versions)

        # Global fallback when wd is None
        rc2, lines2 = kernel.do_baseline_install("global yes")
        self.assertEqual(rc2, 0, "\n".join(lines2))
        self.assertEqual(chain.verify(ledger.baseline_ledger()), [])
        grecs = chain.read_records(ledger.baseline_ledger())
        self.assertEqual(grecs[-1]["yes"], "global yes")
        self.assertEqual(grecs[-1]["interpreter"], sys.executable)

    def test_install_refused_while_kernel_active_lock_held(self):
        self.stack()
        pins = kernel.baseline_lock()
        full_versions = {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE}
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {
            "versions": dict(full_versions), "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        marker = self.tmp / "installer-ran.marker"
        sentinel = self.tmp / "sentinel.py"
        sentinel.write_text(f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(sentinel)]

        with kernel.kernel_run_slot("live-run"):
            with self.assertRaises(DdaError) as cm:
                kernel.do_baseline_install("go ahead")
        self.assertIn("active", str(cm.exception).lower())
        self.assertFalse(marker.exists())
        self.assertFalse(ledger.baseline_ledger().exists())

        rc, lines = kernel.do_baseline_install("go ahead")
        self.assertEqual(rc, 0, "\n".join(lines))
        self.assertTrue(marker.exists())
        self.assertTrue(ledger.baseline_ledger().exists())

    def test_lockfile_carries_sha256_hashes_for_every_entry(self):
        import re as _re
        entries = kernel.baseline_lock_entries()
        self.assertGreaterEqual(len(entries), len(kernel.BASELINE))
        dists = {e["dist"] for e in entries}
        for pkg in kernel.BASELINE:
            self.assertIn(kernel.dist_name(pkg), dists)
        for entry in entries:
            self.assertTrue(entry["hashes"], entry["dist"])
            for h in entry["hashes"]:
                self.assertRegex(h, _re.compile(r"^sha256:[0-9a-f]{64}$"))

    def test_unhashed_lockfile_is_refused(self):
        pins = kernel.baseline_lock()
        old_lock = kernel.BASELINE_LOCK
        self.addCleanup(setattr, kernel, "BASELINE_LOCK", old_lock)

        unhashed = self.tmp / "unhashed.lock"
        unhashed.write_text("\n".join(f"{d}=={v}" for d, v in pins.items()) + "\n", encoding="utf-8")
        kernel.BASELINE_LOCK = unhashed
        with self.assertRaises(DdaError) as cm:
            kernel.baseline_lock()
        self.assertIn("--hash", str(cm.exception))
        with self.assertRaises(DdaError) as cm2:
            kernel.do_baseline_install("go ahead")
        self.assertIn("--hash", str(cm2.exception))

        fake_hash = "sha256:" + ("a" * 64)
        items = list(pins.items())
        partial = self.tmp / "partial.lock"
        lines = [f"{d}=={v} --hash={fake_hash}" for d, v in items[:-1]]
        lines.append(f"{items[-1][0]}=={items[-1][1]}")
        partial.write_text("\n".join(lines) + "\n", encoding="utf-8")
        kernel.BASELINE_LOCK = partial
        with self.assertRaises(DdaError) as cm3:
            kernel.baseline_lock()
        self.assertIn("--hash", str(cm3.exception))

    def test_install_argv_requires_hashes_for_uv_and_pip(self):
        old_which = shutil.which
        self.addCleanup(setattr, shutil, "which", old_which)
        fake = self.shared_interpreter().as_posix()
        with mock.patch.object(kernel, "venv_python", return_value=Path(fake)):
            shutil.which = lambda _name: "/fake/uv"
            argv = kernel.baseline_install_argv()
            self.assertIn("--require-hashes", argv)
            self.assertIn(fake, argv)
            shutil.which = lambda _name: None
            argv = kernel.baseline_install_argv()
            self.assertIn("--require-hashes", argv)
            self.assertEqual(argv[0], fake)

    def test_install_argv_refuses_without_shared_interpreter(self):
        old_which = shutil.which
        self.addCleanup(setattr, shutil, "which", old_which)
        for uv in ("/fake/uv", None):
            shutil.which = lambda _name, uv=uv: uv
            with self.assertRaises(DdaError) as cm:
                kernel.baseline_install_argv()
            self.assertIn("dda install --venv", str(cm.exception))

    def test_do_baseline_install_refuses_without_shared_interpreter(self):
        # The caller's Python stays untouched: no installer subprocess runs and
        # the running interpreter's package set is identical before and after.
        import importlib.metadata
        package_set = lambda: sorted((d.metadata["Name"], d.version) for d in importlib.metadata.distributions())
        before = package_set()
        ran = []
        real_run = kernel.subprocess.run

        def spy(argv, *a, **kw):
            ran.append(argv)
            raise AssertionError(f"installer subprocess must not run: {argv}")

        kernel.subprocess.run = spy
        self.addCleanup(setattr, kernel.subprocess, "run", real_run)
        with self.assertRaises(DdaError) as cm:
            kernel.do_baseline_install("go ahead")
        self.assertIn("dda install --venv", str(cm.exception))
        self.assertEqual(ran, [])
        self.assertEqual(before, package_set())

    def test_resolver_refuses_unhashed_lockfile_offline(self):
        import subprocess
        import zipfile
        wheelhouse = self.tmp / "wheelhouse"
        wheelhouse.mkdir()
        wheel = wheelhouse / "dda_probe_pkg-0.0.1-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as zf:
            zf.writestr(
                "dda_probe_pkg-0.0.1.dist-info/METADATA",
                "Metadata-Version: 2.1\nName: dda-probe-pkg\nVersion: 0.0.1\n",
            )
            zf.writestr(
                "dda_probe_pkg-0.0.1.dist-info/WHEEL",
                "Wheel-Version: 1.0\nGenerator: dda-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            )
            zf.writestr(
                "dda_probe_pkg-0.0.1.dist-info/RECORD",
                "dda_probe_pkg-0.0.1.dist-info/METADATA,,\n"
                "dda_probe_pkg-0.0.1.dist-info/WHEEL,,\n"
                "dda_probe_pkg-0.0.1.dist-info/RECORD,,\n",
            )
        unhashed = self.tmp / "one-req.txt"
        unhashed.write_text("dda-probe-pkg==0.0.1\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_", "UV_"))}
        env["PIP_CONFIG_FILE"] = os.devnull
        uv = shutil.which("uv")
        if uv:
            argv = [uv, "--no-config", "pip", "install", "--break-system-packages",
                    "--require-hashes", "--no-index", "--no-cache", "--reinstall",
                    "--dry-run", "--find-links", str(wheelhouse),
                    "--python", sys.executable, "-r", str(unhashed)]
        else:
            argv = [sys.executable, "-m", "pip", "install", "--break-system-packages",
                    "--require-hashes", "--no-index", "--no-cache-dir",
                    "--ignore-installed", "--dry-run",
                    "--find-links", str(wheelhouse), "-r", str(unhashed)]
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace", env=env)
        combined = (proc.stdout + proc.stderr).lower()
        self.assertNotEqual(proc.returncode, 0, combined)
        self.assertIn("--require-hashes", combined)
        self.assertIn("dda-probe-pkg", combined)
        self.assertNotIn("would make no changes", combined)
        self.assertNotIn("already satisfied", combined)

    def test_install_holds_kernel_active_lock_during_installer(self):
        self.stack()
        pins = kernel.baseline_lock()
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {
            "versions": {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE},
            "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        marker = self.tmp / "lock-during-install.txt"
        probe = self.tmp / "installer_lock_probe.py"
        probe.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(REPO / 'scripts')!r})\n"
            "from ddalib import kernel\n"
            f"open({str(marker)!r}, 'w').write('busy' if kernel.kernel_install_in_progress() else 'free')\n",
            encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(probe)]
        rc, lines = kernel.do_baseline_install("go ahead")
        self.assertEqual(rc, 0, "\n".join(lines))
        self.assertEqual(marker.read_text(encoding="utf-8"), "busy")

    def test_install_holds_kernel_active_lock_during_verify(self):
        self.stack()
        pins = kernel.baseline_lock()
        real = kernel.baseline_report
        seen = []

        def probe():
            seen.append("busy" if kernel.kernel_install_in_progress() else "free")
            return {"versions": {p: pins[kernel.dist_name(p)] for p in kernel.BASELINE},
                    "missing": [], "wrappers": {}}

        kernel.baseline_report = probe
        self.addCleanup(setattr, kernel, "baseline_report", real)
        noop = self.tmp / "noop.py"
        noop.write_text("raise SystemExit(0)\n", encoding="utf-8")
        kernel.baseline_install_argv = lambda: [sys.executable, str(noop)]
        rc, lines = kernel.do_baseline_install("go ahead")
        self.assertEqual(rc, 0, "\n".join(lines))
        self.assertEqual(seen, ["busy"])

    def test_cli_maps_chain_busy_to_dda_error(self):
        real = cli.cmd_version

        def busy(_args):
            raise chain.ChainBusy("evidence log busy")

        cli.cmd_version = busy
        self.addCleanup(setattr, cli, "cmd_version", real)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["version"])
        self.assertEqual(rc, 1)
        self.assertIn("evidence log busy", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_zero_entry_point_wrappers_are_detect_only_gaps(self):
        d = self.stack()
        (d / "polars.py").write_text("", encoding="utf-8")
        (d / "pyarrow.py").write_text("", encoding="utf-8")
        rep = kernel.baseline_report()
        for lib in ("polars", "pyarrow"):
            state = rep["wrappers"][lib]
            self.assertTrue(state.startswith("detect-only"), state)
            self.assertTrue(kernel.wrapper_gap(state), state)
        checks = {c["name"]: c for c in doctor.baseline_checks()}
        for lib in ("polars", "pyarrow"):
            self.assertEqual(checks[f"baseline-wrap:{lib}"]["status"], "warn")
        self.assertEqual(checks["baseline-wrap:duckdb"]["status"], "pass")
        policy = kernel.network_policy_for(rep["wrappers"], status_trusted=True)
        self.assertTrue(policy.startswith("detect-only"), policy)
        self.assertIn("polars", policy)
        self.assertIn("pyarrow", policy)

    def test_lockfile_refuses_non_package_specs_and_pip_options(self):
        old_lock = kernel.BASELINE_LOCK
        self.addCleanup(setattr, kernel, "BASELINE_LOCK", old_lock)
        fake_hash = "sha256:" + ("a" * 64)
        base = [f"{d}=={v} --hash={fake_hash}" for d, v in kernel.baseline_lock().items()]
        for bad in ("-r evil-requirements.txt==1",
                    "evil @ https://attacker.example/x.whl==1"):
            with self.subTest(spec=bad):
                path = self.tmp / "malicious.lock"
                path.write_text("\n".join(base + [f"{bad} --hash={fake_hash}"]) + "\n",
                                encoding="utf-8")
                kernel.BASELINE_LOCK = path
                with self.assertRaises(DdaError):
                    kernel.baseline_lock_entries()

    def test_preflight_error_rejects_empty_versions_with_empty_missing(self):
        self.assertIsNone(kernel.preflight_error({"pandas": "1.0"}, []))
        msg = kernel.preflight_error({}, [])
        self.assertIsInstance(msg, str)
        self.assertIn("preflight", msg)
        self.assertIn("no baseline versions", msg)
        self.assertEqual(kernel.preflight_error({}, ["preflight did not complete"]),
                         "preflight did not complete")
        real = kernel.baseline_report
        kernel.baseline_report = lambda: {"versions": {}, "missing": [], "wrappers": {}}
        self.addCleanup(setattr, kernel, "baseline_report", real)
        checks = doctor.baseline_checks()
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["name"], "kernel-baseline-preflight")
        self.assertEqual(checks[0]["status"], "fail")


if __name__ == "__main__":
    unittest.main()
