"""Home-venv lifecycle tests: venv lives in dda_home, shared safely, doctor names the old path."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

STUB_UV = """import os, sys, venv, pathlib
target = pathlib.Path(sys.argv[-1])
log = os.environ.get("STUB_UV_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(" ".join(sys.argv[1:]) + "\\n")
venv.EnvBuilder(with_pip=False).create(target)
"""


class HomeVenvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-home-venv-"))
        self.home = self.tmp / "home"
        os.environ["DDA_HOME"] = str(self.home)
        os.environ["DDA_TEST_MODE"] = "1"
        self.env = dict(os.environ)
        self.env["DDA_HOME"] = str(self.home)
        self.env["DDA_TEST_MODE"] = "1"
        self.env["PYTHONPATH"] = str(REPO / "scripts") + os.pathsep + self.env.get("PYTHONPATH", "")
        bindir = self.tmp / "bin"
        bindir.mkdir()
        stub = self.tmp / "stub_uv.py"
        stub.write_text(STUB_UV, encoding="utf-8")
        self.log = self.tmp / "uv-calls.txt"
        self.env["STUB_UV_LOG"] = str(self.log)
        if os.name == "nt":
            (bindir / "uv.cmd").write_text(f'@"{sys.executable}" "{stub}" %*\r\n', encoding="utf-8")
        else:
            uv = bindir / "uv"
            uv.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{stub}" "$@"\n', encoding="utf-8")
            uv.chmod(0o755)
        self.env["PATH"] = str(bindir) + os.pathsep + self.env.get("PATH", "")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args, script=None):
        kw = dict(capture_output=True, text=True, env=dict(self.env), cwd=str(REPO))
        p = subprocess.run([sys.executable, str(script or (REPO / "scripts" / "dda.py"))] + list(args), **kw)
        return p.returncode, p.stdout, p.stderr

    def test_install_venv_builds_in_home_not_plugin(self):
        from ddalib import yamlsub
        from ddalib.layout import venv_dir, venv_python
        rc, out, err = self.cli("install", "--venv")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(venv_python().is_file(), f"expected home venv python at {venv_python()}")
        self.assertFalse((REPO / ".venv").exists(), "install --venv must not build inside the plugin folder")
        cfg = yamlsub.loads(out)
        commands = [h["command"] for h in cfg["hooks"]["pre_tool_call"]]
        self.assertEqual(len(commands), 6)
        for command in commands:
            self.assertTrue(command.startswith(venv_python().as_posix() + " -I -S "), command)
            self.assertIn((REPO / "hooks" / "dda_hook.py").as_posix(), command)
        self.assertTrue(str(venv_dir()).startswith(str(self.home)), str(venv_dir()))

    def test_install_venv_reuses_existing_and_keeps_packages(self):
        from ddalib.layout import venv_dir
        self.assertEqual(self.cli("install", "--venv")[0], 0)
        marker = venv_dir() / "site-packages-sentinel.txt"
        marker.write_text("keep", encoding="utf-8")
        rc, out, err = self.cli("install", "--venv")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(marker.is_file(), "second install --venv must not wipe the existing shared venv")
        calls = self.log.read_text(encoding="utf-8").splitlines() if self.log.is_file() else []
        self.assertEqual(len(calls), 1, f"uv must be called once, not per bot: {calls}")

    def test_install_without_venv_warns_and_uses_running_python(self):
        rc, out, err = self.cli("install")
        self.assertEqual(rc, 0, err)
        self.assertIn("SDDA venv missing", err)
        self.assertIn(sys.executable.replace("\\", "/").lower(), out.replace("\\", "/").lower())

    def test_home_venv_differs_per_baseline_lock(self):
        from ddalib import layout
        fake_repo = self.tmp / "fake-repo"
        lock = fake_repo / "scripts" / "ddalib" / "kernel-baseline.lock"
        lock.parent.mkdir(parents=True)
        lock.write_text("pandas==1\n", encoding="utf-8")
        with mock.patch.object(layout, "REPO_ROOT", fake_repo):
            first = layout.venv_dir()
            lock.write_text("pandas==2\n", encoding="utf-8")
            second = layout.venv_dir()
        self.assertNotEqual(first, second)
        self.assertEqual(first.parent, self.home / "venvs")
        self.assertTrue(first.name.startswith("baseline-") and second.name.startswith("baseline-"))

    def test_doctor_names_home_venv_and_old_path_switch(self):
        from ddalib import doctor, layout
        checks = {c["name"]: c for c in doctor.interpreter_checks()}
        self.assertEqual(checks["venv-home"]["status"], "warn")
        self.assertIn("dda install --venv", checks["venv-home"]["detail"])
        self.cli("install", "--venv")
        checks = {c["name"]: c for c in doctor.interpreter_checks()}
        self.assertEqual(checks["venv-home"]["status"], "pass")
        self.assertEqual(checks["venv-home"]["detail"], layout.venv_python().as_posix())
        fake_repo = self.tmp / "fake-plugin"
        (fake_repo / ".venv" / "Scripts").mkdir(parents=True)
        with mock.patch.object(doctor, "REPO_ROOT", fake_repo):
            checks = {c["name"]: c for c in doctor.interpreter_checks()}
        legacy = checks["legacy-plugin-venv"]
        self.assertEqual(legacy["status"], "fail")
        for phrase in ("back up the profile config.yaml", "remove the SDDA hook block",
                       "run `dda install --venv`", "add the hooks block it prints",
                       "run `dda doctor`", "delete the old folder"):
            self.assertIn(phrase, legacy["detail"])
        expected_remove = (f'Remove-Item -LiteralPath "{fake_repo / ".venv"}" -Recurse -Force'
                           if os.name == "nt" else f'rm -rf "{fake_repo / ".venv"}"')
        self.assertIn(expected_remove, legacy["detail"])

    def test_kernel_and_baseline_use_home_venv_when_present(self):
        from ddalib import kernel
        from ddalib.layout import venv_python
        self.assertEqual(self.cli("install", "--venv")[0], 0)
        self.assertEqual(kernel.kernel_python(), venv_python().as_posix())
        argv = kernel.baseline_install_argv()
        self.assertIn(venv_python().as_posix(), argv)
        self.assertIn("--require-hashes", argv)

    def test_two_bots_share_home_venv_and_one_update_does_not_break_the_other(self):
        import json
        from ddalib.layout import venv_python
        bot_a, bot_b = self.tmp / "bot-a", self.tmp / "bot-b"
        for bot in (bot_a, bot_b):
            bot.mkdir()
            for part in ("scripts", "hooks", "templates"):
                shutil.copytree(REPO / part, bot / part,
                                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        rc_a, out_a, err_a = self.cli("install", "--venv", script=bot_a / "scripts" / "dda.py")
        rc_b, out_b, err_b = self.cli("install", "--venv", script=bot_b / "scripts" / "dda.py")
        self.assertEqual((rc_a, rc_b), (0, 0), err_a + err_b)
        self.assertTrue(venv_python().is_file())
        for out in (out_a, out_b):
            self.assertIn(venv_python().as_posix() + " -I -S", out)
        shutil.rmtree(bot_a)  # a catalog-style update removes bot A's plugin folder; the shared venv stays
        payload = json.dumps({"hook_event_name": "pre_tool_call", "tool_name": "read_file",
                              "tool_input": {"path": "x"}, "session_id": "unbound-test", "extra": {}})
        run = subprocess.run([venv_python().as_posix(), "-I", "-S",
                              str(bot_b / "hooks" / "dda_hook.py"), "lockguard"],
                             input=payload, capture_output=True, text=True, env=dict(self.env))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), {})

    def test_environment_hash_follows_kernel_python_not_launcher(self):
        # 0.9.11 hashed the interpreter that ran the kernel. That formula must
        # not change when a different Python launches dda on 0.9.12.
        import hashlib
        from ddalib import kernel
        versions = {"pandas": "3.1.2", "numpy": "2.5.5"}
        hash_0911_for_3147 = hashlib.sha256(
            ("numpy==2.5.5\npandas==3.1.2\npython=3.14.7\nkernel.yaml=absent\n").encode("utf-8")
        ).hexdigest()
        with mock.patch.object(sys, "version", "3.12.10 (a different launcher)"):
            self.assertEqual(kernel.environment_hash(versions, None, "3.14.7"), hash_0911_for_3147)
        self.assertNotEqual(kernel.environment_hash(versions, None, "3.14.9"), hash_0911_for_3147)


if __name__ == "__main__":
    unittest.main()
