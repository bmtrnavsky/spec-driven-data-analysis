"""0.9.10 breakage split (plan §7): simple exits 1, major exits 5.

Each major failure point from §7.2 gets one test; a simple failure gets its
own; and a cascade keeps the earlier gate's major label.
"""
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

from ddalib import cli, evaluate, gates5, gates7, ledger, lockhash, requirements  # noqa: E402
from ddalib.layout import Workdir  # noqa: E402

SPEC = """# Analysis spec

## Question

Did checkout v2 raise conversion?

## Decision it informs

Keep v2 or revert it.

## Tier

This is a {tier} analysis.

## Rung

quick-cut

## Data sources

- `sales` — orders table

## Metrics

{pin}

## Hypotheses

H1: v2 raises conversion.

## Exclusion and outlier rules

Drop bot traffic.

## Reproduction tolerance

exact — integer counts must match exactly

## Thresholds that would change the decision

Below 40% conversion we revert.

## Prior exposure

none known
"""


class Base(unittest.TestCase):
    tier = "DECIDE"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-brk-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = dict(os.environ)
        self.addCleanup(self._restore_env)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        os.environ.pop("HERMES_SESSION_ID", None)
        self.wd = Workdir.at(self.tmp / "wd")
        self.cli("init", str(self.wd.root))
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        for k, v in (("user.email", "t@t.t"), ("user.name", "t")):
            subprocess.run(["git", "-C", str(self.wd.root), "config", k, v], check=True)
        data = self.wd.root / "data"
        data.mkdir(parents=True, exist_ok=True)
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n"
            f'    paths: ["{data.as_posix()}"]\n', encoding="utf-8", newline="\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8", newline="\n")
        self.pin = f"- {lockhash.load_definition(self.wd, 'conversion').pin}"
        self.write_spec(self.tier)

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._env)

    def write_spec(self, tier, pin=None):
        self.wd.spec_path.write_text(SPEC.format(tier=tier, pin=pin or self.pin),
                                     encoding="utf-8", newline="\n")

    def cli(self, *args):
        kw = dict(capture_output=True, text=True,
                  env={**os.environ, "PYTHONPATH": str(REPO / "scripts")})
        if self.wd.root.is_dir():
            kw["cwd"] = str(self.wd.root)
        p = subprocess.run([sys.executable, "-m", "ddalib.cli", *args], **kw)
        return p.returncode, p.stdout + p.stderr

    def lock(self):
        rc, out = self.cli("lock")
        self.assertEqual(rc, 0, out)


class TestExitCodes(Base):
    def test_missing_tier_approval_is_major(self):
        self.lock()
        rc, out = self.cli("gate", "G2")
        self.assertEqual(rc, cli.EXIT_MAJOR, out)
        self.assertIn("breakage: MAJOR — stop and ask", out)

    def test_bad_metrics_is_simple(self):
        # G1 fails on a Metrics line that is not pins-only grammar: no major.
        self.write_spec(self.tier, pin="- conversion (orders / sessions)")
        rc, out = self.cli("gate", "G1")
        self.assertEqual(rc, 1, out)
        self.assertIn("breakage: simple", out)
        self.assertNotIn("MAJOR", out)

    def test_cascade_keeps_the_earlier_major(self):
        self.lock()
        res = evaluate.evaluate(self.wd, through="G4")
        g2_info = res["verdicts"]["G2"][2]
        g4_info = res["verdicts"]["G4"][2]
        self.assertIn("major", g2_info)
        self.assertEqual(g4_info.get("blocked_by"), "G2")
        self.assertEqual(g4_info.get("major"), g2_info["major"])

    def test_g8_never_takes_a_plan_yes(self):
        self.write_spec("PUBLISH")
        self.lock()
        ok, notes, info = requirements.require(self.wd, "G8")
        self.assertFalse(ok, notes)
        self.assertIn("major", info)
        self.assertNotIn("plan approval recorded", " ".join(notes))


class TestMajorPoints(Base):
    def test_g3_publish_without_a_reviewer_key_is_major(self):
        self.write_spec("PUBLISH")
        self.lock()
        with mock.patch("ddalib.gates7.provider_available", return_value=False):
            ok, reason, info = gates7.gate_g3(self.wd)
        self.assertFalse(ok, reason)
        self.assertIn("major", info)

    def test_g6_with_a_tampered_lock_state_is_major(self):
        self.lock()
        lock = self.wd.lock_path.read_text(encoding="utf-8").replace('"lock_hash": "', '"lock_hash": "0')
        self.wd.lock_path.write_text(lock, encoding="utf-8")
        ok, reason, info = ledger.gate_g6(self.wd)
        self.assertFalse(ok, reason)
        self.assertIn("major", info)

    def test_g1_warning_is_not_a_major(self):
        self.write_spec(self.tier, pin=f"{self.pin}\n- conversion@1#abcd (prose one - two)")
        ok, _reason, info = gates5.gate_g0(self.wd)
        self.assertTrue(ok)
        self.assertNotIn("major", info)


if __name__ == "__main__":
    unittest.main()
