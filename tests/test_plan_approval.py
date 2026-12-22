"""0.9.10: the one-plan-approval model (plan §5, §6, §11).

One `dda approve plan` covers the tier, the spec, the config, and the
definitions; a bound-section or config edit breaks that coverage and is
major; a free-section edit stays covered; G8 never accepts a plan yes.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import approvals, chain, deviations, ledger, lockhash, requirements  # noqa: E402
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

## Population and time window

All orders, last 90 days.

## Data sources

- `sales` — orders table

## Metrics

- conversion@1#{h}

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

## Known risks

None known yet.
"""

YES = "SIMULATED for the 0.9.10 test suite — not Brad's yes"


class Base(unittest.TestCase):
    tier = "DECIDE"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-plan-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = dict(os.environ)
        self.addCleanup(self._restore_env)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        os.environ["HERMES_SESSION_ID"] = "s-plan"
        self.wd = Workdir.at(self.tmp / "wd")
        self.cli("init", str(self.wd.root))
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        for k, v in (("user.email", "t@t.t"), ("user.name", "t")):
            subprocess.run(["git", "-C", str(self.wd.root), "config", k, v], check=True)
        self.data = self.wd.root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.config("approvers:\n  - name: walkthrough-sim\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8", newline="\n")
        self.pin = lockhash.load_definition(self.wd, "conversion").pin
        self.write_spec(self.tier)

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._env)

    def config(self, extra=""):
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: DECIDE\n" + extra + "data_roots:\n  sales:\n"
            f'    paths: ["{self.data.as_posix()}"]\n',
            encoding="utf-8", newline="\n")

    def write_spec(self, tier, known_risks="None known yet.", q="Did checkout v2 raise conversion?"):
        text = SPEC.format(tier=tier, h=self.pin.split("#")[1], q=q)
        text = text.replace("None known yet.", known_risks)
        self.wd.spec_path.write_text(text, encoding="utf-8", newline="\n")

    def cli(self, *args, yes=None):
        argv = [sys.executable, "-m", "ddalib.cli", *args]
        if yes is not None:
            argv += ["--yes", yes]
        kw = dict(capture_output=True, text=True,
                  env={**os.environ, "PYTHONPATH": str(REPO / "scripts")})
        if self.wd.root.is_dir():
            kw["cwd"] = str(self.wd.root)
        p = subprocess.run(argv, **kw)
        return p.returncode, p.stdout + p.stderr

    def plan_digest(self):
        return approvals.current_digest(self.wd, "plan")

    def approve_plan(self):
        d = self.plan_digest()[:16]
        rc, out = self.cli("approve", "plan", d, yes=YES)
        self.assertEqual(rc, 0, out)
        return d

    def lock(self, amend=None):
        args = ["lock"] + (["--amend", amend] if amend else [])
        rc, out = self.cli(*args)
        self.assertEqual(rc, 0, out)

    def lock_any(self, reason="re-lock for the next tier"):
        """A first lock, or an amendment when the workdir is already locked."""
        rc, out = self.cli("lock")
        if rc != 0:
            rc, out = self.cli("lock", "--amend", reason)
        self.assertEqual(rc, 0, out)

    def commits(self):
        r = subprocess.run(["git", "-C", str(self.wd.root), "log", "--format=%s%x00"],
                           capture_output=True, text=True, check=True)
        return [c for c in r.stdout.split("\x00") if c.strip()]


class TestPlanPacket(Base):
    def test_packet_digest_is_stable_across_the_merge(self):
        before = self.plan_digest()
        self.assertIsNotNone(before)
        self.approve_plan()
        self.assertEqual(self.plan_digest(), before)

    def test_proposal_pin_is_merged_by_the_plan_yes(self):
        proposal = self.wd.definitions / "proposals" / "aov.md"
        proposal.write_text("---\nname: aov\nversion: 1\n---\nAverage order value, daily.\n",
                            encoding="utf-8", newline="\n")
        d = lockhash.load_proposal(self.wd, "aov")[0]
        spec = self.wd.spec_path.read_text(encoding="utf-8").replace(
            "- conversion@1#", f"- {d.pin}\n- conversion@1#")
        self.wd.spec_path.write_text(spec, encoding="utf-8", newline="\n")
        before = self.plan_digest()
        self.approve_plan()
        self.assertTrue((self.wd.definitions / "aov.md").is_file())
        self.assertEqual(self.plan_digest(), before)
        self.assertEqual((self.wd.definitions / "aov.md").read_bytes(), proposal.read_bytes())

    def test_approve_plan_makes_exactly_two_commits(self):
        proposal = self.wd.definitions / "proposals" / "aov.md"
        proposal.write_text("---\nname: aov\nversion: 1\n---\nAverage order value, daily.\n",
                            encoding="utf-8", newline="\n")
        d = lockhash.load_proposal(self.wd, "aov")[0]
        spec = self.wd.spec_path.read_text(encoding="utf-8").replace(
            "- conversion@1#", f"- {d.pin}\n- conversion@1#")
        self.wd.spec_path.write_text(spec, encoding="utf-8", newline="\n")
        subprocess.run(["git", "-C", str(self.wd.root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.wd.root), "commit", "-qm", "base"], check=True)
        n_before = len(self.commits())
        self.approve_plan()
        new = self.commits()[: len(self.commits()) - n_before]
        self.assertEqual(len(new), 2, new)
        self.assertIn("merge definitions", new[1])
        self.assertIn("record approval plan", new[0])

    def test_digest_mismatch_is_refused(self):
        rc, out = self.cli("approve", "plan", "0" * 16, yes=YES)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("computes the digest from current state", out)

    def test_free_sections_are_known_risks_and_assumptions_only(self):
        self.assertEqual(set(approvals.FREE_SECTIONS), {"Known risks", "Assumptions"})
        payload = approvals.canonical_payload(self.wd, "plan")[1]
        bound = json.loads(json.loads(payload)["spec_bound"])
        self.assertIn("Question", bound)
        self.assertNotIn("Known risks", bound)
        self.assertNotIn("Assumptions", bound)


class TestPlanCovers(Base):

    def test_only_a_plan_yes_satisfies_g2_g3_g4_at_every_tier(self):
        for tier in ("EXPLORE", "DECIDE", "PUBLISH"):
            with self.subTest(tier=tier):
                self.write_spec(tier)
                self.approve_plan()
                self.lock_any()
                for gate in ("G2", "G3", "G4"):
                    ok, notes, info = requirements.require(self.wd, gate)
                    self.assertTrue(ok, f"{gate} at {tier}: {notes}")
                    self.assertNotIn("major", info)

    def test_plan_never_satisfies_g8(self):
        self.assertEqual(
            [k for row, _ in requirements._TABLE[("G8", "PUBLISH")] for k in row],
            ["signoff"],
        )
        self.assertNotIn("plan", [k for row, _ in requirements._TABLE[("G8", "PUBLISH")] for k in row])
        for tier in ("EXPLORE", "DECIDE", "PUBLISH"):
            with self.subTest(tier=tier):
                self.write_spec(tier)
                self.approve_plan()
                self.lock_any()
                ok, notes, info = requirements.require(self.wd, "G8")
                if tier == "PUBLISH":
                    self.assertFalse(ok, f"a plan yes satisfied G8: {notes}")
                    self.assertIn("major", info)
                    self.assertEqual([i["kind"] for i in info["items"]], ["signoff"])


class TestPlanBreakage(Base):
    def test_free_section_edit_stays_covered(self):
        self.approve_plan()
        self.lock()
        self.write_spec(self.tier, known_risks="The feed can lag by a day.")
        self.assertIsNotNone(approvals.current_digest(self.wd, "plan"))
        # The digest still matches the recorded yes, so G2 passes once locked.
        self.lock(amend="added a known risk")
        ok, notes, info = requirements.require(self.wd, "G2")
        self.assertTrue(ok, notes)
        self.assertNotIn("major", info)

    def test_free_section_amendment_writes_a_deviation(self):
        self.approve_plan()
        self.lock()
        self.write_spec(self.tier, known_risks="The feed can lag by a day.")
        self.lock(amend="added a known risk")
        entries = deviations.read(self.wd)
        self.assertTrue(entries, "the amendment after the plan yes wrote no deviation")
        self.assertIn("Known risks", entries[-1]["what"])
        self.assertFalse(chain.verify(deviations.log_path(self.wd)))

    def test_bound_section_edit_is_major(self):
        self.approve_plan()
        self.lock()
        text = self.wd.spec_path.read_text(encoding="utf-8").replace(
            "Below 40% conversion we revert.", "Below 25% conversion we revert.")
        self.wd.spec_path.write_text(text, encoding="utf-8", newline="\n")
        self.lock(amend="changed the threshold")
        ok, notes, info = requirements.require(self.wd, "G2")
        self.assertFalse(ok, notes)
        self.assertIn("major", info)

    def test_config_edit_is_major(self):
        self.approve_plan()
        self.lock()
        self.config(extra="# a comment that changes the config hash\n")
        self.lock(amend="config note")
        ok, _notes, info = requirements.require(self.wd, "G4")
        self.assertFalse(ok)
        self.assertIn("major", info)

    def test_lowered_tier_is_major(self):
        self.write_spec("PUBLISH")
        self.approve_plan()
        self.lock()
        self.write_spec("EXPLORE")
        self.lock(amend="lowered the tier")
        ok, notes, info = requirements.require(self.wd, "G2")
        self.assertFalse(ok, notes)
        self.assertIn("major", info)


class TestDeviations(Base):
    def test_entry_is_chained_and_counted(self):
        self.approve_plan()
        self.lock()
        rc, out = self.cli("deviation", "fix", "renamed the column to order_ts",
                           "--why", "the export renamed it and the plan's cut still applies",
                           "--step", "G6")
        self.assertEqual(rc, 0, out)
        recs = deviations.read(self.wd)
        self.assertEqual((recs[-1]["type"], recs[-1]["step"]), ("fix", "G6"))
        self.assertFalse(chain.verify(deviations.log_path(self.wd)))
        self.assertIn("order_ts", deviations.lines(self.wd)[-1])

    def test_footer_count_passes_when_right_and_fails_when_wrong(self):
        from ddalib import footer
        self.approve_plan()
        self.lock()
        self.cli("deviation", "call", "kept the 90-day window",
                 "--why", "the plan names it and the cut is inside it")
        text = footer.skeleton(self.wd)
        self.assertIn("Deviations:** 1 logged", text)
        self.assertEqual(footer.check(self.wd, text), [])
        wrong = text.replace("Deviations:** 1 logged", "Deviations:** 3 logged")
        self.assertTrue([p for p in footer.check(self.wd, wrong) if "deviations" in p.lower()])
        self.assertTrue([p for p in footer.check(self.wd, footer.remove_footer(text))])

    def _self_rounds(self, rounds=("1", "2", "3", "4", "5")):
        d = self.wd.analysis / "reviews" / "self"
        d.mkdir(parents=True, exist_ok=True)
        for r in rounds:
            (d / f"teardown-round{r}.md").write_text(f"round {r} re-read\n", encoding="utf-8")

    def test_footer_read_does_not_write_a_deviation(self):
        """A footer read runs the gate chain for the signoff digest. If that
        read records the teardown fallback, the count it just read goes stale
        and `dda report` refuses its own fresh skeleton (0.9.10 walk-through)."""
        from ddalib import footer
        self.approve_plan()
        self.lock()
        self._self_rounds()
        before = len(deviations.read(self.wd))
        footer.skeleton(self.wd)
        footer.expected(self.wd)
        self.assertEqual(len(deviations.read(self.wd)), before)
        text = footer.skeleton(self.wd)
        self.assertEqual([p for p in footer.check(self.wd, text) if "deviation" in p], [])

    def test_gate_g3_records_the_self_read_fallback(self):
        """The degraded teardown is still recorded — by the gate call."""
        self.approve_plan()
        self.lock()
        self._self_rounds()
        rc, out = self.cli("gate", "G3")
        self.assertEqual(rc, 0, out)
        devs = [d["what"] for d in deviations.read(self.wd)]
        self.assertTrue(any("self re-read" in w for w in devs), devs)
        self.cli("gate", "G3")  # idempotent: one entry, not two
        devs = [d["what"] for d in deviations.read(self.wd)]
        self.assertEqual(sum("self re-read" in w for w in devs), 1)


if __name__ == "__main__":
    unittest.main()
