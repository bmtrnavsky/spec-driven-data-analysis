"""0.9.10 trial defects: D1a, D1b, D2, D3, D4, D5, D6, G-a, G-b.

Every fix keeps its guard: each "now allowed" case has a twin proving the real
fault still fails (card t_20813b17, plan §9).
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

from ddalib import chain, deviations, footer, ledger, matching, stage8  # noqa: E402
from ddalib.layout import Workdir  # noqa: E402

SPEC = """# Analysis spec

## Question

Did checkout v2 raise conversion?

## Decision it informs

Keep v2 or revert it.

## Tier

This is a DECIDE analysis.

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
"""


class Fixture(unittest.TestCase):
    """One scratch workdir + DDA_HOME, git-initialised, spec written."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-0910-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = dict(os.environ)
        self.addCleanup(self._restore_env)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        self.wd = Workdir.at(self.tmp / "wd")
        rc, out = self.cli("init", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        for k, v in (("user.email", "t@t.t"), ("user.name", "t")):
            subprocess.run(["git", "-C", str(self.wd.root), "config", k, v], check=True)
        self.data = self.wd.root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n"
            f'    paths: ["{self.data.as_posix()}"]\n', encoding="utf-8", newline="\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8", newline="\n")
        from ddalib import lockhash
        pin = lockhash.load_definition(self.wd, "conversion").pin
        self.wd.spec_path.write_text(SPEC.format(h=pin.split("#")[1]), encoding="utf-8", newline="\n")

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._env)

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


# ---------- D1a: `dda run --help` is not a data read ----------

class TestRunHelpNotData(Fixture):
    def _runlog(self, command, call="c1"):
        from ddalib import hooks
        return hooks.run_bound("runlog", {
            "session_id": "s1", "hook_event_name": "post_tool_call", "tool_name": "terminal",
            "tool_input": {"command": command}, "extra": {"tool_call_id": call},
        }, {"workdir": str(self.wd.root)})

    def _last(self):
        return chain.read_records(ledger.runs_log(self.wd))[-1]

    def test_run_help_is_not_a_data_read(self):
        self.lock()
        self.assertEqual(self._runlog("dda run --help")[1], 0)
        rec = self._last()
        self.assertEqual((rec["kind"], rec["variant"], rec["aliases"]), ("other", None, []))

    def test_run_help_short_flag_is_not_a_data_read(self):
        self.lock()
        self._runlog("dda run -h")
        self.assertEqual(self._last()["kind"], "other")

    def test_real_variant_run_still_logs_data(self):
        self.lock()
        self._runlog("dda run --variant v1")
        rec = self._last()
        self.assertEqual((rec["kind"], rec["variant"]), ("data", "v1"))
        self.assertEqual(rec["aliases"], ["sales"])


# ---------- D1b/D4: hook faults are read, and the gate's own call is skipped ----------

class TestHookFaults(Fixture):
    def _append(self, rec, path=None):
        chain.append(path or ledger.runs_log(self.wd), rec)

    def _heartbeat(self, session="s1"):
        chain.append(ledger.heartbeat_log(session), {"type": "hook", "hook": "runlog",
                                                    "decision": "logged"})

    def test_gate_own_last_seen_is_skipped(self):
        self._heartbeat()
        self._append({"type": "done", "session": "s1", "call": "c0", "kind": "other"})
        self._append({"type": "seen", "session": "s1", "call": "c1"})
        os.environ["HERMES_SESSION_ID"] = "s1"
        self.assertFalse([p for p in ledger.hook_faults(self.wd) if "seen without done" in p])

    def test_dangling_seen_mid_log_still_fails(self):
        self._heartbeat()
        self._append({"type": "seen", "session": "s1", "call": "c1"})
        self._append({"type": "done", "session": "s1", "call": "c2", "kind": "other"})
        os.environ["HERMES_SESSION_ID"] = "s1"
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "seen without done" in p])

    def test_seen_with_no_session_id_is_not_skipped(self):
        self._heartbeat()
        self._append({"type": "seen", "session": "s1", "call": "c1"})
        os.environ.pop("HERMES_SESSION_ID", None)
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "seen without done" in p])

    def test_seen_of_another_session_is_not_skipped(self):
        self._heartbeat("s2")
        self._append({"type": "seen", "session": "s2", "call": "c1"})
        os.environ["HERMES_SESSION_ID"] = "s1"
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "seen without done" in p])

    def test_missing_heartbeat_log_is_a_fault(self):
        self._append({"type": "done", "session": "s3", "call": "c1", "kind": "other"})
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "no heartbeat log" in p])

    def test_real_orphan_kernel_open_still_fails(self):
        self._heartbeat()
        self._append({"type": "audit", "event": "open", "aliases": ["sales"], "run_id": "r9"},
                     ledger.audit_log(self.wd))
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "no matching run" in p])


# ---------- D2: tolerance prose after the grammar token ----------

class TestToleranceProse(unittest.TestCase):
    def test_trial_line_parses_as_exact(self):
        self.assertEqual(stage8.parse_tolerance("exact — integer counts must match exactly"), ("exact", None))

    def test_relative_with_prose_parses(self):
        self.assertEqual(stage8.parse_tolerance("relative 1e-6 — float columns may drift"), ("relative", 1e-6))

    def test_prose_cannot_loosen_the_tolerance(self):
        for bad in ("roughly exact", "about four decimals", "relative — note", "absolute or relative"):
            with self.subTest(bad=bad), self.assertRaises(stage8.ToleranceError):
                stage8.parse_tolerance(bad)


# ---------- D3/D4: footer placeholders and real hook faults ----------

class TestFooterFields(Fixture):
    def setUp(self):
        super().setUp()
        self.lock()

    def test_skeleton_has_no_placeholder(self):
        text = footer.skeleton(self.wd)
        self.assertNotIn("<", text)
        self.assertNotIn("K reported", text)
        self.assertIn("locked variant none marked", text)
        self.assertEqual(footer.check(self.wd, text), [])

    def test_placeholder_locked_variant_fails(self):
        text = footer.skeleton(self.wd).replace("locked variant none marked", "locked variant <id>")
        self.assertTrue(footer.check(self.wd, text))

    def test_k_reported_fails(self):
        text = footer.skeleton(self.wd).replace("locked variant none marked", "K reported, locked variant none marked")
        self.assertTrue(footer.check(self.wd, text))

    def test_wrong_locked_variant_fails(self):
        text = footer.skeleton(self.wd).replace("locked variant none marked", "locked variant v9")
        self.assertTrue(footer.check(self.wd, text))

    def test_footer_shows_the_real_hook_fault_count(self):
        chain.append(ledger.heartbeat_log("s1"), {"type": "hook", "hook": "runlog", "decision": "logged"})
        chain.append(ledger.runs_log(self.wd), {"type": "seen", "session": "s1", "call": "c1"})
        os.environ.pop("HERMES_SESSION_ID", None)
        text = footer.skeleton(self.wd)
        self.assertRegex(text, r"Hook faults:\*\* 1 recorded")
        self.assertEqual(footer.check(self.wd, text), [])

    def test_none_with_a_fault_fails(self):
        chain.append(ledger.heartbeat_log("s1"), {"type": "hook", "hook": "runlog", "decision": "logged"})
        chain.append(ledger.runs_log(self.wd), {"type": "seen", "session": "s1", "call": "c1"})
        os.environ.pop("HERMES_SESSION_ID", None)
        text = footer.skeleton(self.wd).replace("Hook faults:** 1 recorded", "Hook faults:** none recorded")
        self.assertTrue([p for p in footer.check(self.wd, text) if "hook faults" in p.lower()])


# ---------- D5: G9 stops poisoning itself ----------

class TestGitSafetyCredentialRegex(unittest.TestCase):
    def reason(self, text, rel="x.txt"):
        return ledger._scan_reason(None, rel, text.encode("utf-8"))

    def test_config_template_passes(self):
        text = (REPO / "templates" / "config.yaml").read_text(encoding="utf-8")
        self.assertIsNone(self.reason(text, "config.yaml"))

    def test_unset_env_name_passes(self):
        self.assertIsNone(self.reason("DDA_GOLDFISH_API_KEY unset\n", "notes.md"))

    def test_wayfinder_prose_passes(self):
        self.assertIsNone(self.reason("- G9: restore the reviewer credential at a file it wrote\n",
                                      ".analysis/wayfinder.md"))

    def test_real_secrets_still_fail(self):
        cases = ["password: hunter2\n", "api_key = ***\n", "secret abcd1234efgh\n",
                 "token: ghp_abcdefghijklmnopqrstuvwx\n",
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"]
        for text in cases:
            with self.subTest(text=text):
                self.assertIsNotNone(self.reason(text))

    def test_authoritative_per_page_prose_passes(self):
        # G9 false positive (t_8dd685b3): the glued-key arm read "authoritative"
        # as auth + "orative" and "per-page" as the 8-char token.
        for text in ("authoritative per-page\n",
                     "the authoritative per-page total\n",
                     "The authoritative per-page breakdown is authoritative per-page.\n"):
            with self.subTest(text=text):
                self.assertIsNone(self.reason(text))

    def test_glued_key_names_still_fail(self):
        cases = [
            "password: hunter2\n",
            'api_key="***"\n',
            "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghijklmnop.qrstuvwxyz\n",
            "auth: Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            'secret_key="***"\n',
            'client_secret="***"\n',
            "AKIAIOSFODNN7EXAMPLE\n",
            "ghp_abcdefghijklmnopqrstuvwxyz012345\n",
            "sk-ant-abcdefghijklmnop\n",
            "secretKey hunter2hunter2value\n",
            "myToken abcdefghijklmnop\n",
            'password2 = "hunter2-secret-value"\n',
            'secret2 = "hunter2-secret-value"\n',
            "token2 abcdefghijklmnop\n",
            "secret_key abcdefghijklmnop\n",
            "client_secret abcdefghijklmnop\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertIsNotNone(self.reason(text))


# ---------- D6: the heads-mirror message names the cause ----------

class TestChainHomeMessage(Fixture):
    def test_message_names_dda_home_and_the_cause(self):
        path = ledger.runs_log(self.wd)
        chain.append(path, {"type": "done", "session": "s1", "call": "c1", "kind": "other"})
        mirror = chain.heads_path(path)
        mirror.unlink()
        problems = chain.verify(path)
        joined = " ".join(problems)
        self.assertIn("heads mirror", joined)
        self.assertIn(str(os.environ["DDA_HOME"]).lower().replace("\\", "/"), joined.lower().replace("\\", "/"))
        self.assertIn("different DDA_HOME", joined)


# ---------- G-a / G-b: the parent-directory rule ----------

class TestParentRule(Fixture):
    """Data root is <wd>/data, so <wd> is its parent (the trial's shape)."""

    def roots(self):
        return {"sales": {"paths": [matching.canon(str(self.data))]}}

    def aliases(self, tool, tool_input):
        view = matching.ToolView(tool, tool_input, str(self.wd.root))
        return matching.referenced_aliases(view, self.roots())

    def test_git_status_in_the_workdir_is_allowed(self):
        self.assertEqual(self.aliases("terminal", {"command": "git status", "workdir": str(self.wd.root)}), set())

    def test_dda_start_cd_into_the_workdir_is_allowed(self):
        cmd = f'cd "{self.wd.root}" && dda start .'
        self.assertEqual(self.aliases("terminal", {"command": cmd}), set())

    def test_dda_start_of_the_workdir_is_allowed(self):
        # Every real run opens with `dda start <abs workdir>`: binding a
        # workdir is not a read of its data root's parent (G-a), even when the
        # call chains a `cd` and so is not a clean single dda invocation.
        wd = self.wd.root.as_posix()
        for cmd in (f'dda start "{wd}"',
                    f'dda start "{wd}" --milestone m1',
                    f'cd "{wd}" && dda.py start "{wd}"'):
            self.assertEqual(self.aliases("terminal", {"command": cmd}), set(), cmd)

    def test_dda_start_of_a_path_inside_the_root_still_counts(self):
        self.assertEqual(self.aliases("terminal", {"command": f'dda start "{self.data.as_posix()}"'}), {"sales"})

    def test_dda_meta_naming_the_workdir_still_counts(self):
        self.assertEqual(self.aliases("terminal", {"command": f'dda meta "{self.wd.root.as_posix()}"'}), {"sales"})

    def test_ls_of_the_parent_still_counts(self):
        self.assertEqual(self.aliases("terminal", {"command": f'ls "{self.wd.root}"'}), {"sales"})

    def test_find_of_the_parent_still_counts(self):
        self.assertEqual(self.aliases("terminal", {"command": f'find "{self.wd.root}" -name "*.csv"'}), {"sales"})

    def test_recursive_read_after_cd_still_counts(self):
        cmd = f'cd "{self.wd.root}" && find . -name "*.csv"'
        self.assertEqual(self.aliases("terminal", {"command": cmd}), {"sales"})

    def test_glob_read_after_cd_still_counts(self):
        cmd = f'cd "{self.wd.root}" && cat */*.csv'
        self.assertEqual(self.aliases("terminal", {"command": cmd}), {"sales"})

    def test_path_under_the_root_always_counts(self):
        self.assertEqual(self.aliases("terminal", {"command": f'ls "{self.data}/x.csv"', "workdir": str(self.wd.root)}),
                         {"sales"})

    def test_git_dash_c_into_the_workdir_is_allowed(self):
        self.assertEqual(self.aliases("terminal", {"command": f'git -C "{self.wd.root}" status'}), set())

    def test_kanban_comment_naming_the_workdir_is_allowed(self):
        self.assertEqual(self.aliases("kanban_comment",
                                      {"task_id": "t1", "body": f"workdir is {self.wd.root}"}), set())

    def test_kanban_complete_with_a_data_file_still_counts(self):
        self.assertEqual(self.aliases("kanban_complete",
                                      {"artifacts": [f"{self.data}/x.csv"]}), {"sales"})

    def test_unknown_tool_still_counts(self):
        self.assertEqual(self.aliases("mcp__mystery__do", {"q": f"list {self.wd.root}"}), {"sales"})

    def test_canon_accepts_a_path_object(self):
        # The kernel bootstrap passes Path objects (`aliases_of`); `canon` is
        # the one place path text is normalized, so it must take PathLike too.
        self.assertEqual(matching.canon(self.data), matching.canon(str(self.data)))


# ---------- G6 repair: a lost worker's dangling `seen` has a sanctioned close ----------

class TestRunslogRepair(Fixture):
    """Option (b): repair-runslog closes a dangling seen through the locked
    appender, forces a deviation entry, discloses the repair in the footer,
    and fails closed without a human reason or for a call that is not dangling."""

    def setUp(self):
        super().setUp()
        chain.append(ledger.heartbeat_log("s1"), {"type": "hook", "hook": "runlog",
                                                  "decision": "logged"})
        chain.append(ledger.runs_log(self.wd),
                     {"type": "seen", "session": "s1", "call": "c1", "tool": "search_files"})
        chain.append(ledger.runs_log(self.wd),
                     {"type": "done", "session": "s1", "call": "c2", "kind": "other"})
        os.environ.pop("HERMES_SESSION_ID", None)

    def _faults(self):
        return [p for p in ledger.hook_faults(self.wd) if "seen without done" in p]

    def _done_for(self, call):
        return [r for r in chain.read_records(ledger.runs_log(self.wd))
                if r.get("type") == "done" and r.get("call") == call]

    def test_dangling_seen_fails_before_repair(self):
        self.assertTrue(self._faults())

    def test_repair_closes_the_seen_and_forces_a_deviation(self):
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "worker lost mid-call: EOFError")
        self.assertEqual(rc, 0, out)
        self.assertFalse(self._faults())
        done = self._done_for("c1")
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0]["tool"], "search_files")
        self.assertEqual(done[0]["repaired"]["why"], "worker lost mid-call: EOFError")
        devs = deviations.read(self.wd)
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["type"], "fix")
        self.assertIn("c1", devs[0]["what"])
        self.assertIn("worker lost mid-call", devs[0]["why"])

    def test_repair_is_disclosed_in_the_footer(self):
        self.lock()
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "worker lost mid-call")
        self.assertEqual(rc, 0, out)
        text = footer.skeleton(self.wd)
        self.assertIn("1 repaired", text)
        self.assertIn("c1", text)
        self.assertEqual(footer.check(self.wd, text), [])

    def test_repair_without_a_reason_fails_closed(self):
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "   ")
        self.assertNotEqual(rc, 0, out)
        self.assertTrue(self._faults())
        self.assertFalse(self._done_for("c1"))
        self.assertEqual(deviations.read(self.wd), [])

    def test_repair_no_why_flag_fails_closed(self):
        rc, out = self.cli("repair-runslog", "--call", "c1")
        self.assertNotEqual(rc, 0, out)
        self.assertTrue(self._faults())
        self.assertFalse(self._done_for("c1"))

    def test_repair_refuses_an_unknown_call(self):
        rc, out = self.cli("repair-runslog", "--call", "c9", "--why", "guessing")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("no `seen` record", out)
        self.assertFalse(self._done_for("c9"))

    def test_repair_refuses_an_already_closed_call(self):
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "worker lost mid-call")
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "guessing again")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("already has a done", out)
        self.assertEqual(len(self._done_for("c1")), 1)

    def test_other_sessions_dangling_seen_still_fails_after_repair(self):
        chain.append(ledger.heartbeat_log("s2"), {"type": "hook", "hook": "runlog",
                                                  "decision": "logged"})
        chain.append(ledger.runs_log(self.wd), {"type": "seen", "session": "s2", "call": "c7"})
        os.environ["HERMES_SESSION_ID"] = "s1"
        rc, out = self.cli("repair-runslog", "--call", "c1", "--why", "worker lost mid-call")
        self.assertEqual(rc, 0, out)
        self.assertTrue([p for p in ledger.hook_faults(self.wd) if "s2/c7" in p])


if __name__ == "__main__":
    unittest.main()
