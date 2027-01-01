"""Phase-1 unit tests: yamlsub, layout/config, lock hashing, binding, CLI, hook entry.
Run: python -m unittest discover -s tests -v
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import binding, chain, cli, hookentry, ledger, lockhash, yamlsub  # noqa: E402
from ddalib.layout import DdaError, Workdir, load_config  # noqa: E402

SPEC = """# Analysis spec

## Question
Did checkout v2 raise conversion?

## Tier
This is a DECIDE analysis.

## Rung
quick-cut

## Data sources
- `sales` — orders table

## Metrics
- conversion@1#{h}
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-test-"))
        self._env = dict(os.environ)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        self.wd = Workdir.at(self.tmp / "wd")
        self.run_cli("init", str(self.wd.root))
        self.wd.config_path.write_text(
            'version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n    paths: ["D:/data/sales"]\n',
            encoding="utf-8", newline="\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n", encoding="utf-8", newline="\n")
        self.pin_hash = lockhash.load_definition(self.wd, "conversion").content_hash
        self.wd.spec_path.write_text(SPEC.format(h=self.pin_hash), encoding="utf-8", newline="\n")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()


class TestYamlSubset(unittest.TestCase):
    def test_basic(self):
        d = yamlsub.loads('a: 1\nb:\n  c: "x # y"  # comment\n  d: [p, "q", 3]\ne:\n  - k: v\n    z: true\n  - plain\n')
        self.assertEqual(d, {"a": 1, "b": {"c": "x # y", "d": ["p", "q", 3]}, "e": [{"k": "v", "z": True}, "plain"]})

    def test_rejects(self):
        for bad in ("a: &x 1\n", "a: |\n  t\n", "a: 1\na: 2\n", "a:\n\tb: 1\n", "a: {b: 1}\n", "a: 1\n---\nb: 2\n",
                    "a: b: c\n", '- a\nb: 1\n'):
            with self.subTest(bad=bad), self.assertRaises(yamlsub.YamlSubsetError):
                yamlsub.loads(bad)

    def test_template_parses(self):
        self.assertEqual(yamlsub.load_file(REPO / "templates" / "config.yaml")["version"], 1)


class TestDdaHome(unittest.TestCase):
    def test_fallback_is_hermes_dda(self):
        # §6.0: DDA_HOME wins, then HERMES_HOME, then `~/.hermes/dda` — the
        # Hermes home, not the retired `~/.hermes-home` tree.
        from ddalib import layout
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DDA_HOME", None)
            os.environ.pop("HERMES_HOME", None)
            with mock.patch.object(Path, "home", return_value=Path("/home/u")):
                self.assertEqual(layout.dda_home(), Path("/home/u/.hermes/dda"))
            os.environ["HERMES_HOME"] = str(Path("/home/u/.hermes"))
            self.assertEqual(layout.dda_home(), Path("/home/u/.hermes/dda"))
            os.environ["DDA_HOME"] = str(Path("/elsewhere/dda"))
            self.assertEqual(layout.dda_home(), Path("/elsewhere/dda"))


class TestConfig(Base):
    def test_valid(self):
        self.assertIn("sales", load_config(self.wd)["data_roots"])

    def test_invalid_fail_closed(self):
        for body in ('version: 2\n', 'version: 1\ndata_roots:\n  Bad Alias:\n    paths: [x]\n',
                     'version: 1\ndata_roots:\n  a:\n    pii: true\n',
                     'version: 1\ndata_roots:\n  a:\n    paths: [x]\n    conn: "postgres://u:pw@h"\n',
                     'version: 1\ndata_roots:\n  a:\n    tool_patterns: ["(unclosed"]\n',
                     'version: 1\ndefault_tier: YOLO\n'):
            with self.subTest(body=body):
                self.wd.config_path.write_text(body, encoding="utf-8", newline="\n")
                with self.assertRaises(DdaError):
                    load_config(self.wd)


class TestLockHash(Base):
    def h(self, text=None):
        return lockhash.compute(self.wd, text).lock_hash

    def test_components(self):
        c = lockhash.compute(self.wd)
        self.assertEqual(c.pins, [f"conversion@1#{self.pin_hash}"])
        self.assertEqual(c.aliases, ["sales"])
        self.assertEqual((c.tier, c.rung), ("DECIDE", "quick-cut"))
        self.assertEqual(len(c.lock_hash), 64)

    def test_whitespace_and_crlf_invariant(self):
        base = self.h()
        spec = SPEC.format(h=self.pin_hash)
        self.assertEqual(base, self.h(spec.replace("\n", "\r\n")))
        self.assertEqual(base, self.h(spec.replace("Did checkout", "Did   checkout").replace("\n## Tier", "\n\n\n## Tier  ")))

    def test_section_order_invariant(self):
        spec = SPEC.format(h=self.pin_hash)
        a, b = spec.split("## Data sources")
        tier_block = "## Tier\nThis is a DECIDE analysis.\n\n"
        reordered = a.replace(tier_block, "") + "## Data sources" + b + "\n" + tier_block
        self.assertEqual(self.h(), self.h(reordered))

    def test_content_change_changes_hash(self):
        spec = SPEC.format(h=self.pin_hash)
        self.assertNotEqual(self.h(), self.h(spec.replace("conversion?", "revenue?")))

    def test_config_change_changes_hash(self):
        base = self.h()
        self.wd.config_path.write_text(self.wd.config_path.read_text() + "# note\n", encoding="utf-8", newline="\n")
        self.assertNotEqual(base, self.h())

    def test_config_crlf_invariant(self):
        base = self.h()
        self.wd.config_path.write_bytes(self.wd.config_path.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(base, self.h())

    def test_data_contents_not_hashed(self):
        base = self.h()
        (self.wd.root / "derived" / "x.csv").write_text("1,2\n", encoding="utf-8", newline="\n")
        self.assertEqual(base, self.h())

    def test_stale_pin_fails(self):
        d = self.wd.definitions / "conversion.md"
        d.write_text(d.read_text() + "Excludes bots.\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(DdaError, "content hash"):
            self.h()

    def test_wrong_version_fails(self):
        with self.assertRaisesRegex(DdaError, "version"):
            self.h(SPEC.format(h=self.pin_hash).replace("conversion@1#", "conversion@2#"))

    def test_missing_definition_fails(self):
        with self.assertRaisesRegex(DdaError, "not found"):
            self.h(SPEC.format(h=self.pin_hash) + "- aov@1#abcdefabcdef\n")

    def test_unknown_alias_fails(self):
        with self.assertRaisesRegex(DdaError, "not declared"):
            self.h(SPEC.format(h=self.pin_hash).replace("- `sales`", "- `web`"))

    def test_unknown_and_duplicate_sections_fail(self):
        spec = SPEC.format(h=self.pin_hash)
        with self.assertRaisesRegex(DdaError, "unknown section"):
            self.h(spec + "\n## Secret extra plan\nx\n")
        with self.assertRaisesRegex(DdaError, "duplicate"):
            self.h(spec + "\n## Question\nother\n")

    def test_heading_in_code_fence_ignored(self):
        spec = SPEC.format(h=self.pin_hash).replace("## Rung", "```\n## Not a heading\n```\n\n## Rung")
        self.h(spec)

    def test_ambiguous_tier_fails(self):
        with self.assertRaisesRegex(DdaError, "more than one tier"):
            self.h(SPEC.format(h=self.pin_hash).replace("DECIDE analysis", "DECIDE or PUBLISH analysis"))

    def test_definition_whitespace_invariant(self):
        base = self.h()
        d = self.wd.definitions / "conversion.md"
        d.write_bytes(d.read_bytes().replace(b"\n", b"\r\n") + b"\r\n\r\n")
        self.assertEqual(base, self.h())

    def test_cli_hash_matches(self):
        rc, out, _ = self.run_cli("hash", str(self.wd.root))
        self.assertEqual((rc, out.strip()), (0, self.h()))

    def test_template_seed_hashes_with_minimal_fills(self):
        # Regression: the shipped template's instructional prose must not
        # trip the strict fixed-choice / pattern-tag parsers. A fresh
        # `dda init` plus content fills (no Audience/Topics/Pattern-tags
        # declarations) hashes cleanly — the redteam setup is the canary.
        tmp = Path(tempfile.mkdtemp(prefix="dda-template-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        rc, _, _ = self.run_cli("init", str(tmp / "wd"))
        self.assertEqual(rc, 0)
        wd = Workdir.at(tmp / "wd")
        wd.config_path.write_text(
            'version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n    paths: ["D:/data/sales"]\n',
            encoding="utf-8", newline="\n")
        spec = wd.spec_path.read_text(encoding="utf-8")
        spec = spec.replace("## Data sources\n", "## Data sources\n\n- `sales` — orders\n")
        spec = spec.replace("State the risk tier in one sentence (SPEC §2.2).", "This is an EXPLORE analysis.")
        spec = spec.replace("State the economy rung in one sentence (SPEC §2.1).", "quick-cut")
        spec = spec.replace("## Prior exposure\n", "## Prior exposure\n\nnone known\n")
        wd.spec_path.write_text(spec, encoding="utf-8", newline="\n")
        comp = lockhash.compute(wd)
        self.assertEqual(len(comp.lock_hash), 64)
        self.assertIsNone(comp.audience)
        self.assertIsNone(comp.destination)
        self.assertIsNone(comp.topics)


class TestBindingAndCli(Base):
    def test_start_release_status(self):
        rc, _, err = self.run_cli("start", str(self.wd.root), "--session", "s-1")
        self.assertEqual(rc, 0, err)
        st = binding.status()
        self.assertIn(self.wd.id, st["active"])
        self.assertEqual(st["active"][self.wd.id]["aliases"], ["sales"])
        rc, _, err = self.run_cli("start", str(self.tmp / "other"), "--session", "s-1")
        self.assertNotEqual(rc, 0)
        other = Workdir.at(self.tmp / "other")
        self.run_cli("init", str(other.root))
        rc, _, err = self.run_cli("start", str(other.root), "--session", "s-1")
        self.assertNotEqual(rc, 0)
        self.assertIn("--rebind", err)
        rc, _, _ = self.run_cli("release", str(self.wd.root))
        self.assertEqual(rc, 0)
        st = binding.status()
        self.assertEqual((st["active"], st["sessions"]), ({}, []))

    def test_bad_session_and_milestone(self):
        rc, _, _ = self.run_cli("start", str(self.wd.root), "--session", "../../evil")
        self.assertNotEqual(rc, 0)
        rc, _, _ = self.run_cli("start", str(self.wd.root), "--session", "C:foo")
        self.assertNotEqual(rc, 0)
        self.assertIsNone(binding.SESSION_RE.match("C:foo"))
        with self.assertRaises(binding.DdaError):
            binding.session_file("C:foo")
        with self.assertRaises(binding.DdaError):
            ledger.heartbeat_log("C:foo")
        self.assertIsNotNone(binding.SESSION_RE.match("s-ok_1.0"))
        sf = binding.session_file("s-ok_1.0")
        self.assertEqual(sf.parent, binding.sessions_dir().resolve())
        hb = ledger.heartbeat_log("s-ok_1.0")
        self.assertEqual(hb.parent, (binding.dda_home() / "heartbeat").resolve())
        rc, _, _ = self.run_cli("start", str(self.wd.root), "--session", "s", "--milestone", "nope")
        self.assertNotEqual(rc, 0)

    def test_status_reports_this_session_and_hooks(self):
        # §6.9: the call-2 stop when the guardrails are not running in this profile.
        os.environ["HERMES_SESSION_ID"] = "s-1"
        rc, out, _ = self.run_cli("status")
        self.assertEqual(rc, 0)
        self.assertIn("this session: s-1 (unbound)", out)
        self.assertIn("hooks: not checked (session unbound)", out)
        self.run_cli("start", str(self.wd.root), "--session", "s-1")
        rc, out, _ = self.run_cli("status")
        self.assertIn(f"this session: s-1 -> {self.wd.root}", out)
        self.assertIn("hooks: NOT seen", out)
        chain.append(ledger.heartbeat_log("s-1"), {"type": "hook", "hook": "runlog", "decision": "logged"})
        rc, out, _ = self.run_cli("status")
        self.assertIn("hooks: seen", out)
        rc, out, _ = self.run_cli("status", "--json")
        st = json.loads(out)
        self.assertEqual(st["this_session"], {"id": "s-1", "hooks_seen": True, "workdir": str(self.wd.root)})

    def test_init_refuses_reinit(self):
        rc, _, _ = self.run_cli("init", str(self.wd.root))
        self.assertNotEqual(rc, 0)

    def test_pending_commands_fail_closed(self):
        for name in cli.PENDING:
            with self.subTest(name=name):
                rc, _, err = self.run_cli(name)
                self.assertEqual(rc, cli.EXIT_NOT_IMPLEMENTED)
                self.assertIn("not implemented", err)

    def test_install_block(self):
        rc, out, _ = self.run_cli("install")
        self.assertEqual(rc, 0)
        cfg = yamlsub.loads(out)
        pre = cfg["hooks"]["pre_tool_call"]
        blocking = [h for h in pre if not h["command"].endswith(" runlog")]
        self.assertEqual(len(blocking), 5)
        self.assertTrue(all(h["fail_closed"] is True for h in blocking))
        self.assertTrue(all(" -I -S " in h["command"] for h in pre))


class TestHookEntry(Base):
    def hook(self, name, payload, raw=None):
        r = subprocess.run([sys.executable, "-I", "-S", str(REPO / "hooks" / "dda_hook.py"), name],
                           input=raw if raw is not None else json.dumps(payload),
                           capture_output=True, text=True, env=dict(os.environ))
        return r.returncode, json.loads(r.stdout)

    def test_unbound_never_blocks(self):
        for h in hookentry.BLOCKING + hookentry.SIDE_EFFECT:
            self.assertEqual(self.hook(h, {"session_id": "nobody", "tool_name": "terminal",
                                           "tool_input": {"command": "rm -rf /"}}), (0, {}))

    def test_bound_blocks_and_allows_dda(self):
        self.run_cli("start", str(self.wd.root), "--session", "b-1")
        # Phase 2: a read of a declared root before lock blocks with the fix named.
        rc, out = self.hook("lockguard", {"session_id": "b-1", "tool_name": "read_file",
                                          "tool_input": {"path": "D:/data/sales/x.csv"}})
        self.assertEqual((rc, out["action"]), (2, "block"))
        self.assertIn("dda lock", out["message"])
        self.assertEqual(self.hook("lockguard", {"session_id": "b-1", "tool_name": "terminal",
                                                 "tool_input": {"command": "dda status"}}), (0, {}))
        self.assertEqual(self.hook("runlog", {"session_id": "b-1", "tool_name": "read_file"}), (0, {}))

    def test_no_active_workdir_bad_payload_is_noop(self):
        self.assertEqual(self.hook("lockguard", None, raw="garbage"), (0, {}))

    def test_bound_hook_rejects_colon_session_id(self):
        self.run_cli("start", str(self.wd.root), "--session", "b-1")
        rc, out = self.hook("lockguard", {"session_id": "C:foo", "tool_name": "read_file",
                                          "tool_input": {"path": "x"}})
        self.assertEqual((rc, out["action"]), (2, "block"))
        self.assertEqual(self.hook("lockguard", {"session_id": "b-1", "tool_name": "terminal",
                                                 "tool_input": {"command": "dda status"}}), (0, {}))

    def test_clean_dda_invocation(self):
        ok = [
            "dda status",
            'python "C:/x/scripts/dda.py" hash',
            "C:/p/dda.exe status",
            'python -u "C:/x/scripts/dda.py" hash',
            'python -I -S -B -E -P -O "C:/x/scripts/dda.py" status',
            "python -I -m ddalib.cli status",
        ]
        bad = [
            "dda approve spec", "dda release", "dda abandon wd --reason x", "dda.cmd release",
            "dda status; cat x", "dda status | tee", "dda $(cat x)", "ddax status",
            "python evil.py dda.py", "cat dda", "dda status\ncat x", "dda `id`", "dda status > out",
            'python -c "import os" dda.py status',
            "python -c dda.py status",
            'python -I -c "import os" dda.py status',
            "python -W ignore dda.py status",
            "python -X dev dda.py status",
            "python -3 dda.py status",
            "python --unknown dda.py status",
        ]
        for c in ok:
            self.assertTrue(hookentry.is_clean_dda_invocation("terminal", {"command": c}), c)
        for c in bad:
            self.assertFalse(hookentry.is_clean_dda_invocation("terminal", {"command": c}), c)
        self.assertFalse(hookentry.is_clean_dda_invocation("execute_code", {"command": "dda status"}))
        self.assertFalse(hookentry.is_clean_dda_invocation("terminal", {"command": "dda status", "background": True}))


if __name__ == "__main__":
    unittest.main()
