"""Defect F: one folder reached by two spellings (symlink, /var, Windows short name)
gets one identity; links resolve once in layout.canonical_path.

Also pins the compatibility path: a folder locked by a build whose canonical_path
was abspath-only (old dda_home in spec.lock, mirror keyed by the old workdir id)
still verifies and keeps appending after the upgrade. At the end, a symlink escape
from a symlinked temp root is still refused.
"""

from __future__ import annotations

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

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import chain, cli, ledger  # noqa: E402
from ddalib.layout import Workdir, canonical_path, workdir_id  # noqa: E402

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


class SymlinkedTemp(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-symlink-"))
        self.real = self.tmp / "real"
        self.real.mkdir()
        self.link = self.tmp / "link"
        try:
            os.symlink(self.real, self.link, target_is_directory=True)
        except (OSError, AttributeError):
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.skipTest("symlinks are not permitted for this account")
        self.home = self.link / "home"
        os.environ["DDA_HOME"] = str(self.home)
        os.environ.pop("HERMES_SESSION_ID", None)
        self.wd = Workdir.at(self.link / "wd")
        rc, out = self.cli("init", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        for k, v in (("user.email", "t@t.t"), ("user.name", "t")):
            subprocess.run(["git", "-C", str(self.wd.root), "config", k, v], check=True)
        self.data = self.wd.root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n"
            f'    paths: ["{self.data.as_posix()}"]\n',
            encoding="utf-8", newline="\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8", newline="\n")
        from ddalib import lockhash
        pin = lockhash.load_definition(self.wd, "conversion").pin
        self.wd.spec_path.write_text(SPEC.format(h=pin.split("#")[1]),
                                     encoding="utf-8", newline="\n")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue() + err.getvalue()


class TestSymlinkIdentity(SymlinkedTemp):
    def test_symlink_and_real_spellings_share_one_identity(self):
        real_wd = Workdir.at(self.real / "wd")
        self.assertNotEqual(str(self.wd.root), str(real_wd.root))
        self.assertEqual(canonical_path(self.link / "wd"), canonical_path(self.real / "wd"))
        self.assertEqual(workdir_id(self.link / "wd"), workdir_id(self.real / "wd"))
        self.assertEqual(self.wd.id, real_wd.id)

    def test_lock_heartbeat_and_verify_under_symlinked_temp(self):
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        hb = ledger.heartbeat_log("s1")
        chain.append(hb, {"type": "hook", "hook": "runlog", "decision": "logged"})
        self.assertEqual(chain.verify(hb), [])
        rc, out = self.cli("verify-chain", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        self.assertIn("chains: ok", out)

    def _legacy_id(self, path=None) -> str:
        import hashlib
        from ddalib.layout import legacy_canonical_path
        return hashlib.sha256(legacy_canonical_path(path or self.wd.root).encode("utf-8")).hexdigest()[:16]

    def _rewrite_mirrors_to_legacy(self):
        from ddalib.layout import legacy_canonical_path
        new_key = workdir_id(self.wd.root)
        old_key = self._legacy_id()
        self.assertNotEqual(new_key, old_key)
        new_root = canonical_path(self.wd.root)
        old_root = legacy_canonical_path(self.wd.root)
        heads = chain.dda_home() / "heads"
        moved = 0
        for f in list(heads.glob(f"{new_key}.*.json")):
            meta = json.loads(f.read_text(encoding="utf-8"))
            meta["file"] = old_root + meta["file"][len(new_root):]
            target = heads / f.name.replace(new_key + ".", old_key + ".", 1)
            target.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
            f.unlink()
            moved += 1
        self.assertGreater(moved, 0, "expected at least one workdir mirror to move")

    def test_old_realpath_less_lock_and_mirror_still_verify_and_append(self):
        from ddalib.layout import legacy_canonical_path
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        runs = ledger.runs_log(self.wd)
        chain.append(runs, {"type": "seen", "session": "s0", "aliases": []})
        self.assertEqual(chain.verify(runs), [])
        # Rewrite the artifacts as the abspath-only build would have: old dda_home in
        # spec.lock and mirrors keyed by the unresolved-spelling workdir id.
        lock = json.loads(self.wd.lock_path.read_text(encoding="utf-8"))
        lock["dda_home"] = legacy_canonical_path(self.home)
        self.wd.lock_path.write_text(json.dumps(lock, sort_keys=True), encoding="utf-8")
        self._rewrite_mirrors_to_legacy()
        old_key = self._legacy_id()
        new_key = workdir_id(self.wd.root)
        self.assertEqual(chain.heads_ref(runs)[0], new_key)
        self.assertTrue(chain.heads_path(runs).name.startswith(old_key + "."))
        legacy_file = chain.heads_path(runs)
        self.assertTrue(legacy_file.exists())
        # Appending to a workdir chain exercises the dda_home compatibility check and
        # the legacy mirror read; the write migrates the mirror to the current key.
        rec = chain.append(runs, {"type": "seen", "session": "s1", "aliases": []})
        self.assertEqual(rec["seq"], 2)
        self.assertEqual(chain.verify(runs), [])
        self.assertTrue(chain.heads_path(runs).name.startswith(new_key + "."))
        meta = json.loads(chain.heads_path(runs).read_text(encoding="utf-8"))
        self.assertEqual(meta["seq"], 2)
        self.assertFalse(legacy_file.exists(), "migrated legacy mirror must not be left as a fallback")
        rc, out = self.cli("verify-chain", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        self.assertIn("chains: ok", out)

    def test_retargeted_link_does_not_match_previous_workdir(self):
        from ddalib.layout import Workdir, legacy_workdir_id, workdir_matches
        v1, v2 = self.tmp / "v1", self.tmp / "v2"
        v1.mkdir()
        v2.mkdir()
        switch = self.tmp / "switch"
        os.symlink(v1, switch, target_is_directory=True)
        old_id = workdir_id(v1 / "wd")  # current-format id recorded for v1
        path = str(switch / "wd")
        os.unlink(switch)
        os.symlink(v2, switch, target_is_directory=True)
        wd2 = Workdir.at(v2 / "wd")
        self.assertFalse(workdir_matches(wd2, old_id, path),
                         "a current-format id for v1 must not match v2 because the link moved")
        oldfmt = legacy_workdir_id(path)
        self.assertNotEqual(oldfmt, old_id)
        self.assertTrue(workdir_matches(wd2, oldfmt, path))

    def test_genuinely_different_or_relative_dda_home_is_still_refused(self):
        from ddalib.layout import legacy_canonical_path
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        runs = ledger.runs_log(self.wd)
        chain.append(runs, {"type": "seen", "session": "s0", "aliases": []})
        lock = json.loads(self.wd.lock_path.read_text(encoding="utf-8"))
        lock["dda_home"] = legacy_canonical_path(self.home)
        self.wd.lock_path.write_text(json.dumps(lock, sort_keys=True), encoding="utf-8")
        other = self.tmp / "other-home"
        other.mkdir()
        try:
            os.environ["DDA_HOME"] = str(other)
            with self.assertRaises(Exception) as cm:
                chain.append(runs, {"type": "seen", "session": "s1", "aliases": []})
            self.assertIn("differs from the one recorded at lock", str(cm.exception))
        finally:
            os.environ["DDA_HOME"] = str(self.home)
        # A relative recorded value must not resolve against the cwd and match.
        lock["dda_home"] = "relative/home"
        self.wd.lock_path.write_text(json.dumps(lock, sort_keys=True), encoding="utf-8")
        with self.assertRaises(Exception) as cm:
            chain.append(runs, {"type": "seen", "session": "s1", "aliases": []})
        self.assertIn("differs from the one recorded at lock", str(cm.exception))

    def test_linked_analysis_dir_keeps_chain_identity(self):
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        led = ledger.ledger_path(self.wd)
        self.assertTrue(led.exists())
        # A `.analysis/` directory replaced by a link must not move the chain's identity.
        target = self.real / "analysis-store"
        shutil.move(str(self.wd.analysis), str(target))
        os.symlink(target, self.wd.analysis, target_is_directory=True)
        rec = chain.append(led, {"type": "note", "text": "linked analysis dir"})
        self.assertGreaterEqual(rec["seq"], 2)
        self.assertEqual(chain.heads_ref(led), (workdir_id(self.real / "wd"), ".analysis/ledger.md"))
        self.assertEqual(chain.verify(led), [])
        rc, out = self.cli("verify-chain", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        self.assertIn("chains: ok", out)

    def test_old_workdir_id_records_count_migrate_and_release(self):
        from ddalib import binding
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("start", str(self.wd.root), "--session", "s1")
        self.assertEqual(rc, 0, out)
        old_key = self._legacy_id()
        new_key = self.wd.id
        self.assertNotEqual(old_key, new_key)
        bpath = binding.session_file("s1")
        b = json.loads(bpath.read_text(encoding="utf-8"))
        b["workdir_id"] = old_key
        bpath.write_text(json.dumps(b, sort_keys=True), encoding="utf-8")
        reg = binding.read_registry()
        entry = reg["workdirs"].pop(new_key)
        reg["workdirs"][old_key] = entry
        binding.write_json_atomic(binding.registry_path(), reg)
        chain.append(ledger.unbound_log(), {
            "type": "unbound", "session": "sU", "tool": "read_file",
            "matches": [{"workdir_id": old_key, "workdir": str(self.wd.root), "alias": "sales"}]})
        chain.append(ledger.runs_log(self.wd), {"type": "done", "kind": "data",
                                                "session": "sX", "aliases": ["sales"]})
        found = ledger.exposure(self.wd, ["sales"], None)
        self.assertTrue(found["unbound"], "old-id unbound match must still count as exposure")
        self.assertFalse(found["other_workdirs"], "own old-id registry entry must not be scanned as another workdir")
        self.assertFalse(found["session_history"], "own old-id entry must not produce hopping labels")
        # start accepts a session already bound to this folder under the old id and migrates the registry
        out = binding.start(self.wd, "s1")
        self.assertEqual(out["workdir_id"], new_key)
        reg = binding.read_registry()
        self.assertNotIn(old_key, reg["workdirs"])
        self.assertIn(new_key, reg["workdirs"])
        # release unbinds an old-id session and drops old-id active entries
        b = json.loads(bpath.read_text(encoding="utf-8"))
        b["workdir_id"] = old_key
        bpath.write_text(json.dumps(b, sort_keys=True), encoding="utf-8")
        reg = binding.read_registry()
        reg["workdirs"][old_key] = reg["workdirs"].pop(new_key)
        binding.write_json_atomic(binding.registry_path(), reg)
        released = binding.release(self.wd)
        self.assertIn("s1", released)
        reg = binding.read_registry()
        self.assertNotIn(old_key, reg["workdirs"])
        self.assertNotIn(new_key, reg["workdirs"])
        self.assertIn(new_key, reg.get("released", {}))

    def test_symlink_escape_still_refused_in_symlinked_workdir(self):
        from ddalib import stage8
        outputs = self.wd.root / "outputs"
        outputs.mkdir(parents=True, exist_ok=True)
        outside = self.tmp / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        link = outputs / "escape.txt"
        try:
            os.symlink(outside, link)
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        sha = stage8.sha256_file(outside)
        res = stage8.run_eval_checks(
            self.wd, [{"case": "c1", "check": {"file": "outputs/escape.txt", "sha256": sha}}])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["status"], "fail")
        self.assertIn("resolves outside", res[0]["note"])

    def test_evidenceguard_blocks_analysis_write_via_real_spelling(self):
        from ddalib import hooks
        from ddalib.layout import legacy_canonical_path
        from ddalib.matching import norm_text
        rc, out = self.cli("lock", str(self.wd.root))
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("start", str(self.wd.root), "--session", "s1")
        self.assertEqual(rc, 0, out)
        target = self.real / "wd" / ".analysis" / "runs.log"
        payload = {"hook_event_name": "pre_tool_call", "tool_name": "write_file",
                   "tool_input": {"path": str(target), "content": "x"},
                   "session_id": "s1", "cwd": str(self.wd.root),
                   "extra": {"tool_call_id": "c1"}}
        r = subprocess.run([sys.executable, "-I", "-S", str(REPO / "hooks" / "dda_hook.py"), "evidenceguard"],
                           input=json.dumps(payload), capture_output=True, text=True, env=dict(os.environ))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        # The text fallback still catches the link spelling of DDA_HOME in an unparsed blob
        # (no parsed path tokens at all, so only the text branch can fire).
        class _Unparsed:
            paths = []
            blob = norm_text(f"echo {legacy_canonical_path(self.home)}")

        self.assertTrue(hooks.protected_home_mentioned(_Unparsed()))


if __name__ == "__main__":
    unittest.main()
