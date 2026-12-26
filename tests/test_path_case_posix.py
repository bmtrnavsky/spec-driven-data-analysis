"""Defect B (POSIX): snapshot/profile paths must resolve symlinks without
lowercasing (matching.canon stays lower for security guards). A mixed-case
temp root is enough to make lowered snapshot paths nonexistent on Linux/macOS.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import stage8  # noqa: E402
from ddalib.layout import Workdir, canonical_path  # noqa: E402
from ddalib.matching import canon  # noqa: E402


@unittest.skipIf(os.name == "nt", "Windows paths are case-insensitive; POSIX case only")
class TestSnapshotPathCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="DdaCase-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), ignore_errors=True)
        self.wd = Workdir.at(self.tmp / "WorkDir")
        self.wd.root.mkdir(parents=True)

    def test_stage8_canon_keeps_case_and_resolves_links(self):
        raw = self.tmp / "RawData"
        raw.mkdir()
        (raw / "Orders.csv").write_text("id,amount\n1,10\n", encoding="utf-8")
        link = self.tmp / "LinkedRaw"
        try:
            os.symlink(raw, link, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        src = link / "Orders.csv"
        got = stage8._canon(self.wd, str(src))
        self.assertEqual(got, canonical_path(raw / "Orders.csv"))
        self.assertTrue(Path(got).is_file(), f"lower-cased/linked path does not exist: {got}")
        # matching.canon itself must stay lower-cased for the security guards.
        guard = canon(str(src), str(self.wd.root))
        self.assertIsNotNone(guard)
        self.assertEqual(guard, guard.lower())

    def test_guard_canon_resolves_links_before_lowercasing(self):
        from ddalib.layout import canonical_key
        raw = self.tmp / "RawData"
        raw.mkdir()
        Orders = raw / "Orders.csv"
        Orders.write_text("id,amount\n1,10\n", encoding="utf-8")
        link = self.tmp / "LinkedRaw"
        try:
            os.symlink(raw, link, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        got = canon(str(link / "Orders.csv"), str(self.wd.root))
        self.assertEqual(got, canonical_key(raw / "Orders.csv"))

    def test_overlay_target_matches_through_mixed_case_symlink(self):
        from types import SimpleNamespace
        from ddalib import kernel_bootstrap
        from ddalib.layout import canonical_key
        raw = self.tmp / "RawData"
        raw.mkdir()
        Orders = raw / "Orders.csv"
        Orders.write_text("id,amount\n1,10\n", encoding="utf-8")
        link = self.tmp / "LinkedRaw"
        try:
            os.symlink(raw, link, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        snap = self.tmp / "SnapData" / "Orders.csv"
        snap.parent.mkdir(parents=True)
        snap.write_text("snap", encoding="utf-8")
        # Profile stores the resolved live path; the child resolves its spelled
        # target before lowering, so both keys agree across the link.
        overlay = {canonical_key(canonical_path(Orders)): canonical_path(snap)}
        ctx = SimpleNamespace(overlay=overlay)
        got = kernel_bootstrap.overlay_target(ctx, str(link / "Orders.csv"))
        self.assertEqual(got, canonical_path(snap))
        got_uri = kernel_bootstrap.overlay_target(ctx, "file://" + str(link / "Orders.csv"))
        self.assertEqual(got_uri, canonical_path(snap))

    def test_symlink_escape_still_refused(self):
        import hashlib
        outside = self.tmp / "Outside.csv"
        outside.write_text("secret", encoding="utf-8")
        derived = self.wd.root / "derived"
        derived.mkdir()
        try:
            os.symlink(outside, derived / "escape.csv")
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        res = stage8.run_eval_checks(
            self.wd, [{"case": "c1", "check": {"file": "derived/escape.csv", "sha256": digest}}])
        self.assertEqual(res[0]["status"], "fail")
        self.assertIn("resolves outside", res[0]["note"])


if __name__ == "__main__":
    unittest.main()
