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
        self.assertEqual(canon(str(src), str(self.wd.root)), str(src).replace("\\", "/").lower())


if __name__ == "__main__":
    unittest.main()
