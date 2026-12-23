"""Case-colliding source files: dda profile must refuse and name both files;
do_verify must refuse for an existing profile. POSIX case-sensitive only."""

from __future__ import annotations

import json
import shutil
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from tests.test_kernel import Base  # noqa: E402
from ddalib import kernel, stage8  # noqa: E402
from ddalib.layout import DdaError, canonical_path  # noqa: E402


class TestCaseCollidingSources(Base):
    def _make_case_pair(self):
        raw = self.raw
        lower = raw / "orders.csv"
        upper = raw / "Orders.csv"
        upper.write_bytes(lower.read_bytes())
        names = {p.name for p in raw.iterdir() if p.name.lower() == "orders.csv"}
        if len(names) < 2 or not upper.is_file() or upper.samefile(lower):
            self.skipTest("filesystem is case-insensitive; two names are one file")
        return lower, upper

    def test_profile_refuses_case_colliding_sources_and_names_both(self):
        self.lock()
        lower, upper = self._make_case_pair()
        with self.assertRaises(DdaError) as cm:
            self.profile()
        msg = str(cm.exception)
        self.assertIn(lower.name, msg)
        self.assertIn(upper.name, msg)
        self.assertIn("differ only by letter case", msg)
        self.assertFalse((self.wd.analysis / stage8.PROFILE_JSON).exists())

    def test_verify_refuses_existing_profile_with_case_colliding_sources(self):
        self.lock()
        prof = self.profile()
        self.register("v1", header={"population": "all", "model": "diff"})
        self.write_variant_script("v1")
        kernel.mark_locked(self.wd, "v1")
        upper = self.raw / "Orders.csv"
        lower = self.raw / "orders.csv"
        upper.write_bytes(lower.read_bytes())
        names = {p.name for p in self.raw.iterdir() if p.name.lower() == "orders.csv"}
        if len(names) < 2 or upper.samefile(lower):
            self.skipTest("filesystem is case-insensitive; two names are one file")
        # Inject the second source entry into the saved profile (as a profile
        # created under case-preserving keys before the refusal existed).
        prec = prof["aliases"]["sales"]
        entry = next(iter(prec["files"].values()))
        snap_dir = self.wd.root / prec["snapshot_dir"]
        shutil.copyfile(snap_dir / entry["rel"], snap_dir / "Orders.csv")
        pjson = self.wd.analysis / stage8.PROFILE_JSON
        doc = json.loads(pjson.read_text(encoding="utf-8"))
        files = doc["aliases"]["sales"]["files"]
        second = dict(entry)
        second["rel"] = "Orders.csv"
        second["live"] = canonical_path(str(upper))
        files[canonical_path(str(upper))] = second
        pjson.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        msg = str(cm.exception)
        self.assertIn("differ only by letter case", msg)
        self.assertIn("orders.csv", msg)
        self.assertIn("Orders.csv", msg)


if __name__ == "__main__":
    unittest.main()
