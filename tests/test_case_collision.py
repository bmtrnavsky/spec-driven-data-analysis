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
        self.assertEqual(list((self.wd.root / "derived" / "snapshots").glob("sales@*")), [],
                         "profile wrote a snapshot folder before refusing the collision")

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

    def test_verify_refuses_cross_alias_case_collision(self):
        # Both aliases point at ONE shared folder, each declaring one spelling.
        # Their canonical keys collide across aliases; a profile created before
        # the refusal existed can still contain both entries.
        probe_dir = self.tmp / "case-probe"
        probe_dir.mkdir()
        probe_lower = probe_dir / "orders.csv"
        probe_upper = probe_dir / "Orders.csv"
        probe_lower.write_bytes(b"x")
        probe_upper.write_bytes(b"x")
        names = {p.name for p in probe_dir.iterdir() if p.name.lower() == "orders.csv"}
        if len(names) < 2 or not probe_upper.is_file() or probe_upper.samefile(probe_lower):
            self.skipTest("filesystem is case-insensitive; two names are one file")
        shared = self.tmp / "shared"
        shared.mkdir()
        lower = shared / "orders.csv"
        upper = shared / "Orders.csv"
        lower.write_bytes((self.raw / "orders.csv").read_bytes())
        cfg = self.wd.config_path.read_text(encoding="utf-8")
        old = f'paths: ["{self.raw.as_posix()}"]'
        self.assertIn(old, cfg)
        cfg = cfg.replace(old, f'paths: ["{lower.as_posix()}"]')
        cfg = cfg.replace("publish_channels:",
                          f'  returns:\n    paths: ["{upper.as_posix()}"]\npublish_channels:', 1)
        self.wd.config_path.write_text(cfg, encoding="utf-8")
        spec = self.wd.spec_path.read_text(encoding="utf-8")
        self.assertIn("## Metrics", spec)
        spec = spec.replace("## Metrics", "- `returns` — returns table\n\n## Metrics", 1)
        self.wd.spec_path.write_text(spec, encoding="utf-8", newline="\n")
        self.lock()
        prof = self.profile()
        self.register("v1", header={"population": "all", "model": "diff"})
        self.write_variant_script("v1")
        kernel.mark_locked(self.wd, "v1")
        upper.write_bytes(lower.read_bytes())
        names = {p.name for p in shared.iterdir() if p.name.lower() == "orders.csv"}
        if len(names) < 2 or not upper.is_file() or upper.samefile(lower):
            self.skipTest("filesystem is case-insensitive; two names are one file")
        prec2 = prof["aliases"].get("returns")
        self.assertIsNotNone(prec2, "second locked alias returns missing from profile")
        sdir2 = self.wd.root / prec2["snapshot_dir"]
        sdir2.mkdir(parents=True, exist_ok=True)
        entry = next(iter(prof["aliases"]["sales"]["files"].values()))
        shutil.copyfile(self.wd.root / prof["aliases"]["sales"]["snapshot_dir"] / entry["rel"],
                        sdir2 / "Orders.csv")
        pjson = self.wd.analysis / stage8.PROFILE_JSON
        doc = json.loads(pjson.read_text(encoding="utf-8"))
        files = doc["aliases"]["returns"].setdefault("files", {})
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
