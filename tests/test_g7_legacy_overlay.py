"""G7 upgrade compatibility: replay overlays written by older builds still pass.

Older builds lowercased snapshot paths and stored a Windows drive root as `c:`.
G7 must compare replay maps exactly against the current form or that exact
legacy form; a replay against a different snapshot must still fail.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as N
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import chain, gates8, kernel, ledger, lineage, stage8  # noqa: E402
from ddalib.layout import Workdir, canonical_key, canonical_path  # noqa: E402
from tests.test_phase8 import P8Setup  # noqa: E402


def _legacy(path) -> str:
    """The pre-case-preserving spelling older builds recorded (lowercase, no trailing slash)."""
    return canonical_path(str(path)).lower().rstrip("/") or "/"


def _run_g7(workdir, profile, verify_record, runs):
    lock_components = N(aliases=["sales"], lock_hash="lock", spec_hash="spec")
    with patch.object(gates8, "_preamble", return_value=(({}, lock_components), None)), \
         patch.object(gates8, "gate_g5", return_value=(True, "", {})), \
         patch.object(gates8, "_goldfish_gate", return_value=(True, "review recorded", {})), \
         patch.object(stage8, "load_profile", return_value=profile), \
         patch.object(stage8, "load_verify", return_value=verify_record), \
         patch.object(stage8, "match_evals", return_value=[]), \
         patch.object(lineage, "lineage", return_value={"results_seen_before_profile": False}), \
         patch.multiple(kernel, locked_variant_id=lambda wd: "v1", frozen_hash=lambda *a: "body",
                        run_entries=lambda *a: runs):
        return gates8.gate_g7(workdir)


def _replay_record(run_id, overlay):
    return {"type": "run", "replay": True, "returncode": 0, "lock_hash": "lock",
            "body_hash": "body", "run_id": run_id, "snapshot_overlay": dict(overlay)}


def _verify_record():
    return {"lock_hash": "lock", "variant": "v1", "body_hash": "body",
            "status": "reproduced within tolerance", "tolerance_text": "exact",
            "evals_matched": 0, "replays": []}


class TestG7LegacyOverlay(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-G7Legacy-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), ignore_errors=True)

    @unittest.skipUnless(os.name == "nt", "Windows drive-root legacy keys only")
    def test_legacy_drive_root_records_pass_after_retry_and_history_is_kept(self):
        workdir = Workdir.at(self.tmp / "WorkDir")
        workdir.root.mkdir()
        drive = workdir.root.anchor
        folder = "derived/snapshots/sales@20261214T000000Z"
        live_key = canonical_key(os.path.join(drive, "orders.csv"))
        root_key = _legacy(drive)
        snap_root_legacy = _legacy(str(workdir.root / folder))
        profile = {"aliases": {"sales": {
            "kind": "snapshot", "snapshot_dir": folder,
            "files": {live_key: {"rel": "orders.csv"}},
            "roots": {root_key: snap_root_legacy}}}}
        old_overlay = {live_key: _legacy(str(workdir.root / folder / "orders.csv")),
                       root_key: snap_root_legacy}
        old_runs = [_replay_record("old1", old_overlay), _replay_record("old2", old_overlay)]
        old_runs_before = copy.deepcopy(old_runs)
        profile_before = copy.deepcopy(profile)
        verify_record = _verify_record()

        ok, message, _ = _run_g7(workdir, profile, verify_record, old_runs)
        self.assertTrue(ok, f"legacy drive-root replay records must pass G7: {message}")

        # Documented retry: `dda verify` builds the new overlay through this helper.
        retry_overlay = {}
        stage8._merge_snapshot_overlays(workdir, profile["aliases"]["sales"], retry_overlay, {})
        self.assertIn(canonical_key(root_key), retry_overlay)
        self.assertNotEqual(retry_overlay, old_overlay, "new form must differ from the legacy form")
        retry_runs = old_runs + [_replay_record("new1", retry_overlay),
                                 _replay_record("new2", retry_overlay)]
        ok, message, _ = _run_g7(workdir, profile, verify_record, retry_runs)
        self.assertTrue(ok, f"G7 must pass after the documented retry: {message}")
        # Historical lock/profile/replay records are preserved, not deleted or rewritten.
        self.assertEqual(retry_runs[:2], old_runs_before)
        self.assertEqual(profile, profile_before)

        wrong_overlay = dict(retry_overlay)
        wrong_overlay[canonical_key(root_key)] = snap_root_legacy + "-other"
        ok, message, _ = _run_g7(workdir, profile, verify_record,
                                 retry_runs + [_replay_record("wrong", wrong_overlay)])
        self.assertFalse(ok, "a replay against a truly different snapshot must fail")
        self.assertIn("overlay mismatch", message)

    @unittest.skipIf(os.name == "nt", "POSIX case-preserving paths; runs on macOS CI and Linux")
    def test_legacy_lowercase_records_pass_with_capital_paths(self):
        workdir = Workdir.at(self.tmp / "WorkDir")
        raw = workdir.root / "RawData"
        raw.mkdir(parents=True)
        (raw / "Orders.csv").write_text("id,amount\n1,10\n", encoding="utf-8")
        folder = "derived/snapshots/sales@20261214T000000Z"
        snap_dir = workdir.root / folder
        snap_dir.mkdir(parents=True)
        (snap_dir / "Orders.csv").write_text("id,amount\n1,10\n", encoding="utf-8")
        live_key = _legacy(str(raw / "Orders.csv"))
        root_key = _legacy(str(raw))
        old_overlay = {live_key: _legacy(str(snap_dir / "Orders.csv")),
                       root_key: _legacy(str(snap_dir))}
        self.assertIn("orders.csv", old_overlay[live_key])
        profile = {"aliases": {"sales": {
            "kind": "snapshot", "snapshot_dir": folder,
            "files": {live_key: {"rel": "Orders.csv"}},
            "roots": {root_key: old_overlay[root_key]}}}}
        old_runs = [_replay_record("old1", old_overlay), _replay_record("old2", old_overlay)]
        old_runs_before = copy.deepcopy(old_runs)
        profile_before = copy.deepcopy(profile)
        verify_record = _verify_record()

        ok, message, _ = _run_g7(workdir, profile, verify_record, old_runs)
        self.assertTrue(ok, f"legacy lowercase replay records must pass G7: {message}")

        retry_overlay = {}
        stage8._merge_snapshot_overlays(workdir, profile["aliases"]["sales"], retry_overlay, {})
        self.assertIn("Orders.csv", retry_overlay[live_key], "new form must keep the real case")
        self.assertNotEqual(retry_overlay, old_overlay)
        retry_runs = old_runs + [_replay_record("new1", retry_overlay),
                                 _replay_record("new2", retry_overlay)]
        ok, message, _ = _run_g7(workdir, profile, verify_record, retry_runs)
        self.assertTrue(ok, f"G7 must pass with old and new form replays: {message}")
        self.assertEqual(retry_runs[:2], old_runs_before)
        self.assertEqual(profile, profile_before)

        wrong_overlay = dict(retry_overlay)
        wrong_overlay[live_key] = _legacy(str(snap_dir / "other.csv"))
        ok, message, _ = _run_g7(workdir, profile, verify_record,
                                 retry_runs + [_replay_record("wrong", wrong_overlay)])
        self.assertFalse(ok, "a replay against a truly different snapshot must fail")
        self.assertIn("overlay mismatch", message)


class TestG7LegacyUpgradeRetry(P8Setup):
    @unittest.skipUnless(os.name == "nt", "Windows upgrade retry with a legacy drive-root key")
    def test_documented_retry_passes_and_preserves_lock_profile_and_replay_history(self):
        self.lock()
        rc, out = self.cli("profile")
        self.assertEqual(rc, 0, f"profile failed: {out}")
        pjson = self.wd.analysis / stage8.PROFILE_JSON
        profile_doc = json.loads(pjson.read_text(encoding="utf-8"))
        alias_profile = profile_doc["aliases"]["sales"]
        legacy_root = _legacy(self.wd.root.anchor)
        alias_profile["roots"] = {legacy_root: _legacy(
            next(iter(alias_profile["roots"].values())))}
        pjson.write_text(json.dumps(profile_doc, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8", newline="\n")
        self.register_and_run()

        # The pre-upgrade verify wrote the legacy overlay (raw profile keys, lowercase paths).
        def legacy_merge(workdir, alias_profile, overlay, overlay_sources):
            snapshot_dir = workdir.root / (alias_profile.get("snapshot_dir") or "")
            for live, file_record in (alias_profile.get("files") or {}).items():
                overlay[live] = _legacy(str(snapshot_dir / file_record["rel"]))
            for live_root, snap_root in (alias_profile.get("roots") or {}).items():
                overlay.setdefault(live_root, snap_root)

        with patch.object(stage8, "_merge_snapshot_overlays", legacy_merge):
            old_verify = stage8.do_verify(self.wd)
        self.assertEqual(old_verify["status"], "reproduced within tolerance")
        old_run_ids = {replay["run_id"] for replay in old_verify["replays"]}

        specs_tried = ledger.specs_tried(self.wd)
        old_replays = [record for record in chain.read_records(specs_tried)
                       if record.get("type") == "run" and record.get("replay")]
        self.assertEqual({record["run_id"] for record in old_replays}, old_run_ids)
        old_replays_before = copy.deepcopy(old_replays)
        lock_before = self.wd.lock_path.read_bytes()
        profile_before = pjson.read_bytes()

        rc, out = self.cli("verify")  # documented retry
        self.assertEqual(rc, 0, f"verify retry failed: {out}")
        all_replays = [record for record in chain.read_records(specs_tried)
                       if record.get("type") == "run" and record.get("replay")]
        self.assertEqual(len(all_replays), 4, "retry must append a new replay pair")
        self.assertEqual(all_replays[:2], old_replays_before,
                         "historical replay records must be preserved unchanged")
        self.assertEqual(self.wd.lock_path.read_bytes(), lock_before, "lock must not change")
        self.assertEqual(pjson.read_bytes(), profile_before, "profile must not be rewritten")

        reviews = self.wd.analysis / "reviews" / "self"
        reviews.mkdir(parents=True, exist_ok=True)
        for round_number in ("1", "2"):
            (reviews / f"post-result-round{round_number}.md").write_text(
                "# self re-read\n\nNo objection.\n", encoding="utf-8")
        rc, out = self.cli("gate", "G7")
        self.assertEqual(rc, 0, f"G7 failed after upgrade retry: {out}")


if __name__ == "__main__":
    unittest.main()
