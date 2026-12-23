"""Defect E: do_verify must always clean its temp folder, including when a
replay crashes."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from tests.test_kernel import Base  # noqa: E402
from ddalib import kernel, stage8  # noqa: E402
from ddalib.layout import DdaError  # noqa: E402


class TestVerifyTempCleanup(Base):
    def setUp(self):
        super().setUp()
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1", header={"population": "all", "model": "diff"})
        self.write_variant_script("v1", body="raise RuntimeError('replay boom')\n")
        kernel.mark_locked(self.wd, "v1")

    def test_crash_during_verify_replay_cleans_temp_folder(self):
        seen = []
        real = tempfile.mkdtemp

        def recording(*a, **k):
            path = real(*a, **k)
            seen.append(Path(path))
            return path

        with patch.object(stage8.tempfile, "mkdtemp", side_effect=recording):
            with self.assertRaises(DdaError):
                stage8.do_verify(self.wd)
        self.assertTrue(seen, "do_verify never created its temp folder")
        self.assertFalse(seen[0].exists(),
                         f"do_verify left its temp folder behind after a crash: {seen[0]}")


if __name__ == "__main__":
    unittest.main()
