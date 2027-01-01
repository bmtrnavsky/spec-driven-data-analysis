"""Characterization safety net for the four large functions slated for
single-commit splitting:

- `footer.check` (14 tests)
- `stage8.do_verify` (13 tests)
- `ledger.exposure` (13 tests)
- `kernel.do_run` (14 tests)

Every test pins the CURRENT observable behavior (return values/shapes, exact
DdaError messages, side-effect ordering and multiplicity, and edge cases)
without modifying production code.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from tests.test_kernel import Base  # noqa: E402
from ddalib import (  # noqa: E402
    binding,
    chain,
    footer,
    kernel,
    ledger,
    lineage,
    lockhash,
    lockstate,
    review,
    stage8,
)
from ddalib.layout import DdaError, Workdir, canonical_key, workdir_id  # noqa: E402


class _CharBase(Base):
    """Thin subclass of `tests.test_kernel.Base` enabling `DDA_TEST_MODE=1`
    (restored automatically by `Base.tearDown`) and small fixture helpers."""

    def setUp(self):
        super().setUp()
        os.environ["DDA_TEST_MODE"] = "1"

    def _add_wh_to_spec(self):
        """Add the live-only `wh` alias to `## Data sources` before locking."""
        text = self.wd.spec_path.read_text(encoding="utf-8")
        text = text.replace(
            "- `sales` — orders table",
            "- `sales` — orders table\n- `wh` — warehouse",
        )
        self.wd.spec_path.write_text(text, encoding="utf-8", newline="\n")

    def _set_tolerance(self, tol_body: str):
        """Append a `## Reproduction tolerance` section before locking."""
        text = self.wd.spec_path.read_text(encoding="utf-8")
        text += f"\n## Reproduction tolerance\n{tol_body}\n"
        self.wd.spec_path.write_text(text, encoding="utf-8", newline="\n")

    def _amend_spec_and_relock(self, reason: str = "amendment"):
        """Make a hash-changing edit to spec.md and re-lock with `--amend`."""
        text = self.wd.spec_path.read_text(encoding="utf-8")
        self.wd.spec_path.write_text(text + "\nAmended note.\n", encoding="utf-8", newline="\n")
        self.lock("--amend", reason)

    def _setup_locked_variant(self, vid: str = "v1", body: str | None = None,
                              header: dict | None = None) -> Path:
        """Lawful order to reach `stage8.do_verify`:
        lock -> profile -> register -> write_variant_script -> mark_locked."""
        self.lock()
        self.profile()
        self.register(vid, header=header or {"population": "all", "model": "diff"})
        script = self.write_variant_script(vid, body=body)
        kernel.mark_locked(self.wd, vid)
        return script

    def _replace_field(self, text: str, field_name: str, new_value: str) -> str:
        """Replace a `- **Field:** ...` line in a skeleton footer."""
        pattern = re.compile(rf"^(- \*\*{re.escape(field_name)}:\*\* ).*$", re.IGNORECASE | re.MULTILINE)
        out, n = pattern.subn(lambda m: m.group(1) + new_value, text)
        self.assertEqual(n, 1, f"field {field_name!r} not found in footer")
        return out

    def _write_goldfish_call(self, filename: str, req_id: str, seq: int = 1,
                             stage: str = "teardown", round_id: str = "1"):
        gdir = self.wd.analysis / "reviews" / "goldfish"
        gdir.mkdir(parents=True, exist_ok=True)
        rec = {
            "format": review.FORMAT_CALL,
            "stage": stage,
            "round": round_id,
            "seq": seq,
            "call_seq": seq,
            "provider_request_id": req_id,
            "model": "test-model",
        }
        (gdir / filename).write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")

    def _write_eval_case(self, case_id: str, trigger: str = "alias:sales",
                         check_file: str | None = None, check_sha256: str | None = None):
        cdir = self.wd.root / "evals" / "corrections" / case_id
        cdir.mkdir(parents=True, exist_ok=True)
        body = f"# Case {case_id}\n\nTrigger keys: {trigger}\n"
        if check_file and check_sha256:
            body += f"\n## Deterministic check\nfile: {check_file}\nsha256: {check_sha256}\n"
        (cdir / "case.md").write_text(body, encoding="utf-8", newline="\n")

    def _write_synthetic_kernel_record(self, rec: dict, run_id: str = "deadbeef0001",
                                       variant: str = "v1") -> Path:
        kdir = self.wd.analysis / "runs" / "kernels"
        kdir.mkdir(parents=True, exist_ok=True)
        rec_path = kdir / f"{run_id}.json"
        rec_path.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8", newline="\n")
        khash = hashlib.sha256(rec_path.read_bytes()).hexdigest()
        lock_rec = lockstate.read_lock(self.wd)
        chain.append(ledger.specs_tried(self.wd), {
            "type": "run",
            "variant": variant,
            "run_id": run_id,
            "lock_hash": lock_rec["lock_hash"] if lock_rec else None,
            "kernel": f"runs/kernels/{run_id}.json",
            "kernel_hash": khash,
            "returncode": rec.get("returncode", 0),
        })
        return rec_path

    def _spy_mkdtemp(self, target_module):
        """Return (seen_paths_list, side_effect_fn) for patching mkdtemp."""
        seen: list[Path] = []
        real = tempfile.mkdtemp

        def recording(*args, **kwargs):
            p = Path(real(*args, **kwargs))
            seen.append(p)
            return str(p)

        return seen, recording

    def _other_workdir(self, name: str, data_roots_yaml: str | None = None,
                       register_session: str | None = "other-s") -> Workdir:
        """Create and optionally register a sibling workdir sharing DDA_HOME.
        Config is written BEFORE `binding.start` so registered `roots` match."""
        other = Workdir.at(self.tmp / name)
        self.cli("init", str(other.root))
        subprocess.run(["git", "init", "-q", str(other.root)], check=True)
        if data_roots_yaml is not None:
            other.config_path.write_text(data_roots_yaml, encoding="utf-8", newline="\n")
        else:
            other.config_path.write_text(
                "version: 1\ndefault_tier: EXPLORE\ndata_roots: {}\n",
                encoding="utf-8", newline="\n")
        if register_session is not None:
            binding.start(other, register_session)
        return other


class TestFooterCheckCharacterization(_CharBase):
    """14 characterization tests pinning `footer.check`."""

    def test_no_lock_short_circuits_without_inspecting_report(self):
        expected = ["no lock: lock the spec (`dda lock`) before writing a report"]
        self.assertEqual(footer.check(self.wd, ""), expected)
        self.assertEqual(footer.check(self.wd, "random garbage without heading"), expected)
        self.assertFalse((self.wd.analysis / "verify.json").exists())

    def test_invalid_lock_combines_with_missing_footer_or_valid_skeleton(self):
        self.lock()
        valid_skel = footer.skeleton(self.wd)
        self.wd.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8") + "\nExtra line.\n",
            encoding="utf-8", newline="\n")
        lock_state, lock_detail, _ = lockstate.quick_status(self.wd)
        self.assertEqual(lock_state, "spec-changed")
        expected_lock_msg = f"lock is not valid ({lock_state}: {lock_detail}); re-lock before reporting"
        expected_missing = "missing provenance footer (an H2 '## Provenance' section; see `dda footer`)"
        self.assertEqual(footer.check(self.wd, "no footer here"), [expected_lock_msg, expected_missing])
        self.assertEqual(footer.check(self.wd, valid_skel), [expected_lock_msg])

    def test_missing_fields_exact_order_full_vs_short(self):
        self.lock()
        with patch.object(footer, "_plan_recorded", return_value=False):
            full_probs = footer.check(self.wd, "## Provenance\n", short=False)
        self.assertEqual(full_probs, [f"footer field missing: {f}" for f in footer.FULL_FIELDS])
        self.assertNotIn("footer field missing: chain status", full_probs)
        self.assertNotIn("footer field missing: deviations", full_probs)
        short_probs = footer.check(self.wd, "## Provenance\n", short=True)
        self.assertEqual(short_probs, [f"footer field missing: {f}" for f in footer.SHORT_FIELDS])

    def test_plan_recorded_requires_deviations_only_in_full_mode(self):
        self.lock()
        skel = footer.skeleton(self.wd)
        skel_no_dev = "\n".join(
            ln for ln in skel.splitlines() if not ln.startswith("- **Deviations:**")
        ) + "\n"
        short_skel = footer.skeleton(self.wd, short=True)
        with patch.object(footer, "_plan_recorded", return_value=True):
            self.assertEqual(footer.check(self.wd, skel_no_dev, short=False),
                             ["footer field missing: deviations"])
            self.assertEqual(footer.check(self.wd, short_skel, short=True), [])

    def test_placeholder_empty_stripping_and_double_reporting(self):
        self.lock()
        skel = footer.skeleton(self.wd)
        for token in ("", "-", "—", "?", "TBD", "todo", "n/a?", "XXX", "`tbd`."):
            rep = self._replace_field(skel, "Caveats", token)
            probs = footer.check(self.wd, rep)
            self.assertEqual(probs, ["footer field empty: caveats"], f"token={token!r}")
        rep_angle = self._replace_field(skel, "Caveats", "<fill>")
        self.assertEqual(
            footer.check(self.wd, rep_angle),
            [
                "footer field empty: caveats",
                "footer field caveats keeps a <placeholder>: <fill>",
            ],
        )
        rep_notes = skel + "- **Notes:** foo <bar> K reported\n"
        self.assertEqual(
            footer.check(self.wd, rep_notes),
            [
                "footer field notes keeps a <placeholder>: foo <bar> K reported",
                "footer field notes keeps the hardcoded 'K reported' placeholder",
            ],
        )
        rep_lower = skel + "- **Notes:** k reported\n"
        self.assertEqual(footer.check(self.wd, rep_lower), [])

    def test_lock_hash_prefix_bounds_and_spec_version_word_boundary(self):
        self.lock()
        rec = lockstate.read_lock(self.wd)
        full_hash = rec["lock_hash"]
        skel = footer.skeleton(self.wd)
        self.assertEqual(footer.check(self.wd, self._replace_field(skel, "Lock hash", full_hash[:8])), [])
        self.assertEqual(footer.check(self.wd, self._replace_field(skel, "Lock hash", full_hash[:64])), [])
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Lock hash", full_hash[:7])),
            [f"footer lock hash wrong (expected {full_hash[:12]})"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Lock hash", f"00000000 {full_hash}")),
            [f"footer lock hash wrong (expected {full_hash[:12]})"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Spec version", "v10")),
            ["footer spec version wrong (expected v1)"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Spec version", "release v1 (locked)")),
            [],
        )

    def test_lock_label_longest_match_and_tier_ignored_in_short(self):
        self.lock()
        chain.append(ledger.ledger_path(self.wd), {
            "type": "relabel", "version": 1, "label": "post-data (unbound access)"
        })
        skel = footer.skeleton(self.wd)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Lock label", "post-data")),
            ["footer lock label wrong (expected 'post-data (unbound access)')"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Lock label", "post-data (unbound access)")),
            [],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Tier", "DECIDE")),
            ["footer tier wrong (expected EXPLORE)"],
        )
        short_skel = footer.skeleton(self.wd, short=True) + "- **Tier:** DECIDE\n"
        self.assertEqual(footer.check(self.wd, short_skel, short=True), [])

    def test_amendments_variants_and_deviations_numeric_parsing(self):
        self.lock()
        chain.append(ledger.runs_log(self.wd), {
            "type": "done", "kind": "data", "session": "s1",
            "tool": "read", "aliases": ["sales"],
        })
        self._amend_spec_and_relock("post")
        self.register("v1")
        skel = footer.skeleton(self.wd)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Amendments", "1")),
            ["footer amendments wrong (expected 1 total, 1 post-data)"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Amendments", "1 (0 post-data)")),
            ["footer amendments wrong (expected 1 total, 1 post-data)"],
        )
        # 2 spec versions + 1 variant = 3 tried
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Variants", "2 tried, NONE MARKED")),
            ["footer variants wrong (expected 3 tried, incl. spec versions)"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Variants", "3 tried, NONE MARKED")),
            [],
        )
        kernel.mark_locked(self.wd, "v1")
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Variants", "3 tried, none marked")),
            ["footer variants omits the marked locked variant (expected 'v1')"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Variants", "3 tried, locked v1")),
            [],
        )
        skel_locked = footer.skeleton(self.wd)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel_locked, "Deviations", "2 logged")),
            ["footer deviations wrong (expected 0 logged)"],
        )

    def test_hook_faults_and_chain_status_mismatch(self):
        self.lock()
        # No faults yet: any non-placeholder value passes.
        skel_clean = footer.skeleton(self.wd)
        self.assertEqual(footer.check(self.wd, self._replace_field(skel_clean, "Hook faults", "clean")), [])
        # Dangling `seen` with NO session (empty/omitted) so hook_faults count is exactly 1.
        chain.append(ledger.runs_log(self.wd), {
            "type": "seen", "call": "c-dangling", "tool": "read", "aliases": ["sales"],
        })
        skel = footer.skeleton(self.wd)
        fault_probs = footer.check(self.wd, self._replace_field(skel, "Hook faults", "none"))
        self.assertEqual(len(fault_probs), 1)
        self.assertTrue(fault_probs[0].startswith("footer hook faults says none but 1 fault(s) are recorded:"), fault_probs)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Hook faults", "99 recorded")),
            ["footer hook faults wrong (expected 1 recorded)"],
        )
        # Create unmerged spill file AFTER skeleton() (which otherwise merges spills).
        spill_dir = self.wd.analysis / "runs.log.spill"
        spill_dir.mkdir(parents=True, exist_ok=True)
        (spill_dir / "1-1.json").write_text(json.dumps({"type": "seen"}) + "\n", encoding="utf-8")
        chain_probs = footer.check(self.wd, self._replace_field(skel, "Chain status", "verified"))
        self.assertEqual(len(chain_probs), 1)
        self.assertTrue(chain_probs[0].startswith("footer chain status says verified but 1 problem(s) are recorded:"), chain_probs)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Chain status", "1 problem")),
            [],
        )

    def test_definitions_pin_set_and_short_sources_word_boundary(self):
        self.lock()
        skel = footer.skeleton(self.wd)
        dup_pin = f"{self.pin}, {self.pin}"
        self.assertEqual(footer.check(self.wd, self._replace_field(skel, "Definitions", dup_pin)), [])
        wrong_pin = "conversion@1#000000000000"
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel, "Definitions", wrong_pin)),
            [f"footer definition pins wrong (expected {self.pin})"],
        )
        short_skel = footer.skeleton(self.wd, short=True)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(short_skel, "Sources", "mysales"), short=True),
            ["footer sources wrong (expected sales)"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(short_skel, "Sources", "sales"), short=True),
            [],
        )
        full_with_wrong_sources = skel + "- **Sources:** mysales\n"
        self.assertEqual(footer.check(self.wd, full_with_wrong_sources, short=False), [])

    def test_review_goldfish_four_id_cap_and_self_review_fallback(self):
        self.lock()
        for i in range(1, 6):
            self._write_goldfish_call(f"teardown-r1-00{i}.json", f"req-{i}", seq=i)
        skel = footer.skeleton(self.wd)
        probs = footer.check(self.wd, self._replace_field(skel, "Review", "reviewed"))
        self.assertEqual(
            probs,
            [
                "footer review omits recorded goldfish request id(s) "
                "req-1, req-2, req-3, req-4 (5 call(s) in reviews/goldfish/): "
                "name every round's request id and model (§5.0 Recording)"
            ],
        )
        # Remove goldfish calls; check self-review fallback (even an empty file counts in footer.check).
        shutil.rmtree(self.wd.analysis / "reviews" / "goldfish")
        self_dir = self.wd.analysis / "reviews" / "self"
        self_dir.mkdir(parents=True, exist_ok=True)
        (self_dir / "teardown-round1.md").write_text("", encoding="utf-8")
        skel2 = footer.skeleton(self.wd)
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel2, "Review", "reviewed")),
            ["footer review omits recorded self re-reads (reviews/self/): say who reviewed (§5.0)"],
        )
        self.assertEqual(
            footer.check(self.wd, self._replace_field(skel2, "Review", "self re-read")),
            [],
        )

    def test_phase8_profile_data_snapshot_vs_live_only_and_stale_ignored(self):
        self._add_wh_to_spec()
        self.lock()
        prof = self.profile()
        sales_comb = prof["aliases"]["sales"]["combined"][:12]
        skel = footer.skeleton(self.wd)
        # Non-empty Data field naming `wh` but omitting `sales` and its snapshot hash.
        probs = footer.check(self.wd, self._replace_field(skel, "Data", "wh only"))
        self.assertEqual(
            probs,
            [
                "footer data omits profiled source 'sales'",
                f"footer data omits snapshot hash for 'sales' (expected {sales_comb})",
            ],
        )
        # Naming `sales` + hash but omitting `wh` only flags missing alias name (no hash).
        probs_wh = footer.check(self.wd, self._replace_field(skel, "Data", f"sales {sales_comb}"))
        self.assertEqual(probs_wh, ["footer data omits profiled source 'wh'"])
        # Stale profile lock_hash disables data recompute.
        prof["lock_hash"] = "0" * 64
        (self.wd.analysis / stage8.PROFILE_JSON).write_text(
            json.dumps(prof, indent=2) + "\n", encoding="utf-8", newline="\n")
        self.assertEqual(footer.check(self.wd, self._replace_field(skel, "Data", "anything")), [])

    def test_phase8_verify_reproduce_kernel_env_and_correction_evals(self):
        self.lock()
        lock_hash = lockstate.read_lock(self.wd)["lock_hash"]
        verify_rec = {
            "lock_hash": lock_hash,
            "variant": "v1",
            "status": "reproduced within tolerance",
            "replays": [{"env_hash": "abcdef0123456789"}],
            "evals_matched": 1,
            "evals_passed": 1,
        }
        vpath = self.wd.analysis / stage8.VERIFY_JSON
        vpath.write_text(json.dumps(verify_rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        self._write_eval_case("001", trigger="alias:sales")
        skel = footer.skeleton(self.wd)
        rep = self._replace_field(skel, "Kernel", "plain kernel")
        rep = self._replace_field(rep, "Reproduce", "manual run")
        rep = self._replace_field(rep, "Correction evals", "none")
        self.assertEqual(
            footer.check(self.wd, rep),
            [
                "footer kernel omits the replay environment hash (expected one of abcdef012345)",
                "footer reproduce omits the locked variant 'v1'",
                "footer reproduce omits the `dda verify` replay command",
                "footer correction evals wrong (expected 1 matched)",
            ],
        )
        # Changing verify status disables only the 3 verify-gated checks;
        # correction evals is gated on n_eval_cases unconditionally and still fires.
        verify_rec["status"] = "mismatch: stdout differs"
        vpath.write_text(json.dumps(verify_rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        self.assertEqual(
            footer.check(self.wd, rep),
            ["footer correction evals wrong (expected 1 matched)"],
        )

    def test_kernel_problems_untrusted_bool_seed_and_deterministic_order(self):
        self.lock()
        lock_hash = lockstate.read_lock(self.wd)["lock_hash"]
        # (a) status_trusted=False expects detect-only (kernel status untrusted) and skips wrapper checks.
        krec = {
            "run_id": "deadbeef0001",
            "environment_hash": "1234567890abcdef",
            "seed": True,  # bool: must be ignored
            "audit_hook": "installed",
            "status_trusted": False,
            "wrappers": {"duckdb": "missing"},
            "network_policy": "detect-only (kernel status untrusted)",
            "returncode": 0,
        }
        self._write_synthetic_kernel_record(krec, run_id="deadbeef0001")
        skel = footer.skeleton(self.wd)
        probs = footer.check(
            self.wd,
            self._replace_field(skel, "Kernel", "audit+wrapper-enforced env 1234567890ab audit hook installed"),
        )
        self.assertEqual(
            probs,
            ["footer kernel network policy wrong (expected detect-only (kernel status untrusted))"],
        )
        # (b) seed=0 IS checked.
        krec0 = dict(krec, seed=0, run_id="deadbeef0002")
        self._write_synthetic_kernel_record(krec0, run_id="deadbeef0002")
        probs0 = footer.check(
            self.wd,
            self._replace_field(skel, "Kernel", "detect-only (kernel status untrusted) 1234567890ab installed"),
        )
        self.assertEqual(probs0, ["footer kernel omits the seed (expected seed 0)"])

        # (c) Multi-defect ordering across all active checks under a valid lock.
        self.profile()
        verify_rec = {
            "lock_hash": lock_hash,
            "variant": "v1",
            "status": "reproduced within tolerance",
            "replays": [{"env_hash": "abcdef0123456789"}],
        }
        (self.wd.analysis / stage8.VERIFY_JSON).write_text(
            json.dumps(verify_rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        self._write_eval_case("001", trigger="alias:sales")
        chain.append(ledger.runs_log(self.wd), {"type": "seen", "call": "c-ord", "aliases": ["sales"]})
        self._write_goldfish_call("teardown-r1-001.json", "req-ord", seq=1)

        bad_skel = footer.skeleton(self.wd)
        # Create spill AFTER skeleton() so skeleton() doesn't merge it before check().
        spill_dir = self.wd.analysis / "runs.log.spill"
        spill_dir.mkdir(parents=True, exist_ok=True)
        (spill_dir / "1-1.json").write_text(json.dumps({"type": "seen"}) + "\n", encoding="utf-8")
        bad_skel = self._replace_field(bad_skel, "Caveats", "<todo>")
        bad_skel = self._replace_field(bad_skel, "Lock hash", "000000000000")
        bad_skel = self._replace_field(bad_skel, "Spec version", "v99")
        bad_skel = self._replace_field(bad_skel, "Lock label", "post-data")
        bad_skel = self._replace_field(bad_skel, "Tier", "PUBLISH")
        bad_skel = self._replace_field(bad_skel, "Amendments", "9 (9 post-data)")
        bad_skel = self._replace_field(bad_skel, "Variants", "99 tried, none marked")
        bad_skel = self._replace_field(bad_skel, "Hook faults", "none")
        bad_skel = self._replace_field(bad_skel, "Chain status", "verified")
        bad_skel = self._replace_field(bad_skel, "Deviations", "9 logged")
        bad_skel = self._replace_field(bad_skel, "Definitions", "conversion@1#000000000000")
        bad_skel = self._replace_field(bad_skel, "Review", "none")
        bad_skel = self._replace_field(bad_skel, "Data", "nothing")
        bad_skel = self._replace_field(bad_skel, "Kernel", "plain")
        bad_skel = self._replace_field(bad_skel, "Reproduce", "manual")
        bad_skel = self._replace_field(bad_skel, "Correction evals", "none")

        ordered = footer.check(self.wd, bad_skel)
        prefixes = [
            "footer field empty: caveats",
            "footer field caveats keeps a <placeholder>",
            "footer lock hash wrong",
            "footer spec version wrong",
            "footer lock label wrong",
            "footer tier wrong",
            "footer amendments wrong",
            "footer variants wrong",
            "footer hook faults says none",
            "footer chain status says verified",
            "footer deviations wrong",
            "footer definition pins wrong",
            "footer review omits recorded goldfish",
            "footer data omits profiled source",
            "footer kernel omits the replay environment hash",
            "footer kernel network policy wrong",
            "footer reproduce omits the locked variant",
            "footer correction evals wrong",
        ]
        positions = []
        for pref in prefixes:
            idx = next((i for i, m in enumerate(ordered) if m.startswith(pref)), None)
            self.assertIsNotNone(idx, f"missing prefix {pref!r} in {ordered}")
            positions.append(idx)
        self.assertEqual(positions, sorted(positions), f"out of order: {ordered}")


class TestStage8DoVerifyCharacterization(_CharBase):
    """13 characterization tests pinning `stage8.do_verify`."""

    def _mock_do_run_factory(self, handler):
        """Wrap a handler `(call_idx, kwargs) -> (stdout_bytes, run_dict)` so
        every mocked `kernel.do_run` creates `capture_dir` and writes `stdout.txt`."""
        calls: list[dict] = []

        def fake(wd, vid, script, args, **kw):
            idx = len(calls)
            calls.append({"wd": wd, "vid": vid, "script": script, "args": args, **kw})
            cap = kw.get("capture_dir")
            stdout_bytes, rec = handler(idx, kw)
            if cap is not None:
                cap_path = Path(cap)
                cap_path.mkdir(parents=True, exist_ok=True)
                (cap_path / "stdout.txt").write_bytes(stdout_bytes)
            return rec

        return calls, fake

    def test_preflight_order_and_exact_errors_before_profile(self):
        # 1. Uninitialized workdir
        uninit = Workdir.at(self.tmp / "uninit")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(uninit)
        self.assertIn("is not a dda workdir", str(cm.exception).lower())

        # 2. Unlocked workdir
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            "lock is not valid (none: no lock yet); lock the spec first (§3.1)",
        )

        # 3. Locked without locked variant
        self.lock()
        before_events = len(lineage.events(self.wd))
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            "no locked variant: mark the reported variant first (`dda variant --locked <id>`, §4.3)",
        )

        # 4. Locked variant missing script
        self.register("v1")
        kernel.mark_locked(self.wd, "v1")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            "locked variant script is missing (variants/v1.py|.sql); "
            "the saved script must exist to replay (§4.3)",
        )

        # 5. Locked variant tampered after explicit freeze record
        script = self.write_variant_script("v1", body="print('orig')\n")
        old_hash = hashlib.sha256(script.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
        chain.append(ledger.specs_tried(self.wd), {
            "type": "freeze", "variant": "v1", "frozen_hash": old_hash,
        })
        script.write_text("print('tampered')\n", encoding="utf-8", newline="\n")
        new_hash = hashlib.sha256(script.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            f"locked variant 'v1' changed since its freeze ({old_hash[:12]} vs {new_hash[:12]}); "
            "a changed script is a new variant id (§4.3)",
        )

        # 6. Missing profile (restore matching script first)
        self.write_variant_script("v1", body="print('orig')\n")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            "no profile yet: run `dda profile` first (snapshots before results, §10.3)",
        )

        self.assertFalse((self.wd.analysis / stage8.VERIFY_JSON).exists())
        self.assertFalse((self.wd.analysis / stage8.VERIFY_MD).exists())
        self.assertEqual(len(lineage.events(self.wd)), before_events)

    def test_stale_profile_and_bad_tolerance_raise_without_writing_verify(self):
        # (a) Stale profile needs a hash-changing amendment.
        self._setup_locked_variant("v1")
        self._amend_spec_and_relock("hash-change")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            "the profile predates the current lock (spec changed or amended): "
            "re-run `dda profile` before `dda verify` (G5)",
        )
        self.assertFalse((self.wd.analysis / stage8.VERIFY_JSON).exists())

        # (b) Bad tolerance written BEFORE lock (in a fresh workdir).
        other = self._other_workdir("wd-tol", register_session=None)
        (other.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions.\n",
            encoding="utf-8", newline="\n")
        pin_h = lockhash.load_definition(other, "conversion").pin.split("#")[1]
        other.config_path.write_text(
            self.wd.config_path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        other.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8").replace(
                self.pin.split("#")[1], pin_h
            ) + "\n## Reproduction tolerance\nroughly\n",
            encoding="utf-8", newline="\n")
        rc, _, err = self.cli("lock", str(other.root))
        self.assertEqual(rc, 0, err)
        stage8.do_profile(other)
        kernel.register_variant(other, "v1", why="w", label=None, header={"population": "all", "model": "diff"})
        (other.analysis / "variants" / "v1.py").write_text("print('ok')\n", encoding="utf-8", newline="\n")
        kernel.mark_locked(other, "v1")
        with self.assertRaises(stage8.ToleranceError) as cm:
            stage8.do_verify(other)
        self.assertIsInstance(cm.exception, DdaError)
        self.assertIsInstance(cm.exception, ValueError)
        self.assertEqual(
            str(cm.exception),
            "bad Reproduction tolerance 'roughly': want `exact`, `relative <eps>`, "
            "or `absolute <eps>` (one per-output line `path: <kind> <eps>` also allowed)",
        )
        self.assertFalse((other.analysis / stage8.VERIFY_JSON).exists())

    def test_snapshot_integrity_missing_alias_missing_copy_and_tampered_copy(self):
        self._setup_locked_variant("v1")
        ppath = self.wd.analysis / stage8.PROFILE_JSON
        orig_prof = json.loads(ppath.read_text(encoding="utf-8"))

        # (a) Missing alias in profile
        bad_prof = json.loads(json.dumps(orig_prof))
        bad_prof["aliases"].pop("sales")
        ppath.write_text(json.dumps(bad_prof, indent=2) + "\n", encoding="utf-8", newline="\n")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(str(cm.exception), "profile has no entry for locked alias 'sales': re-run `dda profile`")

        # Restore profile; (b) missing snapshot copy
        ppath.write_text(json.dumps(orig_prof, indent=2) + "\n", encoding="utf-8", newline="\n")
        snap_dir = self.wd.root / orig_prof["aliases"]["sales"]["snapshot_dir"]
        snap_orders = snap_dir / "orders.csv"
        saved_bytes = snap_orders.read_bytes()
        snap_orders.unlink()
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            f"snapshot copy is missing: {orig_prof['aliases']['sales']['snapshot_dir']}/orders.csv "
            "(re-run `dda profile`, §10.3)",
        )

        # (c) Tampered snapshot copy
        snap_orders.write_bytes(saved_bytes + b"tamper\n")
        with self.assertRaises(DdaError) as cm:
            stage8.do_verify(self.wd)
        self.assertEqual(
            str(cm.exception),
            f"snapshot copy changed since profile: {orig_prof['aliases']['sales']['snapshot_dir']}/orders.csv "
            "(raw data is immutable; investigate before re-profiling, §3.2 case 8)",
        )

    def test_reference_run_seed_selection_and_replay2_inherits_replay1_seed(self):
        script = self._setup_locked_variant("v1")
        body_hash = hashlib.sha256(script.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
        lock_hash = lockstate.read_lock(self.wd)["lock_hash"]

        # (a) No prior matching run -> r1 gets seed=None, r2 inherits r1's returned seed 4242.
        calls, fake = self._mock_do_run_factory(
            lambda idx, kw: (b"ok\n", {"run_id": f"r{idx+1:011d}", "seed": 4242, "returncode": 0})
        )
        with patch.object(kernel, "do_run", side_effect=fake):
            stage8.do_verify(self.wd)
        self.assertIsNone(calls[0]["seed"])
        self.assertEqual(calls[1]["seed"], 4242)
        self.assertEqual(calls[0]["session"], "")
        self.assertEqual(calls[1]["session"], "")
        self.assertIsInstance(calls[0]["overlay"], dict)
        self.assertNotEqual(calls[0]["capture_dir"], calls[1]["capture_dir"])

        # (b) Multiple prior runs -> latest matching rc==0 run wins (seed 99).
        st = ledger.specs_tried(self.wd)
        chain.append(st, {"type": "run", "variant": "v1", "lock_hash": lock_hash,
                          "body_hash": body_hash, "returncode": 0, "seed": 11})
        chain.append(st, {"type": "run", "variant": "v1", "lock_hash": lock_hash,
                          "body_hash": body_hash, "returncode": 0, "seed": 99})
        chain.append(st, {"type": "run", "variant": "v1", "lock_hash": lock_hash,
                          "body_hash": body_hash, "returncode": 1, "seed": 77})
        chain.append(st, {"type": "run", "variant": "v1", "lock_hash": lock_hash,
                          "body_hash": "0" * 64, "returncode": 0, "seed": 88})
        calls2, fake2 = self._mock_do_run_factory(
            lambda idx, kw: (b"ok\n", {"run_id": f"s{idx+1:011d}", "seed": kw["seed"], "returncode": 0})
        )
        with patch.object(kernel, "do_run", side_effect=fake2):
            stage8.do_verify(self.wd)
        self.assertEqual(calls2[0]["seed"], 99)
        self.assertEqual(calls2[1]["seed"], 99)

    def test_replay1_crash_writes_error_verify_artifacts_no_lineage(self):
        self._setup_locked_variant("v1")
        before_verify = [e for e in lineage.events(self.wd) if e.get("type") == "verify"]
        seen, recording = self._spy_mkdtemp(stage8)
        with patch.object(stage8.tempfile, "mkdtemp", side_effect=recording), \
             patch.object(kernel, "do_run", side_effect=DdaError("boom-r1")):
            with self.assertRaises(DdaError) as cm:
                stage8.do_verify(self.wd)
        self.assertEqual(str(cm.exception), "boom-r1")
        self.assertTrue(seen and not seen[0].exists())
        vjson = self.wd.analysis / stage8.VERIFY_JSON
        vmd = self.wd.analysis / stage8.VERIFY_MD
        self.assertTrue(vjson.is_file())
        self.assertTrue(vmd.is_file())
        rec = json.loads(vjson.read_text(encoding="utf-8"))
        self.assertEqual(set(rec.keys()), {
            "lock_hash", "variant", "body_hash", "tolerance_text", "aliases",
            "replays", "agreement", "status", "evals_matched", "evals_passed",
            "evals", "live_only_note",
        })
        self.assertEqual(rec["status"], "error: replay crashed: boom-r1")
        self.assertEqual(rec["replays"], [])
        self.assertIsNone(rec["agreement"])
        self.assertEqual(rec["evals_matched"], 0)
        self.assertEqual(rec["evals_passed"], 0)
        self.assertEqual(rec["evals"], [])
        self.assertIsNone(rec["live_only_note"])
        after_verify = [e for e in lineage.events(self.wd) if e.get("type") == "verify"]
        self.assertEqual(after_verify, before_verify)

    def test_replay2_crash_propagates_without_writing_verify_and_cleans_tmp(self):
        # shortcut: replay-2 crash writes no verify.json/verify.md (known asymmetry);
        # do not pin as intended, fix deliberately later
        self._setup_locked_variant("v1")
        before_verify = [e for e in lineage.events(self.wd) if e.get("type") == "verify"]
        seen, recording = self._spy_mkdtemp(stage8)

        def fake(wd, vid, script, args, **kw):
            if "r1" in str(kw.get("capture_dir")):
                cap = Path(kw["capture_dir"])
                cap.mkdir(parents=True, exist_ok=True)
                (cap / "stdout.txt").write_bytes(b"ok\n")
                return {"run_id": "r00000000001", "seed": 1, "returncode": 0}
            raise DdaError("boom-r2")

        with patch.object(stage8.tempfile, "mkdtemp", side_effect=recording), \
             patch.object(kernel, "do_run", side_effect=fake):
            with self.assertRaises(DdaError) as cm:
                stage8.do_verify(self.wd)
        self.assertEqual(str(cm.exception), "boom-r2")
        self.assertTrue(seen and not seen[0].exists())
        after_verify = [e for e in lineage.events(self.wd) if e.get("type") == "verify"]
        self.assertEqual(after_verify, before_verify)

    def test_stdout_relative_and_per_path_tolerance_vs_strict_file_bytes(self):
        self._set_tolerance("exact\nstdout: relative 1e-2")
        self._setup_locked_variant("v1")

        def handler_ok(idx, kw):
            out = self.wd.root / "outputs" / "a.csv"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text("x=1.0\n", encoding="utf-8", newline="\n")
            stdout = b"val=1.000\n" if idx == 0 else b"val=1.005\n"
            return stdout, {"run_id": f"a{idx:011d}", "seed": 1, "returncode": 0}

        _, fake_ok = self._mock_do_run_factory(handler_ok)
        with patch.object(kernel, "do_run", side_effect=fake_ok):
            rec = stage8.do_verify(self.wd)
        self.assertEqual(rec["status"], "reproduced within tolerance")
        self.assertEqual(rec["stdout_note"], "1 numbers within relative 0.01")
        self.assertEqual(
            rec["agreement"],
            "stdout: 1 numbers within relative 0.01; outputs/a.csv: byte-identical",
        )

        def handler_diff(idx, kw):
            out = self.wd.root / "outputs" / "a.csv"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text("x=1.000\n" if idx == 0 else "x=1.001\n", encoding="utf-8", newline="\n")
            stdout = b"val=1.000\n" if idx == 0 else b"val=1.005\n"
            return stdout, {"run_id": f"b{idx:011d}", "seed": 1, "returncode": 0}

        _, fake_diff = self._mock_do_run_factory(handler_diff)
        with patch.object(kernel, "do_run", side_effect=fake_diff):
            rec2 = stage8.do_verify(self.wd)
        self.assertIn("outputs/a.csv: bytes differ between replays", rec2["mismatches"])
        self.assertEqual(rec2["status"], "mismatch: outputs/a.csv: bytes differ between replays")
        self.assertIsNone(rec2["agreement"])

    def test_tracked_delta_one_replay_only_snapshots_excluded_and_status_cap_3(self):
        self._setup_locked_variant("v1")
        snap_ignored = self.wd.root / "derived" / "snapshots" / "ignored.txt"
        snap_ignored.parent.mkdir(parents=True, exist_ok=True)

        def handler(idx, kw):
            out_dir = self.wd.root / "outputs"
            out_dir.mkdir(parents=True, exist_ok=True)
            only1 = out_dir / "only1.txt"
            if idx == 0:
                only1.write_text("only\n", encoding="utf-8", newline="\n")
                for n in (1, 2, 3):
                    (out_dir / f"d{n}.txt").write_text(f"r1-{n}\n", encoding="utf-8", newline="\n")
                snap_ignored.write_text("s1\n", encoding="utf-8", newline="\n")
            else:
                # Both replays share the workdir: r2 must DELETE only1.txt so
                # _delta(mid, after) yields None -> "present in one replay only".
                only1.unlink()
                for n in (1, 2, 3):
                    (out_dir / f"d{n}.txt").write_text(f"r2-{n}\n", encoding="utf-8", newline="\n")
                snap_ignored.write_text("s2\n", encoding="utf-8", newline="\n")
            return b"same\n", {"run_id": f"d{idx:011d}", "seed": 1, "returncode": 0}

        _, fake = self._mock_do_run_factory(handler)
        with patch.object(kernel, "do_run", side_effect=fake):
            rec = stage8.do_verify(self.wd)
        expected_mismatches = [
            "outputs/d1.txt: bytes differ between replays",
            "outputs/d2.txt: bytes differ between replays",
            "outputs/d3.txt: bytes differ between replays",
            "outputs/only1.txt: present in one replay only",
        ]
        self.assertEqual(rec["mismatches"], expected_mismatches)
        self.assertEqual(rec["status"], "mismatch: " + "; ".join(expected_mismatches[:3]))
        self.assertIsNone(rec["agreement"])

    def test_live_only_locator_drift_and_mismatch_sets_live_only_note(self):
        # Configure workdir with ONLY live-only alias `wh` so overlay is None.
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: EXPLORE\ndata_roots:\n  wh:\n"
            "    hosts: [\"db.example.internal\"]\n"
            "    url_prefixes: [\"https://data.example.internal/\"]\n",
            encoding="utf-8", newline="\n")
        spec_text = self.wd.spec_path.read_text(encoding="utf-8").replace(
            "- `sales` — orders table", "- `wh` — warehouse"
        )
        self.wd.spec_path.write_text(spec_text, encoding="utf-8", newline="\n")
        self._setup_locked_variant("v1")
        # Mutate profile.json descriptor (NOT config.yaml) so the lock stays valid.
        ppath = self.wd.analysis / stage8.PROFILE_JSON
        prof = json.loads(ppath.read_text(encoding="utf-8"))
        prof["aliases"]["wh"]["descriptor"]["hosts"] = ["old.example.internal"]
        ppath.write_text(json.dumps(prof, indent=2) + "\n", encoding="utf-8", newline="\n")

        # (a) Matching replays -> drift recorded, overlay False, status reproduced.
        calls, fake_ok = self._mock_do_run_factory(
            lambda idx, kw: (b"same\n", {"run_id": f"w{idx:011d}", "seed": 1, "returncode": 0})
        )
        with patch.object(kernel, "do_run", side_effect=fake_ok):
            rec = stage8.do_verify(self.wd)
        self.assertEqual(rec["aliases"]["wh"], {"kind": "live-only", "drift": "locator changed since profile"})
        self.assertIsNone(calls[0]["overlay"])
        self.assertFalse(rec["replays"][0]["overlay"])
        self.assertFalse(rec["replays"][1]["overlay"])
        self.assertIsNone(rec["live_only_note"])
        self.assertEqual(rec["status"], "reproduced within tolerance")

        # (b) Mismatched stdout -> live_only_note set, status mismatch (live-only source).
        _, fake_mm = self._mock_do_run_factory(
            lambda idx, kw: (b"one\n" if idx == 0 else b"two\n",
                             {"run_id": f"m{idx:011d}", "seed": 1, "returncode": 0})
        )
        with patch.object(kernel, "do_run", side_effect=fake_mm):
            rec2 = stage8.do_verify(self.wd)
        self.assertEqual(rec2["status"], "mismatch (live-only source)")
        self.assertEqual(
            rec2["live_only_note"],
            "irreproducible: live source drifted — aliases wh have no materialized snapshot, "
            "so the replay ran against live data (§10.3)",
        )

    def test_eval_counts_no_check_as_passed_and_fail_does_not_alter_status(self):
        self._setup_locked_variant("v1")
        out_file = self.wd.root / "outputs" / "check.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text("hello\n", encoding="utf-8", newline="\n")
        good_sha = stage8.sha256_file(out_file)
        self._write_eval_case("001", "alias:sales", "outputs/check.txt", good_sha)
        self._write_eval_case("002", "alias:sales", "outputs/check.txt", "0" * 64)
        self._write_eval_case("003", "alias:sales")

        _, fake = self._mock_do_run_factory(
            lambda idx, kw: (b"same\n", {"run_id": f"e{idx:011d}", "seed": 1, "returncode": 0})
        )
        with patch.object(kernel, "do_run", side_effect=fake):
            rec = stage8.do_verify(self.wd)
        self.assertEqual(rec["evals_matched"], 3)
        self.assertEqual(rec["evals_passed"], 2)
        self.assertEqual(rec["status"], "reproduced within tolerance")
        statuses = {e["case"]: e["status"] for e in rec["evals"]}
        self.assertEqual(statuses, {"001": "pass", "002": "fail", "003": "no-check"})
        for item in rec["evals"]:
            self.assertEqual(set(item.keys()), {"case", "bound", "verified", "case_hash", "status", "note"})

    def test_normal_return_exact_keys_file_outputs_and_lineage_order(self):
        self._setup_locked_variant("v1")
        lock_rec = lockstate.read_lock(self.wd)
        _, fake = self._mock_do_run_factory(
            lambda idx, kw: (b"ok\n", {"run_id": f"n{idx:011d}", "seed": 7,
                                       "returncode": 0, "environment_hash": "a" * 64})
        )
        with patch.object(kernel, "do_run", side_effect=fake):
            rec = stage8.do_verify(self.wd)
        self.assertEqual(set(rec.keys()), {
            "lock_hash", "variant", "body_hash", "tolerance_text", "tolerance",
            "aliases", "replays", "stdout_note", "agreement", "mismatches",
            "status", "evals_matched", "evals_passed", "evals", "live_only_note",
        })
        disk_json = json.loads((self.wd.analysis / stage8.VERIFY_JSON).read_text(encoding="utf-8"))
        self.assertEqual(disk_json, rec)
        disk_md = (self.wd.analysis / stage8.VERIFY_MD).read_text(encoding="utf-8")
        self.assertEqual(disk_md, stage8.render_verify_md(self.wd, rec))
        vevents = [e for e in lineage.events(self.wd) if e.get("type") == "verify"]
        self.assertEqual(len(vevents), 1)
        ev = vevents[0]
        self.assertEqual(ev["lock_hash"], lock_rec["lock_hash"])
        self.assertEqual(ev["lock_epoch"], lock_rec["version"])
        self.assertEqual(ev["variant"], "v1")
        self.assertEqual(ev["status"], rec["status"])
        for k in ("seq", "prev", "t", "ts"):
            self.assertIn(k, ev)

    def test_real_double_replay_reads_snapshot_overlay_despite_live_deletion(self):
        self.stub_baseline()
        body = (
            "import csv, os\n"
            "root = os.environ['DDA_RAW']\n"
            "with open(os.path.join(root, 'orders.csv'), 'r', encoding='utf-8') as f:\n"
            "    rows = list(csv.reader(f))\n"
            "os.makedirs('outputs', exist_ok=True)\n"
            "with open('outputs/summary.csv', 'w', encoding='utf-8', newline='\\n') as f:\n"
            "    f.write(f'n={len(rows)-1}\\n')\n"
            "print(f'rows={len(rows)-1}')\n"
        )
        self._setup_locked_variant("v1", body=body)
        (self.raw / "orders.csv").unlink()
        rec = stage8.do_verify(self.wd)
        self.assertEqual(rec["status"], "reproduced within tolerance")
        self.assertEqual(rec["aliases"]["sales"]["drift"], "live files changed since snapshot: orders.csv")
        self.assertTrue(rec["replays"][0]["overlay"])
        self.assertTrue(rec["replays"][1]["overlay"])
        self.assertEqual(rec["replays"][0]["seed"], rec["replays"][1]["seed"])
        self.assertTrue((self.wd.analysis / stage8.VERIFY_JSON).is_file())
        self.assertTrue((self.wd.analysis / stage8.VERIFY_MD).is_file())

    def test_real_double_replay_records_two_run_entries_and_cleans_tempdir(self):
        self.stub_baseline()
        self._setup_locked_variant("v1", body="print('det')\n")
        before_st = chain.read_records(ledger.specs_tried(self.wd))
        before_runs = chain.read_records(ledger.runs_log(self.wd))
        seen, recording = self._spy_mkdtemp(stage8)
        with patch.object(stage8.tempfile, "mkdtemp", side_effect=recording):
            stage8.do_verify(self.wd)
        self.assertTrue(seen and not seen[0].exists())
        new_st = chain.read_records(ledger.specs_tried(self.wd))[len(before_st):]
        self.assertEqual([r.get("type") for r in new_st], ["freeze", "run", "run"])
        for r in new_st[1:]:
            self.assertTrue(r.get("replay"))
            self.assertTrue(r.get("snapshot_overlay"))
        new_runs = chain.read_records(ledger.runs_log(self.wd))[len(before_runs):]
        done_runs = [r for r in new_runs if r.get("type") == "done"]
        self.assertEqual(len(done_runs), 2)


class TestLedgerExposureCharacterization(_CharBase):
    """13 characterization tests pinning `ledger.exposure`."""

    def test_empty_workdir_returns_exact_six_keys_no_side_effects(self):
        res = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(res, {
            "runs": [],
            "audit": [],
            "unbound": [],
            "other_workdirs": [],
            "session_history": [],
            "rebind": [],
        })
        self.assertFalse(ledger.runs_log(self.wd).exists())
        self.assertFalse(ledger.audit_log(self.wd).exists())

    def test_runs_filtering_record_shape_and_watermark_inclusive_upper_bound(self):
        rlog = ledger.runs_log(self.wd)
        chain.append(rlog, {"type": "seen", "session": "s0", "aliases": ["sales"]})
        chain.append(rlog, {"type": "done", "kind": "meta", "session": "s1", "aliases": ["sales"]})
        chain.append(rlog, {"type": "done", "kind": "blocked", "session": "s2", "aliases": ["sales"]})
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s3", "aliases": ["sales", "extra"]})
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s4", "aliases": ["sales"]})

        all_res = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(all_res["runs"], [
            {"seq": 4, "session": "s3", "aliases": ["sales", "extra"]},
            {"seq": 5, "session": "s4", "aliases": ["sales"]},
        ])
        wm_res = ledger.exposure(self.wd, ["sales"], {"runs": 4})
        self.assertEqual(wm_res["runs"], [
            {"seq": 4, "session": "s3", "aliases": ["sales", "extra"]},
        ])
        self.assertEqual(ledger.exposure(self.wd, [], None)["runs"], [])

    def test_runs_watermark_break_caps_mine_and_data_sessions(self):
        rlog = ledger.runs_log(self.wd)
        chain.append(rlog, {"type": "done", "kind": "meta", "session": "s-pre", "aliases": []})
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s-post", "aliases": ["sales"]})
        other = self._other_workdir("other-wm")
        chain.append(ledger.runs_log(other), {
            "type": "done", "kind": "data", "session": "s-post", "aliases": ["x"],
        })
        self.assertEqual(ledger.exposure(self.wd, ["sales"], {"runs": 1})["session_history"], [])
        self.assertEqual(len(ledger.exposure(self.wd, ["sales"], None)["session_history"]), 1)

    def test_audit_kinds_and_watermark_inclusive_upper_bound(self):
        alog = ledger.audit_log(self.wd)
        # Real audit kind plus ignored kind; legacy "open"/"data" are dead branches
        # in production writes, pinned here because the filter still accepts them.
        chain.append(alog, {"type": "audit", "kind": "audit", "aliases": ["sales"]})
        chain.append(alog, {"type": "x", "kind": "open", "aliases": ["sales"]})       # legacy-pinned-dead
        chain.append(alog, {"type": "y", "kind": "data", "aliases": ["sales"]})       # legacy-pinned-dead
        chain.append(alog, {"type": "audit", "kind": "other", "aliases": ["sales"]})  # ignored

        res = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(res["audit"], [
            {"seq": 1, "aliases": ["sales"]},
            {"seq": 2, "aliases": ["sales"]},
            {"seq": 3, "aliases": ["sales"]},
        ])
        res_wm = ledger.exposure(self.wd, ["sales"], {"audit": 2})
        self.assertEqual(res_wm["audit"], [
            {"seq": 1, "aliases": ["sales"]},
            {"seq": 2, "aliases": ["sales"]},
        ])

    def test_unbound_strict_lower_bound_and_deduped_sorted_aliases(self):
        ulog = ledger.unbound_log()
        wd_id = workdir_id(self.wd.root)
        chain.append(ulog, {
            "session": "u1", "tool": "read",
            "matches": [{"alias": "sales", "workdir_id": wd_id, "workdir": str(self.wd.root)}],
        })
        chain.append(ulog, {
            "session": "u2", "tool": "read",
            "matches": [{"alias": "sales", "workdir_id": "other-id", "workdir": str(self.tmp / "other")}],
        })
        chain.append(ulog, {
            "session": "u3", "tool": "query",
            "matches": [
                {"alias": "wh", "workdir_id": wd_id, "workdir": str(self.wd.root)},
                {"alias": "sales", "workdir_id": wd_id, "workdir": str(self.wd.root)},
                {"alias": "sales", "workdir_id": wd_id, "workdir": str(self.wd.root)},
                {"alias": "other", "workdir_id": wd_id, "workdir": str(self.wd.root)},
            ],
        })
        res = ledger.exposure(self.wd, ["sales", "wh"], {"unbound": 1})
        self.assertEqual(res["unbound"], [
            {"seq": 3, "session": "u3", "tool": "query", "aliases": ["sales", "wh"]},
        ])

    def test_other_workdirs_matches_all_four_locator_types_and_ignores_self(self):
        binding.start(self.wd, "s-self")
        chain.append(ledger.runs_log(self.wd), {
            "type": "done", "kind": "data", "session": "s-self", "aliases": ["sales"],
        })
        self._add_wh_to_spec()
        other_cfg = (
            "version: 1\ndefault_tier: EXPLORE\ndata_roots:\n"
            f"  o_path:\n    paths: [\"{self.raw.as_posix()}\"]\n"
            "  o_host:\n    hosts: [\"DB.EXAMPLE.INTERNAL\"]\n"
            "  o_url:\n    url_prefixes: [\"https://data.example.internal/\"]\n"
            "  o_tool:\n    tool_patterns: [\"^mcp__warehouse__.*\"]\n"
        )
        other = self._other_workdir("other-loc", data_roots_yaml=other_cfg, register_session="s-o")
        for idx, oa in enumerate(("o_path", "o_host", "o_url", "o_tool"), start=1):
            chain.append(ledger.runs_log(other), {
                "type": "done", "kind": "data", "session": f"so-{idx}", "aliases": [oa],
            })
        res = ledger.exposure(self.wd, ["sales", "wh"], {"runs": 0})
        self.assertEqual(len(res["other_workdirs"]), 4)
        self.assertEqual(
            [e["aliases"] for e in res["other_workdirs"]],
            [["o_path"], ["o_host"], ["o_url"], ["o_tool"]],
        )
        for e in res["other_workdirs"]:
            self.assertEqual(e["workdir"], str(other.root))

    def test_other_workdirs_includes_released_and_swallows_broken_config(self):
        other_cfg = (
            "version: 1\ndefault_tier: EXPLORE\ndata_roots:\n"
            f"  shared:\n    paths: [\"{self.raw.as_posix()}\"]\n"
        )
        other = self._other_workdir("other-rel", data_roots_yaml=other_cfg, register_session="s-r")
        chain.append(ledger.runs_log(other), {
            "type": "done", "kind": "data", "session": "s-r", "aliases": ["shared"],
        })
        self.cli("release", str(other.root))
        res = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(len(res["other_workdirs"]), 1)
        self.assertEqual(res["other_workdirs"][0]["workdir"], str(other.root))

        # Broken config.yaml is swallowed cleanly.
        self.wd.config_path.write_text(":::invalid\n\tyaml:\n  [", encoding="utf-8")
        res_bad = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(res_bad["other_workdirs"], [])

    def test_session_history_cross_kind_rules_data_other_meta_blocked(self):
        rlog = ledger.runs_log(self.wd)
        other = self._other_workdir("other-sh")
        olog = ledger.runs_log(other)

        # s1: data here + other there -> included (kind=other)
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s1", "aliases": ["sales"]})
        chain.append(olog, {"type": "done", "kind": "other", "session": "s1", "aliases": []})
        # s2: meta here + data there -> included (kind=data)
        chain.append(rlog, {"type": "done", "kind": "meta", "session": "s2", "aliases": ["sales"]})
        chain.append(olog, {"type": "done", "kind": "data", "session": "s2", "aliases": ["x"]})
        # s3: other here + other there -> excluded (no data)
        chain.append(rlog, {"type": "done", "kind": "other", "session": "s3", "aliases": []})
        chain.append(olog, {"type": "done", "kind": "other", "session": "s3", "aliases": []})
        # s4: data here + meta/blocked there -> excluded
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s4", "aliases": ["sales"]})
        chain.append(olog, {"type": "done", "kind": "meta", "session": "s4", "aliases": ["x"]})
        chain.append(olog, {"type": "done", "kind": "blocked", "session": "s4", "aliases": ["x"]})

        sh = ledger.exposure(self.wd, ["sales"], None)["session_history"]
        self.assertEqual(sh, [
            {"workdir": str(other.root), "seq": 1, "session": "s1", "kind": "other", "aliases": []},
            {"workdir": str(other.root), "seq": 2, "session": "s2", "kind": "data", "aliases": ["x"]},
        ])

    def test_non_target_alias_data_read_still_seeds_session_history(self):
        chain.append(ledger.runs_log(self.wd), {
            "type": "done", "kind": "data", "session": "s-nt", "aliases": ["wh"],
        })
        other = self._other_workdir("other-nt")
        chain.append(ledger.runs_log(other), {
            "type": "done", "kind": "other", "session": "s-nt", "aliases": [],
        })
        res = ledger.exposure(self.wd, ["sales"], None)
        self.assertEqual(res["runs"], [])
        self.assertEqual(len(res["session_history"]), 1)
        self.assertEqual(res["session_history"][0]["session"], "s-nt")

    def test_release_attributed_session_sorted_and_deduped_across_multiple_workdirs(self):
        rlog = ledger.runs_log(self.wd)
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s-b", "aliases": ["sales"]})
        chain.append(rlog, {"type": "done", "kind": "data", "session": "s-a", "aliases": ["sales"]})
        o1 = self._other_workdir("other-rel1", register_session="other-s1")
        o2 = self._other_workdir("other-rel2", register_session="other-s2")
        for o in (o1, o2):
            chain.append(ledger.ledger_path(o), {"type": "release", "sessions": ["s-b", "s-a"]})
        sh = ledger.exposure(self.wd, ["sales"], None)["session_history"]
        self.assertEqual([e["session"] for e in sh], ["s-a", "s-b"])
        for e in sh:
            self.assertIn(e["workdir"], {str(o1.root), str(o2.root)})
            self.assertIsNone(e["seq"])
            self.assertEqual(e["kind"], "release")
            self.assertEqual(e["aliases"], [])

    def test_milestone_release_lines_feed_mine_and_other_sessions(self):
        m_ledger = self.wd.analysis / "milestones" / "m1" / "ledger.md"
        m_ledger.parent.mkdir(parents=True, exist_ok=True)
        chain.append(m_ledger, {"type": "release", "sessions": ["s-m1", 123]})
        other = self._other_workdir("other-ms")
        chain.append(ledger.runs_log(other), {
            "type": "done", "kind": "data", "session": "s-m1", "aliases": ["x"],
        })
        sh = ledger.exposure(self.wd, ["sales"], None)["session_history"]
        self.assertEqual(len(sh), 1)
        self.assertEqual(sh[0]["session"], "s-m1")
        self.assertEqual(sh[0]["kind"], "data")

    def test_rebind_uses_data_carrying_sessions_including_other_workdir_data(self):
        rlog = ledger.runs_log(self.wd)
        chain.append(rlog, {"type": "done", "kind": "meta", "session": "s-otherdata", "aliases": ["sales"]})
        chain.append(rlog, {"type": "done", "kind": "meta", "session": "s-nodata", "aliases": ["sales"]})
        lp = ledger.ledger_path(self.wd)
        chain.append(lp, {"type": "rebind", "session": "s-otherdata", "from": "a", "to": "b"})
        chain.append(lp, {"type": "rebind", "session": "s-nodata", "from": "a", "to": "b"})
        other = self._other_workdir("other-rb")
        chain.append(ledger.runs_log(other), {
            "type": "done", "kind": "data", "session": "s-otherdata", "aliases": ["x"],
        })
        rb = ledger.exposure(self.wd, ["sales"], None)["rebind"]
        self.assertEqual(rb, [{"seq": 1, "session": "s-otherdata", "from": "a", "to": "b"}])

    def test_rebind_respects_milestone_scope_ledger_path(self):
        wd_m2 = Workdir.at(self.wd.root, milestone="m2")
        chain.append(ledger.runs_log(self.wd), {
            "type": "done", "kind": "data", "session": "s-m2", "aliases": ["sales"],
        })
        chain.append(ledger.ledger_path(wd_m2), {
            "type": "rebind", "session": "s-m2", "from": "x", "to": "y",
        })
        self.assertEqual(
            ledger.exposure(wd_m2, ["sales"], None)["rebind"],
            [{"seq": 1, "session": "s-m2", "from": "x", "to": "y"}],
        )
        self.assertEqual(ledger.exposure(self.wd, ["sales"], None)["rebind"], [])


class TestKernelDoRunCharacterization(_CharBase):
    """14 characterization tests pinning `kernel.do_run`."""

    def test_preflight_validation_order_and_exact_messages(self):
        # 1. Bad variant id
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "Bad!", "x.py", [])
        self.assertEqual(str(cm.exception), "invalid variant id 'Bad!' (lowercase, digits, - and _)")

        # 2. Uninitialized workdir
        uninit = Workdir.at(self.tmp / "nope")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(uninit, "v1", "x.py", [])
        self.assertIn("is not a dda workdir", str(cm.exception).lower())

        # 3. Unknown variant while lock is ALSO invalid -> find_registration precedes quick_status
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "ghost", "x.py", [])
        self.assertEqual(
            str(cm.exception),
            "unknown variant 'ghost': register it first (`dda variant ghost --why \"...\"`); "
            "runs without a registered variant id are orphan runs and fail G6 (§4.3)",
        )

        # 4. Registered variant + invalid lock (spec changed after lock)
        self.lock()
        self.register("v1")
        self.wd.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8") + "\nDrift.\n",
            encoding="utf-8", newline="\n")
        state, detail, _ = lockstate.quick_status(self.wd)
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", "", [])
        self.assertEqual(
            str(cm.exception),
            f"lock is not valid ({state}: {detail}); re-lock before reading data (§3.1)",
        )

        # 5. Valid lock -> script checks: empty, outside path, missing .py, existing .sql
        self.lock("--amend", "restore")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", "", [])
        self.assertEqual(str(cm.exception), "no script given: `dda run --variant <id> variants/<id>.py`")

        outside = self.tmp / "outside.py"
        outside.write_text("print(1)\n", encoding="utf-8", newline="\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(outside), [])
        self.assertEqual(
            str(cm.exception),
            f"variant 'v1' must run its frozen script (.analysis/variants/v1.py|sql), not {outside} (§4.3)",
        )

        missing_py = self.wd.analysis / "variants" / "v1.py"
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(missing_py), [])
        self.assertEqual(
            str(cm.exception),
            f"script not found: {missing_py} (write it under .analysis/variants/ first)",
        )

        sql_path = self.wd.analysis / "variants" / "v1.sql"
        sql_path.parent.mkdir(parents=True, exist_ok=True)
        sql_path.write_text("SELECT 1;\n", encoding="utf-8", newline="\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sql_path), [])
        self.assertEqual(
            str(cm.exception),
            "SQL variants are not runnable in this build (no duckdb baseline query path yet); "
            "use a .py variant",
        )

        self.assertFalse(ledger.audit_log(self.wd).exists())

    def test_preflight_missing_and_stale_profile_and_scrubs_goldfish_key_early(self):
        self.lock()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")
        rec1 = lockstate.read_lock(self.wd)

        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-test"
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            f"no profile for the current lock (lock v{rec1['version']} {rec1['lock_hash'][:12]}): "
            "run `dda profile` before `dda run` — snapshots must predate analysis results (§10.3)",
        )
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)

        # (b) Stale profile via hash-changing amendment.
        self.profile()
        self._amend_spec_and_relock("stale-prof")
        rec2 = lockstate.read_lock(self.wd)
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-test-2"
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            f"no profile for the current lock (lock v{rec2['version']} {rec2['lock_hash'][:12]}): "
            "run `dda profile` before `dda run` — snapshots must predate analysis results (§10.3)",
        )
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)

    def test_bad_baseline_dir_fails_after_blob_and_kernel_launch(self):
        # shortcut: baseline dir validated after blob + kernel-launch audit (known wart),
        # move earlier only as deliberate fix
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")
        missing_dir = str(self.tmp / "missing-baseline")
        os.environ["DDA_BASELINE_DIR"] = missing_dir
        seen, recording = self._spy_mkdtemp(kernel)
        with patch.object(kernel.tempfile, "mkdtemp", side_effect=recording):
            with self.assertRaises(DdaError) as cm:
                kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            f"DDA_BASELINE_DIR names a missing directory: {missing_dir!r}",
        )
        blobs_dir = self.wd.analysis / "runs" / "blobs"
        self.assertTrue(blobs_dir.is_dir() and any(blobs_dir.rglob("*")))
        audit_recs = chain.read_records(ledger.audit_log(self.wd))
        self.assertEqual([r.get("event") for r in audit_recs], ["kernel-launch"])
        self.assertEqual(seen, [])
        st_types = [r.get("type") for r in chain.read_records(ledger.specs_tried(self.wd))]
        self.assertNotIn("freeze", st_types)
        self.assertNotIn("run", st_types)

    def test_chain_busy_and_preflight_error_clean_ipc_dir_and_raise(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")

        seen1, rec1 = self._spy_mkdtemp(kernel)
        with patch.object(kernel.tempfile, "mkdtemp", side_effect=rec1), \
             patch.object(kernel, "kernel_run_slot", side_effect=chain.ChainBusy("busy")):
            with self.assertRaises(DdaError) as cm:
                kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            "dda kernel does not start: a kernel run is already active "
            "(or a baseline install is in progress) (§10.1a)",
        )
        self.assertTrue(seen1 and not seen1[0].exists())

        seen2, rec2 = self._spy_mkdtemp(kernel)
        with patch.object(kernel.tempfile, "mkdtemp", side_effect=rec2), \
             patch.object(kernel, "_preflight_baseline",
                          return_value=({}, ["preflight did not complete"], {}, "")):
            with self.assertRaises(DdaError) as cm:
                kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            "dda kernel does not start: baseline preflight failed: preflight did not complete (§10.1a)",
        )
        self.assertTrue(seen2 and not seen2[0].exists())

    def test_missing_baseline_exact_message_and_ipc_cleanup(self):
        self.stub_baseline(broken="duckdb")
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")
        seen, recording = self._spy_mkdtemp(kernel)
        shared = self.tmp / "shared-python"
        shared.write_text("", encoding="utf-8")
        with patch.object(kernel, "venv_python", return_value=shared), \
             patch.object(kernel, "kernel_python", return_value=sys.executable), \
             patch.object(kernel.tempfile, "mkdtemp", side_effect=recording):
            with self.assertRaises(DdaError) as cm:
                kernel.do_run(self.wd, "v1", str(script), [])
        self.assertEqual(
            str(cm.exception),
            "dda kernel does not start: missing baseline packages: duckdb (§10.1a); "
            'install the pinned set: dda baseline install --yes "<their words>"',
        )
        self.assertTrue(seen and not seen[0].exists())
        st_types = [r.get("type") for r in chain.read_records(ledger.specs_tried(self.wd))]
        self.assertNotIn("freeze", st_types)
        self.assertNotIn("run", st_types)

    def test_missing_baseline_and_missing_interpreter_names_install_venv(self):
        self.stub_baseline(broken="duckdb")
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")
        self.assertEqual(kernel.kernel_python(), sys.executable)
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(script), [])
        self.assertIn("missing baseline packages: duckdb", str(cm.exception))
        self.assertIn("dda install --venv", str(cm.exception))
        self.assertNotIn("dda baseline install", str(cm.exception))

    def test_default_seed_script_args_and_dead_proxy_env(self):
        self.stub_baseline()
        self.lock()
        lock_hash = lockstate.read_lock(self.wd)["lock_hash"]
        self.profile()
        self.register("v1")
        body = (
            "import json, os, sys\n"
            "os.makedirs('outputs', exist_ok=True)\n"
            "info = {\n"
            "    'argv': sys.argv[1:],\n"
            "    'seed': os.environ.get('DDA_SEED'),\n"
            "    'hashseed': os.environ.get('PYTHONHASHSEED'),\n"
            "    'http_proxy': os.environ.get('HTTP_PROXY'),\n"
            "    'https_proxy': os.environ.get('HTTPS_PROXY'),\n"
            "}\n"
            "open('outputs/info.json', 'w', encoding='utf-8').write(json.dumps(info))\n"
        )
        script = self.write_variant_script("v1", body=body)
        rec = kernel.do_run(self.wd, "v1", str(script), ["a", "b"], seed=None)
        expected_seed = kernel._default_seed(lock_hash, "v1")
        self.assertEqual(rec["seed"], expected_seed)
        info = json.loads((self.wd.root / "outputs" / "info.json").read_text(encoding="utf-8"))
        self.assertEqual(info["argv"], ["a", "b"])
        self.assertEqual(info["seed"], str(expected_seed))
        self.assertEqual(info["hashseed"], str(expected_seed % 4294967296))
        self.assertEqual(info["http_proxy"], kernel.DEAD_PROXY)
        self.assertEqual(info["https_proxy"], kernel.DEAD_PROXY)

    def test_return_dict_and_on_disk_kernel_json_exact_schemas_and_hash(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        body = (
            "import sys\n"
            "sys.stdout.write('A' * 2500)\n"
            "sys.stderr.write('B' * 2500)\n"
        )
        script = self.write_variant_script("v1", body=body)
        rec = kernel.do_run(self.wd, "v1", str(script), [], seed=1)
        expected_disk_keys = {
            "run_id", "variant", "variant_key", "lock_hash", "seed", "python",
            "ipc", "policy_hash", "event_count", "baseline", "environment_hash",
            "network_policy", "status_trusted", "replay", "snapshot_overlay",
            "overlay_status", "audit_hook", "wrappers", "display", "returncode",
            "elapsed_s", "stdout_tail", "stderr_tail",
        }
        rec_path = Path(rec["kernel_file"])
        disk = json.loads(rec_path.read_text(encoding="utf-8"))
        self.assertEqual(set(disk.keys()), expected_disk_keys)
        self.assertEqual(set(rec.keys()), expected_disk_keys | {"kernel_file", "blob"})
        self.assertEqual(len(disk["stdout_tail"]), 2000)
        self.assertEqual(len(disk["stderr_tail"]), 2000)
        self.assertEqual(disk["stdout_tail"], "A" * 2000)
        self.assertEqual(disk["stderr_tail"], "B" * 2000)
        expected_khash = hashlib.sha256(rec_path.read_bytes()).hexdigest()
        run_entries = [r for r in chain.read_records(ledger.specs_tried(self.wd)) if r.get("type") == "run"]
        self.assertEqual(run_entries[-1]["kernel_hash"], expected_khash)

    def test_capture_dir_writes_full_stdio_and_adds_return_keys(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        body = (
            "import sys\n"
            "sys.stdout.write('A' * 2500)\n"
            "sys.stderr.write('B' * 2500)\n"
        )
        script = self.write_variant_script("v1", body=body)
        cap_dir = self.tmp / "cap"
        rec = kernel.do_run(self.wd, "v1", str(script), [], seed=1, capture_dir=cap_dir)
        self.assertEqual(len(rec), 27)
        self.assertIn("captured_stdout", rec)
        self.assertIn("captured_stderr", rec)
        self.assertEqual((cap_dir / "stdout.txt").read_text(encoding="utf-8"), "A" * 2500)
        self.assertEqual((cap_dir / "stderr.txt").read_text(encoding="utf-8"), "B" * 2500)
        disk = json.loads(Path(rec["kernel_file"]).read_text(encoding="utf-8"))
        self.assertEqual(len(disk), 23)

    def test_kernel_yaml_changes_environment_hash(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        self.register("v2")
        s1 = self.write_variant_script("v1", body="print('ok')\n")
        s2 = self.write_variant_script("v2", body="print('ok')\n")
        rec1 = kernel.do_run(self.wd, "v1", str(s1), [], seed=1)
        yaml_bytes = b"note: custom env\n"
        (self.wd.analysis / "kernel.yaml").write_bytes(yaml_bytes)
        rec2 = kernel.do_run(self.wd, "v2", str(s2), [], seed=1)
        self.assertEqual(rec1["environment_hash"], kernel.environment_hash(rec1["baseline"], None))
        self.assertEqual(rec2["environment_hash"], kernel.environment_hash(rec2["baseline"], yaml_bytes))
        self.assertNotEqual(rec1["environment_hash"], rec2["environment_hash"])

    def test_side_effect_ordering_and_freeze_multiplicity_across_two_runs(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="print('ok')\n")

        kernel.do_run(self.wd, "v1", str(script), [], seed=1)
        st1 = chain.read_records(ledger.specs_tried(self.wd))
        self.assertEqual([r.get("type") for r in st1 if r.get("type") in ("freeze", "run")], ["freeze", "run"])
        done1 = [r for r in chain.read_records(ledger.runs_log(self.wd)) if r.get("type") == "done"]
        self.assertEqual(len(done1), 1)
        self.assertEqual(done1[0]["kind"], "data")
        self.assertEqual(done1[0]["subcommand"], "run")
        lin1 = [e for e in lineage.events(self.wd) if e.get("type") == "run"]
        self.assertEqual(len(lin1), 1)
        aud1 = chain.read_records(ledger.audit_log(self.wd))
        self.assertEqual(aud1[0].get("event"), "kernel-launch")
        stops1 = [r for r in aud1 if r.get("event") == "kernel-stop"]
        self.assertEqual(len(stops1), 1)
        self.assertNotIn("synthesized", stops1[0])

        kernel.do_run(self.wd, "v1", str(script), [], seed=1)
        st2 = chain.read_records(ledger.specs_tried(self.wd))
        self.assertEqual(
            [r.get("type") for r in st2 if r.get("type") in ("freeze", "run")],
            ["freeze", "run", "run"],
        )
        done2 = [r for r in chain.read_records(ledger.runs_log(self.wd)) if r.get("type") == "done"]
        self.assertEqual(len(done2), 2)
        lin2 = [e for e in lineage.events(self.wd) if e.get("type") == "run"]
        self.assertEqual(len(lin2), 2)

    def test_untrusted_status_sets_all_four_sentinels_and_detect_only(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        body = (
            "import json, os\n"
            "p = os.environ['DDA_IPC_STATUS']\n"
            "with open(p, 'w', encoding='utf-8') as f:\n"
            "    json.dump({'run_id': 'wrong-run-id'}, f)\n"
        )
        script = self.write_variant_script("v1", body=body)
        rec = kernel.do_run(self.wd, "v1", str(script), [], seed=1)
        self.assertFalse(rec["status_trusted"])
        sentinel = "untrusted (status not bound)"
        self.assertEqual(rec["overlay_status"], sentinel)
        self.assertEqual(rec["audit_hook"], sentinel)
        self.assertEqual(rec["wrappers"], sentinel)
        self.assertEqual(rec["display"], sentinel)
        self.assertEqual(rec["network_policy"], "detect-only (kernel status untrusted)")

    def test_synthesized_kernel_stop_when_child_omits_stop_event(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        script = self.write_variant_script("v1", body="import os\nos._exit(0)\n")
        rec = kernel.do_run(self.wd, "v1", str(script), [], seed=1)
        self.assertEqual(rec["returncode"], 0)
        aud = chain.read_records(ledger.audit_log(self.wd))
        last = aud[-1]
        self.assertEqual(last.get("event"), "kernel-stop")
        self.assertEqual(last.get("synthesized"), "child exited without logging kernel-stop")
        self.assertEqual(last.get("returncode"), 0)

    def test_nonzero_exit_persists_all_evidence_and_capture_before_raising(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        body = "import sys\nsys.stderr.write('err-marker\\n')\nsys.exit(7)\n"
        script = self.write_variant_script("v1", body=body)
        cap_dir = self.tmp / "cap-err"
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(script), [], seed=1, capture_dir=cap_dir)
        self.assertEqual(cm.exception.code, 7)
        msg = str(cm.exception)
        self.assertRegex(msg, r"^kernel exited 7 \(record: runs/kernels/[0-9a-f]{12}\.json\):\n.*err-marker")
        st = chain.read_records(ledger.specs_tried(self.wd))
        self.assertEqual([r.get("type") for r in st if r.get("type") in ("freeze", "run")], ["freeze", "run"])
        run_rec = [r for r in st if r.get("type") == "run"][-1]
        self.assertEqual(run_rec["returncode"], 7)
        kdisk = json.loads((self.wd.analysis / run_rec["kernel"]).read_text(encoding="utf-8"))
        self.assertEqual(kdisk["returncode"], 7)
        self.assertTrue([r for r in chain.read_records(ledger.runs_log(self.wd)) if r.get("type") == "done"])
        self.assertTrue([e for e in lineage.events(self.wd) if e.get("type") == "run"])
        self.assertTrue(chain.read_records(ledger.audit_log(self.wd)))
        self.assertIn("err-marker", (cap_dir / "stderr.txt").read_text(encoding="utf-8"))

    def test_overlay_sets_replay_flag_and_redirects_reads_to_snapshot(self):
        self.stub_baseline()
        self.lock()
        prof = self.profile()
        self.register("v1")
        body = (
            "import os\n"
            "root = os.environ['DDA_RAW']\n"
            "data = open(os.path.join(root, 'orders.csv'), 'r', encoding='utf-8').read()\n"
            "os.makedirs('outputs', exist_ok=True)\n"
            "open('outputs/got.csv', 'w', encoding='utf-8').write(data)\n"
        )
        script = self.write_variant_script("v1", body=body)
        sales_prof = prof["aliases"]["sales"]
        live_orders = self.raw / "orders.csv"
        orig_text = live_orders.read_text(encoding="utf-8")
        # Mutate live file AFTER profile.
        live_orders.write_text("id,amount\n999,999\n", encoding="utf-8", newline="\n")
        snap_dir = self.wd.root / sales_prof["snapshot_dir"]
        overlay = {}
        for live, entry in sales_prof["files"].items():
            overlay[canonical_key(str(live))] = stage8._canon(self.wd, str(snap_dir / entry["rel"]))
        rec = kernel.do_run(self.wd, "v1", str(script), [], seed=1, overlay=overlay)
        self.assertTrue(rec["replay"])
        self.assertEqual(rec["snapshot_overlay"], overlay)
        run_rec = [r for r in chain.read_records(ledger.specs_tried(self.wd)) if r.get("type") == "run"][-1]
        self.assertTrue(run_rec["replay"])
        self.assertEqual(run_rec["snapshot_overlay"], overlay)
        got = (self.wd.root / "outputs" / "got.csv").read_text(encoding="utf-8")
        self.assertEqual(got, orig_text)


if __name__ == "__main__":
    unittest.main()
