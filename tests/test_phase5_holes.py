"""Phase-5 hostile-review holes: failing tests for each of the 6 findings.

(1) G0 counts only ./?.  (2) `dda report` builds over stale/invalid locks and
copies forged footers verbatim.  (3) gitcheck scans only staged diffs, misses
committed data + formats (.tsv/.json/.xlsx/.pkl/.h5), key material in .txt and
extensionless keys.  (4) G8 unpassable via documented workflow (skeleton emits
empty fields that check() flags).  (5) G8 checks only the first report file.
(6) G9 blesses committed data.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import gates5, lockhash  # noqa: E402
from ddalib.layout import Workdir  # noqa: E402

SPEC = """# Analysis spec

## Question
Did checkout v2 raise conversion?

## Decision it informs
none — EXPLORE

## Tier
This is an EXPLORE analysis.

## Rung
quick-cut

## Data sources
- `sales` — orders table

## Metrics
- conversion@1#{h}

## Hypotheses
v2 raises conversion by shortening checkout.

## Thresholds that would change the decision
a drop of 1pt kills v2.

## Exclusion and outlier rules
exclude staff orders.

## Prior exposure
none known
"""


def _spec_with(question, pin):
    return SPEC.replace("Did checkout v2 raise conversion?", question).format(h=pin)


class HolesSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-p5h-"))
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        self.raw = self.tmp / "raw"
        self.raw.mkdir()
        (self.raw / "orders.csv").write_text("id,amount\n1,10\n", encoding="utf-8")
        self.wd = Workdir.at(self.tmp / "wd")
        self.env = dict(os.environ)
        self.env["DDA_HOME"] = str(self.tmp / "home")
        self.env["PYTHONPATH"] = str(REPO / "scripts") + os.pathsep + self.env.get("PYTHONPATH", "")
        self.cli("init", str(self.wd.root))
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        subprocess.run(["git", "-C", str(self.wd.root), "config", "user.email", "t@t.t"])
        subprocess.run(["git", "-C", str(self.wd.root), "config", "user.name", "t"])
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: EXPLORE\ndata_roots:\n  sales:\n"
            f"    paths: [\"{self.raw.as_posix()}\"]\n    tool_patterns: [\"^mcp__warehouse__.*\"]\n"
            "publish_channels:\n  wordpress:\n    tool_patterns: [\"^mcp__wordpress__.*\"]\n",
            encoding="utf-8")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8")
        self.pin = lockhash.load_definition(self.wd, "conversion").pin
        self.wd.spec_path.write_text(SPEC.format(h=self.pin.split("#")[1]), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args):
        import os as _os
        kw = dict(capture_output=True, text=True, env=self.env)
        if _os.path.isdir(str(self.wd.root)):
            kw["cwd"] = str(self.wd.root)
        p = subprocess.run([sys.executable, "-m", "ddalib.cli"] + list(args), **kw)
        return p.returncode, p.stdout + p.stderr

    def lock(self):
        rc, out = self.cli("lock")
        self.assertEqual(rc, 0, out)
        return out

    def answer(self, text="# Answer\n\nConversion rose.\n"):
        (self.wd.analysis / "answer.md").write_text(text, encoding="utf-8")


class TestG0Segmentation(HolesSetup):
    def test_g0_rejects_exclamation_second_sentence(self):
        self.wd.spec_path.write_text(_spec_with("Did it rise! Should we ship it?", self.pin.split("#")[1]))
        passed, reason, _ = gates5.gate_g0(self.wd)
        self.assertFalse(passed, f"G0 passed a two-sentence question: {reason}")

    def test_g0_rejects_semicolon_splice(self):
        self.wd.spec_path.write_text(
            _spec_with("Did v2 raise conversion; should we ship it?", self.pin.split("#")[1]))
        passed, reason, _ = gates5.gate_g0(self.wd)
        self.assertFalse(passed, f"G0 passed a semicolon-spliced question: {reason}")

    def test_g0_rejects_newline_second_sentence(self):
        self.wd.spec_path.write_text(
            _spec_with("Did v2 raise conversion?\nShould we ship it?", self.pin.split("#")[1]))
        passed, reason, _ = gates5.gate_g0(self.wd)
        self.assertFalse(passed, f"G0 passed a two-line question: {reason}")

    def test_g0_still_passes_one_sentence(self):
        passed, reason, _ = gates5.gate_g0(self.wd)
        self.assertTrue(passed, reason)


class TestReportLockValidity(HolesSetup):
    def test_report_refuses_stale_lock(self):
        self.lock()
        with open(self.wd.spec_path, "a", encoding="utf-8") as fh:
            fh.write("\n## Assumptions\nchanged after lock\n")
        self.answer()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertNotEqual(rc, 0, f"report built over a stale lock: {out}")

    def test_report_restamps_a_stale_short_footer(self):
        """Re-reporting after an amendment must re-stamp answer.md's stale
        glance footer instead of refusing (0.9.10 final report, open item 2)."""
        from ddalib import footer
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, out)
        answer = self.wd.analysis / "answer.md"
        stale = footer.extract(answer.read_text(encoding="utf-8"))
        self.assertIsNotNone(stale, "report did not stamp a glance footer into answer.md")
        self.wd.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8").replace(
                "## Prior exposure\nnone known", "## Prior exposure\nseen in a pilot"),
            encoding="utf-8")
        rc, out = self.cli("lock", "--amend", "prior exposure changed")
        self.assertEqual(rc, 0, out)
        current = footer.extract(footer.skeleton(self.wd, short=True))
        self.assertNotEqual(stale.get("lock hash"), current.get("lock hash"),
                            "the amendment left the lock hash unchanged; the footer cannot go stale")
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, f"report refused to re-run over a stale short footer: {out}")
        self.assertEqual(footer.check(self.wd, answer.read_text(encoding="utf-8"), short=True), [],
                         "answer.md still carries a stale footer after a successful report")
        self.assertEqual(footer.extract(answer.read_text(encoding="utf-8")), current,
                         "answer.md footer does not match the current lock and versions")
        self.assertEqual(footer.check(self.wd, (self.wd.root / "reports" / "t1.md").read_text(
            encoding="utf-8")), [], "rebuilt report footer does not verify")

    def test_report_restamp_preserves_trailing_addendum(self):
        from ddalib import footer
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, out)
        answer = self.wd.analysis / "answer.md"
        addendum = "## Addendum\n\nPost-amendment note with exact spacing.  \n\n### Subnote\nKept.\n"
        answer.write_text(answer.read_text(encoding="utf-8") + "\n" + addendum, encoding="utf-8")
        self.wd.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8").replace(
                "## Prior exposure\nnone known", "## Prior exposure\nseen in a pilot"),
            encoding="utf-8")
        rc, out = self.cli("lock", "--amend", "prior exposure changed")
        self.assertEqual(rc, 0, out)
        current = footer.extract(footer.skeleton(self.wd, short=True))
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, f"report failed over short footer with addendum: {out}")
        answer_text = answer.read_text(encoding="utf-8")
        report_text = (self.wd.root / "reports" / "t1.md").read_text(encoding="utf-8")
        self.assertEqual(footer.check(self.wd, answer_text, short=True), [])
        self.assertEqual(footer.extract(answer_text), current)
        self.assertEqual(answer_text[answer_text.index("## Addendum"):], addendum)
        self.assertEqual(report_text[report_text.index("## Addendum"):], addendum)
        removed = footer.remove_footer(answer_text)
        self.assertEqual(removed[removed.index("## Addendum"):], addendum)
        # Idempotent third run
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(answer.read_text(encoding="utf-8"), answer_text)

    def test_report_refuses_forged_full_footer_with_trailing_addendum(self):
        self.lock()
        rc, sk = self.cli("footer")
        self.assertEqual(rc, 0, sk)
        forged = sk.replace((__import__("re").search(r"[0-9a-f]{12}", sk) or [None])[0] or "deadbeef", "0" * 12)
        self.assertNotEqual(forged, sk)
        body = "# Answer\n\nConversion rose.\n\n" + forged + "\n## Addendum\n\nUntouched.\n"
        self.answer(body)
        answer = self.wd.analysis / "answer.md"
        before = answer.read_bytes()
        rc, out = self.cli("report", "--slug", "t2")
        self.assertNotEqual(rc, 0, f"report accepted a forged full footer: {out}")
        self.assertIn("lock hash", out.lower())
        self.assertEqual(answer.read_bytes(), before)
        self.assertFalse((self.wd.root / "reports" / "t2.md").exists())

    def test_report_re_reports_over_valid_full_footer(self):
        from ddalib import footer
        self.lock()
        rc, sk = self.cli("footer")
        self.assertEqual(rc, 0, sk)
        self.answer("# Answer\n\nConversion rose.\n\n" + sk)
        rc, out = self.cli("report", "--slug", "t3")
        self.assertEqual(rc, 0, f"report refused a valid full footer: {out}")
        report_text = (self.wd.root / "reports" / "t3.md").read_text(encoding="utf-8")
        self.assertEqual(footer.check(self.wd, report_text), [])

    def test_report_refuses_forged_footer(self):
        self.lock()
        rc, sk = self.cli("footer")
        self.assertEqual(rc, 0, sk)
        forged = sk.replace((__import__("re").search(r"[0-9a-f]{12}", sk) or [None])[0] or "deadbeef", "0" * 12)
        self.assertNotEqual(forged, sk, "could not forge the footer (no lock hash found)")
        self.answer("# Answer\n\nConversion rose.\n\n" + forged)
        answer = self.wd.analysis / "answer.md"
        before = answer.read_bytes()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertNotEqual(rc, 0, f"report copied a forged footer verbatim: {out}")
        self.assertEqual(answer.read_bytes(), before)
        self.assertFalse((self.wd.root / "reports" / "t1.md").exists())


class TestFooterLineEndings(HolesSetup):
    def test_replace_footer_preserves_crlf_bytes_outside_provenance(self):
        from ddalib import footer
        self.lock()
        head = "# A\r\n\r\nbody\r\n\r\n"
        tail = "## Addendum\r\n\r\nkeep  \r\n"
        doc = head + "## Provenance\r\n- lock hash: 000000000000\r\n\r\n" + tail
        sk = footer.skeleton(self.wd)
        out = footer.replace_footer(doc, sk)
        self.assertTrue(out.startswith(head), repr(out[:60]))
        self.assertTrue(out.endswith(tail), repr(out[-60:]))
        self.assertEqual(footer.extract(out), footer.extract(sk))
        section = out[out.index("## Provenance"):out.index("## Addendum")]
        self.assertIn("\r\n", section)
        self.assertNotIn("\n", section.replace("\r\n", ""), "replacement footer did not use CRLF")
        self.assertNotIn("\n", out.replace("\r\n", ""), "a lone LF appeared in the CRLF document")

    def test_remove_footer_preserves_crlf_bytes_outside_provenance(self):
        from ddalib import footer
        doc = ("# A\r\n\r\nbody\r\n\r\n## Provenance\r\n- lock hash: 000000000000\r\n\r\n"
               "## Addendum\r\n\r\nkeep  \r\n")
        self.assertEqual(footer.remove_footer(doc),
                         "# A\r\n\r\nbody\r\n\r\n## Addendum\r\n\r\nkeep  \r\n")

    def test_replace_footer_keeps_prefix_blank_lines_verbatim(self):
        from ddalib import footer
        tail = "## Tail\r\nKept  \r\n"
        new = "## Provenance\n- new: yes\n"
        for pre in ("# Answer\r\n\r\n\r\n", "# Answer\r\n"):
            doc = pre + "## Provenance\r\n- lock hash: 000000000000\r\n\r\n" + tail
            out = footer.replace_footer(doc, new)
            self.assertEqual(
                out, pre + "## Provenance\r\n- new: yes\r\n\r\n" + tail, repr(pre))

    def test_remove_footer_keeps_prefix_blank_lines_verbatim(self):
        from ddalib import footer
        tail = "## Tail\r\nKept  \r\n"
        for pre in ("# Answer\r\n\r\n\r\n", "# Answer\r\n"):
            doc = pre + "## Provenance\r\n- lock hash: 000000000000\r\n\r\n" + tail
            self.assertEqual(footer.remove_footer(doc), pre + tail, repr(pre))

    def test_report_restamp_preserves_crlf_answer_and_trailing_section_bytes(self):
        from ddalib import footer
        self.lock()
        head = b"# Answer\r\n\r\nObserved.\r\n\r\n\r\n"
        tail = b"## Addendum\r\n\r\nkeep  \r\n"
        stale = footer.skeleton(self.wd, short=True)
        base = (head + b"## Provenance\r\n- lock hash: 000000000000\r\n\r\n" + tail).decode("utf-8")
        doc = footer.replace_footer(base, stale)
        answer = self.wd.analysis / "answer.md"
        answer.write_bytes(doc.encode("utf-8"))
        self.wd.spec_path.write_text(
            self.wd.spec_path.read_text(encoding="utf-8").replace(
                "## Prior exposure\nnone known", "## Prior exposure\nseen in a pilot"),
            encoding="utf-8")
        rc, out = self.cli("lock", "--amend", "prior exposure changed")
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("report", "--slug", "crlf")
        self.assertEqual(rc, 0, f"report failed over a CRLF answer: {out}")
        first = answer.read_bytes()
        self.assertTrue(first.startswith(head), repr(first[:60]))
        self.assertTrue(first.endswith(tail), repr(first[-60:]))
        self.assertNotIn(b"\n", first.replace(b"\r\n", b""), "report rewrote line endings")
        self.assertEqual(footer.check(self.wd, first.decode("utf-8"), short=True), [])
        rc, out = self.cli("report", "--slug", "crlf")
        self.assertEqual(rc, 0, out)
        self.assertEqual(answer.read_bytes(), first, "second report changed answer.md")

    def test_refused_forged_full_footer_leaves_crlf_file_byte_identical(self):
        from ddalib import footer
        self.lock()
        full = footer.skeleton(self.wd)
        old_hash = footer.extract(full)["lock hash"]
        forged = full.replace(old_hash, "0" * 12 if old_hash != "0" * 12 else "f" * 12)
        self.assertNotEqual(forged, full)
        doc = (b"# Answer\r\n\r\nObserved.\r\n\r\n" + forged.replace("\n", "\r\n").encode("utf-8")
               + b"\r\n## Addendum\r\n\r\nUntouched.  \r\n")
        answer = self.wd.analysis / "answer.md"
        answer.write_bytes(doc)
        before = answer.read_bytes()
        rc, out = self.cli("report", "--slug", "crlf-forged")
        self.assertNotEqual(rc, 0, f"report accepted a forged full CRLF footer: {out}")
        self.assertIn("lock hash", out.lower())
        self.assertEqual(answer.read_bytes(), before)
        self.assertFalse((self.wd.root / "reports" / "crlf-forged.md").exists())

    def test_with_deviations_preserves_crlf_body_before_provenance(self):
        from ddalib import cli
        head = "# Answer\r\n\r\nbody line\r\n\r\n"
        tail = "## Tail\r\nkept  \r\n"
        doc = head + "## Provenance\r\n- lock hash: 000000000000\r\n\r\n" + tail
        out = cli._with_deviations(self.wd, doc)
        self.assertTrue(out.startswith(head), repr(out[:60]))
        self.assertIn("## What the run did on its own\r\n\r\nNone.\r\n\r\n## Provenance", out)
        self.assertTrue(out.endswith(tail), repr(out[-40:]))
        self.assertNotIn("\n", out.replace("\r\n", ""), "mixed line endings in the CRLF report")

    def test_replace_footer_append_preserves_body_trailing_eols(self):
        from ddalib import footer
        new = "## Provenance\n- lock hash: 000000000000\n"
        for eol, body in (("\r\n", "# Answer\r\n\r\nBody.  \r\n\r\n\r\n"),
                          ("\n", "# Answer\n\nBody.  \n\n\n")):
            with self.subTest(eol=repr(eol)):
                out = footer.replace_footer(body, new)
                self.assertEqual(
                    out,
                    body[:-len(eol)] + eol * 2 + "## Provenance" + eol
                    + "- lock hash: 000000000000" + eol,
                    repr(out))


class TestGitcheckHardened(HolesSetup):
    def _stage(self, rel, content="a,b\n1,2\n"):
        p = self.wd.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "-f", rel], cwd=str(self.wd.root), check=True)

    def _commit(self, rel, content="a,b\n1,2\n"):
        self._stage(rel, content)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.t",
                        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x", "--", rel],
                       cwd=str(self.wd.root), check=True)

    def test_gitcheck_committed_csv(self):
        self.lock()
        self._commit("chunk.csv")
        rc, out = self.cli("gitcheck")
        self.assertNotEqual(rc, 0, f"gitcheck missed committed data: {out}")

    def test_gitcheck_staged_tsv_json_xlsx_pkl_h5(self):
        self.lock()
        for rel in ("a.tsv", "b.json", "c.xlsx", "d.pkl", "e.h5"):
            self._stage(rel)
        rc, out = self.cli("gitcheck")
        self.assertNotEqual(rc, 0, f"gitcheck missed staged data formats: {out}")

    def test_gitcheck_key_material_in_txt(self):
        self.lock()
        self._stage("notes.txt", "deploy notes\n-----BEGIN RSA PRIVATE KEY-----\nabc\n")
        rc, out = self.cli("gitcheck")
        self.assertNotEqual(rc, 0, f"gitcheck missed key material in .txt: {out}")

    def test_gitcheck_extensionless_key(self):
        self.lock()
        self._stage("deploy_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
        rc, out = self.cli("gitcheck")
        self.assertNotEqual(rc, 0, f"gitcheck missed an extensionless key file: {out}")

    def test_gitcheck_clean_still_passes(self):
        self.lock()
        rc, out = self.cli("gitcheck")
        self.assertEqual(rc, 0, out)


class TestG8Workflow(HolesSetup):
    def test_g8_passes_documented_workflow(self):
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("gate", "G8")
        self.assertEqual(rc, 0, f"documented workflow does not pass G8: {out}")

    def test_g8_checks_all_reports(self):
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "good")
        self.assertEqual(rc, 0, out)
        bad = self.wd.root / "reports" / "bad.md"
        bad.write_text("# Bad\n\nNo footer here at all.\n", encoding="utf-8")
        rc, out = self.cli("gate", "G8")
        self.assertNotEqual(rc, 0, f"G8 ignored a footerless second report: {out}")

    def test_g8_report_flag_selects_one(self):
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "good")
        self.assertEqual(rc, 0, out)
        (self.wd.root / "reports" / "bad.md").write_text("# Bad\n\nNo footer.\n", encoding="utf-8")
        rc, out = self.cli("gate", "G8", "--report", "reports/good.md")
        self.assertNotEqual(rc, 0, f"G8 --report exited 0 with an unchecked report present: {out}")
        self.assertIn("scope", out.lower(), f"partial scope not recorded in verdict: {out}")
        self.assertIn("good.md", out, f"--report target not recorded in verdict: {out}")


class TestG9CommittedData(HolesSetup):
    def test_g9_fails_on_committed_data(self):
        self.lock()
        self.answer()
        rc, out = self.cli("report", "--slug", "t1")
        self.assertEqual(rc, 0, out)
        # Commit every legitimate leftover so the tree is clean; only the
        # smuggled data file should trip G9.
        subprocess.run(["git", "add", "-A"], cwd=str(self.wd.root), check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.t",
                        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "evidence"],
                       cwd=str(self.wd.root), check=True)
        rc, out = self.cli("gate", "G9")
        self.assertEqual(rc, 0, f"clean tree should pass G9: {out}")
        p = self.wd.root / "chunk.csv"
        p.write_text("a,b\n1,2\n", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "chunk.csv"], cwd=str(self.wd.root), check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.t",
                        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "oops"],
                       cwd=str(self.wd.root), check=True)
        rc, out = self.cli("gate", "G9")
        self.assertNotEqual(rc, 0, f"G9 blessed committed data: {out}")


if __name__ == "__main__":
    unittest.main()
