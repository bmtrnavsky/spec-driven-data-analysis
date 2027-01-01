"""Phase-3 tests: `dda meta`, variant registration + freeze-on-first-run, the
kernel runner (audit hook, native wrappers, kernel record), and `dda gate G6`.
Run: python -m unittest discover -s tests -v
"""
import hashlib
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

from ddalib import chain, cli, footer, hooks, kernel, kernel_bootstrap, ledger, lockhash, lockstate  # noqa: E402
from ddalib.layout import DdaError, Workdir  # noqa: E402

SPEC = """# Analysis spec

## Question
Did checkout v2 raise conversion?

## Decision it informs
{decision}

## Tier
This is a {tier} analysis.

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

ORDERS = "id,amount\n1,10\n2,20\n3,30\n"
CUSTOMERS = "name,plan\nAlice,pro\nBob,free\nCarol,pro\n"

# Stub baseline modules so the kernel startup check passes in this env
# (importability is the §10.1a check; real libs are absent here).
STUBS = {
    "pandas": "",
    "numpy": "",
    "pyarrow": ("class _NS:\n    def dataset(self, *a, **k):\n        return None\n"
                "dataset = _NS()\n"),
    "polars": "def read_csv(*a, **k):\n    return None\n",
    "duckdb": "def connect(*a, **k):\n    raise RuntimeError('stub')\n",
    "scipy": "",
    "statsmodels": "",
    "sklearn": "",
    "matplotlib": "",
    "seaborn": "",
    "openpyxl": "",
    "xlrd": "",
    "ipykernel": "",
    "IPython": "def get_ipython():\n    return None\n",
    "jupyter_client": "",
}


class Base(unittest.TestCase):
    tier = "EXPLORE"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-p3-"))
        self._env = dict(os.environ)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        os.environ.pop("HERMES_SESSION_ID", None)
        self.raw = self.tmp / "raw"
        self.raw.mkdir()
        (self.raw / "orders.csv").write_text(ORDERS, encoding="utf-8")
        (self.raw / "customers.csv").write_text(CUSTOMERS, encoding="utf-8")
        self.wd = Workdir.at(self.tmp / "wd")
        self.cli("init", str(self.wd.root))
        subprocess.run(["git", "init", "-q", str(self.wd.root)], check=True)
        self.wd.config_path.write_text(
            "version: 1\ndefault_tier: DECIDE\ndata_roots:\n  sales:\n"
            f"    paths: [\"{self.raw.as_posix()}\"]\n    pii_columns: [\"name\"]\n"
            "    tool_patterns: [\"^mcp__warehouse__.*\"]\n  wh:\n"
            "    hosts: [\"db.example.internal\"]\n    url_prefixes: [\"https://data.example.internal/\"]\n"
            "publish_channels:\n  wordpress:\n    tool_patterns: [\"^mcp__wordpress__.*\"]\n",
            encoding="utf-8", newline="\n")
        (self.wd.definitions / "conversion.md").write_text(
            "---\nname: conversion\nversion: 1\n---\nOrders / sessions, daily grain, UTC.\n",
            encoding="utf-8", newline="\n")
        self.pin = lockhash.load_definition(self.wd, "conversion").pin
        self.write_spec()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        # The audit hook is process-global and cannot be uninstalled: never
        # let an in-process install leak containment into later tests.
        kernel_bootstrap._HOOK_STATE["contained"] = False
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_spec(self, extra=""):
        h = self.pin.split("#")[1]
        # G0 names a decision: EXPLORE analyses state there is none at
        # stake (which also keeps the G2 tier trigger at EXPLORE).
        decision = ("none — EXPLORE" if self.tier == "EXPLORE"
                    else "Whether to roll out checkout v2 to all traffic.")
        self.wd.spec_path.write_text(
            SPEC.format(h=h, tier=self.tier, decision=decision) + extra,
            encoding="utf-8", newline="\n")

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def hook(self, name, tool, args, session="b-1", event="pre_tool_call", **extra):
        payload = {"hook_event_name": event, "tool_name": tool, "tool_input": args, "session_id": session,
                   "cwd": str(self.wd.root), "extra": {"tool_call_id": "c1", **extra}}
        r = subprocess.run([sys.executable, "-I", "-S", str(REPO / "hooks" / "dda_hook.py"), name],
                           input=json.dumps(payload), capture_output=True, text=True, env=dict(os.environ))
        return r.returncode, json.loads(r.stdout)

    def lock(self, *extra):
        rc, out, err = self.cli("lock", str(self.wd.root), *extra)
        self.assertEqual(rc, 0, err)
        return out

    def bind_session(self, session="b-1"):
        rc, _, err = self.cli("start", str(self.wd.root), "--session", session)
        self.assertEqual(rc, 0, err)

    def register(self, vid="v1", **kw):
        d = {"why": "baseline cut", "header": {"population": "all", "model": "diff"}}
        d.update(kw)
        return kernel.register_variant(self.wd, vid, parent=d.get("parent"),
                                       why=d["why"], label=d.get("label"), header=d["header"])

    def profile(self):
        # Lawful order (§10.3): `dda run` refuses without a snapshot for
        # the current lock, so every test that runs profiles first.
        from ddalib import stage8
        return stage8.do_profile(self.wd)

    def stub_baseline(self, broken: str | None = None):
        """Host-independent stub stack via DDA_BASELINE_DIR.

        The parent (`dda run`) reads this from its OWN environment,
        validates it, freezes it into the policy snapshot, and strips it
        from the child env — the bootstrap honors the policy value even
        under `-I -P`, where PYTHONPATH is ignored. With `broken=<pkg>`,
        that package raises on import so the startup check refuses on ANY
        host, with or without the real stack installed."""
        d = self.tmp / "stubs"
        d.mkdir(exist_ok=True)
        for name, body in STUBS.items():
            if name == broken:
                body = "raise ImportError('blocked for test: baseline package is missing')"
            (d / f"{name}.py").write_text(body, encoding="utf-8")
        os.environ["DDA_BASELINE_DIR"] = str(d)
        return d

    def write_variant_script(self, vid="v1", body=None):
        p = self.wd.analysis / "variants" / f"{vid}.py"
        # The kernel's child env is an allowlist, so the parent's DDA_RAW
        # never crosses the boundary. The script is handed the raw path
        # directly instead.
        prologue = ("import os as _os\n"
                    f"_os.environ.setdefault('DDA_RAW', {self.raw.as_posix()!r})\n")
        p.write_text(prologue + (body if body is not None else (
            "import csv, os\n"
            "root = os.environ.get('DDA_RAW', '')\n"
            "rows = list(csv.reader(open(os.path.join(root, 'orders.csv'))))\n"
            "os.makedirs('derived', exist_ok=True)\n"
            "open('derived/out.csv', 'w').write('n=%d\\n' % (len(rows) - 1))\n")),
            encoding="utf-8", newline="\n")
        return p


class TestMeta(Base):
    def test_meta_lists_names_types_counts_never_values(self):
        rc, out, err = self.cli("meta", "sales", str(self.wd.root))
        self.assertEqual(rc, 0, err)
        self.assertIn("orders.csv", out)
        self.assertIn("customers.csv", out)
        self.assertIn("column name: string", out)
        self.assertIn("column amount: integer", out)
        self.assertIn("3 rows", out)
        for secret in ("Alice", "Bob", "Carol", "pro", "free"):
            self.assertNotIn(secret, out)
        recs = [r for r in chain.read_records(ledger.runs_log(self.wd)) if r.get("kind") == "meta"]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["aliases"], ["sales"])

    def test_meta_locator_alias(self):
        rc, out, err = self.cli("meta", "wh", str(self.wd.root))
        self.assertEqual(rc, 0, err)
        self.assertIn("db.example.internal", out)
        self.assertIn("https://data.example.internal/", out)

    def test_meta_unknown_alias_fails_closed(self):
        rc, out, err = self.cli("meta", "nope", str(self.wd.root))
        self.assertNotEqual(rc, 0)
        self.assertIn("unknown alias", err)

    def test_meta_passthrough_in_hooks(self):
        self.lock()
        self.bind_session()
        rc, out = self.hook("lockguard", "terminal", {"command": "dda meta sales"})
        self.assertEqual(rc, 0, out)


class TestVariants(Base):
    def test_register_and_key_is_mechanical(self):
        self.lock()
        r1 = self.register("v1", header={"population": "all", "model": "diff"})
        r2 = self.register("v2", parent="v1", why="narrow", header={"population": "eu", "model": "diff"})
        self.assertNotEqual(r1["variant_key"], r2["variant_key"])
        self.assertEqual(r2["parent"], "v1")
        self.assertEqual(r2["header_diff"], ["population"])
        self.assertEqual(kernel.variant_key({"b": "1", "a": "2"}), kernel.variant_key({"a": "2", "b": "1"}))

    def test_register_idempotent_same_header(self):
        self.lock()
        r1 = self.register("v1")
        r2 = self.register("v1")
        self.assertEqual(r1["variant_key"], r2["variant_key"])
        self.assertEqual(len(kernel.registrations(self.wd)), 1)

    def test_changed_header_is_new_id(self):
        self.lock()
        self.register("v1")
        with self.assertRaises(DdaError):
            self.register("v1", header={"population": "eu", "model": "diff"})

    def test_register_fail_closed(self):
        with self.assertRaises(DdaError):
            self.register("v1")  # no lock yet
        self.lock()
        for kw in ({"why": ""}, {"header": {}}, {"header": {"bogus": "x"}}, {"parent": "ghost"}):
            with self.assertRaises(DdaError, msg=kw):
                self.register(f"v-{kw.get('parent') or 'x'}", **kw)
        with self.assertRaises(DdaError):
            kernel.register_variant(self.wd, "Bad Id!", why="x", label=None, header={"model": "m"})

    def test_label_defaults_and_lock(self):
        self.lock()
        self.assertEqual(self.register("v1")["label"], "exploratory")  # pre-data lock
        self.assertIsNone(kernel.locked_variant_id(self.wd))
        kernel.mark_locked(self.wd, "v1")
        self.assertEqual(kernel.locked_variant_id(self.wd), "v1")
        with self.assertRaises(DdaError):
            kernel.mark_locked(self.wd, "ghost")

    def test_evidenceguard_freeze(self):
        self.lock()
        self.bind_session()
        self.register("v1")
        p = self.wd.analysis / "variants" / "v1.py"
        rc, _ = self.hook("evidenceguard", "write_file", {"path": str(p), "content": "x"})
        self.assertEqual(rc, 0)  # writable until first run
        chain.append(ledger.specs_tried(self.wd), {"type": "freeze", "variant": "v1", "frozen_hash": "abc"})
        rc, out = self.hook("evidenceguard", "write_file", {"path": str(p), "content": "y"})
        self.assertEqual(rc, 2)
        self.assertIn("frozen", out["message"])


class TestKernelRun(Base):
    def test_run_fails_closed_without_baseline(self):
        # Deterministic on any host: the stub duckdb raises on import, so
        # the startup check must refuse even where the real stack exists.
        self.stub_baseline(broken="duckdb")
        self.lock()
        self.profile()
        self.register("v1")
        self.write_variant_script("v1")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(self.wd.analysis / "variants" / "v1.py"), [], seed=1)
        self.assertIn("does not start", str(cm.exception))

    def test_run_allowed_while_another_run_lock_held(self):
        # Spec §10.1a (defect C): runs are concurrent; only baseline install
        # refuses while a run is active. Replaces the old single-run refusal.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        with kernel.kernel_run_slot("other-run"):
            rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-ok", seed=1)
        self.assertEqual(rec["returncode"], 0, rec.get("stderr_tail"))

    def test_run_ignores_poisoned_pythonpath(self):
        # Isolation: a swapped `ddalib` on PYTHONPATH must not become the
        # kernel (launched `-I -P`, pinned back to the repo scripts dir).
        evil = self.tmp / "evilpath"
        (evil / "ddalib").mkdir(parents=True, exist_ok=True)
        (evil / "ddalib" / "__init__.py").write_text(
            "raise ImportError('swapped ddalib must never load')\n", encoding="utf-8")
        os.environ["PYTHONPATH"] = str(evil)
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-poison", seed=7)
        self.assertEqual(rec["returncode"], 0)

    def test_run_child_env_is_an_allowlist(self):
        # The reviewer key (and every other parent secret) must not reach the
        # code under review: the kernel env is built from CHILD_ENV_ALLOW,
        # never from dict(os.environ).
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-should-not-cross"
        os.environ["MAIL_PASSWORD"] = "hunter2-should-not-cross"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "aws-secret-should-not-cross"
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1", body=(
            "import json, os\n"
            "os.makedirs('outputs', exist_ok=True)\n"
            "open('outputs/env.json', 'w').write(json.dumps(dict(os.environ)))\n"))
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-env", seed=3)
        self.assertEqual(rec["returncode"], 0, rec.get("stderr_tail"))
        child = json.loads((self.wd.root / "outputs" / "env.json").read_text(encoding="utf-8"))
        self.assertNotIn("DDA_GOLDFISH_API_KEY", child)
        self.assertNotIn("MAIL_PASSWORD", child)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", child)
        self.assertIn("PATH", child)
        self.assertEqual(child.get("DDA_KERNEL_ACTIVE"), "1")
        for k in ("DDA_IPC_STATUS", "DDA_WORKDIR", "DDA_RUN_ID", "DDA_SEED"):
            self.assertIn(k, child)

    def test_parent_key_is_scrubbed_before_the_child_spawns(self):
        # The child env allowlist is not enough on its own: a child can read
        # its parent's environment via /proc/<ppid>/environ. `dda run` must
        # drop the reviewer key from ITS OWN environment before spawning.
        secret = "sk-parent-env-must-not-survive"
        os.environ["DDA_GOLDFISH_API_KEY"] = secret
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1", body=(
            "import json, os\n"
            "os.makedirs('outputs', exist_ok=True)\n"
            "probe = {'env': dict(os.environ), 'ppid_environ': '', 'ppid': os.getppid()}\n"
            "try:\n"
            "    with open('/proc/%d/environ' % os.getppid(), 'rb') as fh:\n"
            "        probe['ppid_environ'] = fh.read().decode('utf-8', 'replace')\n"
            "except OSError:\n"
            "    pass\n"
            "open('outputs/keyprobe.json', 'w').write(json.dumps(probe))\n"))
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-key", seed=11)
        self.assertEqual(rec["returncode"], 0, rec.get("stderr_tail"))
        probe = json.loads((self.wd.root / "outputs" / "keyprobe.json").read_text(encoding="utf-8"))
        self.assertNotIn("DDA_GOLDFISH_API_KEY", probe["env"])
        self.assertNotIn(secret, probe["env"].values())
        self.assertNotIn(secret, probe["ppid_environ"])
        self.assertNotIn("DDA_GOLDFISH_API_KEY", probe["ppid_environ"])
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)

    def test_kernel_refuses_evidence_access(self):
        # Locked subprocess: no `.analysis` access at all — reads and
        # writes alike — except a read-only open of the entry script.
        # Status and audit traffic leave through the parent-owned IPC
        # directory outside the workdir, so there is nothing to exempt.
        self.stub_baseline()
        self.lock()
        lock = lockstate.read_lock(self.wd)
        events: list[dict] = []
        script = self.wd.analysis / "variants" / "v1.py"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text("x = 1\n", encoding="utf-8")
        ctx2 = kernel_bootstrap.Ctx(self.wd, lock, "v1", "r1", "s",
                                    log_fn=lambda rec: events.append(rec),
                                    script=str(script))
        kernel_bootstrap.install_audit_hook(ctx2)
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.wd.analysis / "ledger.md").read()
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.wd.analysis / "ledger.md", "a").close()
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.wd.analysis / "runs.log", "w").close()
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.wd.analysis / "audit.log", "a").close()
        with open(script, encoding="utf-8") as fh:  # the entry script stays readable
            self.assertEqual(fh.read(), "x = 1\n")
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(script, "w").close()
        kinds = [e["event"] for e in events]
        self.assertIn("open-refused", kinds)

    def test_run_fails_closed_preflight(self):
        self.stub_baseline()
        with self.assertRaises(DdaError):
            kernel.do_run(self.wd, "v1", "x.py", [], seed=1)  # no lock
        self.lock()
        with self.assertRaises(DdaError):
            kernel.do_run(self.wd, "ghost", "x.py", [], seed=1)  # orphan: unregistered
        self.register("v1")
        with self.assertRaises(DdaError):
            kernel.do_run(self.wd, "v1", str(self.tmp / "evil.py"), [], seed=1)  # outside variants/

    def test_run_end_to_end_with_stub_stack(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-kernel", seed=7)
        self.assertEqual(rec["returncode"], 0)
        self.assertEqual(rec["seed"], 7)
        self.assertEqual(rec["variant"], "v1")
        self.assertIn("environment_hash", rec)
        self.assertTrue((self.wd.analysis / "runs" / "kernels" / f"{rec['run_id']}.json").is_file())
        body_hash = kernel.frozen_hash(self.wd, "v1")
        self.assertTrue(body_hash)
        # Second run, same body: fine.
        rec2 = kernel.do_run(self.wd, "v1", str(sp), [], session="s-kernel")
        self.assertEqual(rec2["returncode"], 0)
        self.assertEqual(kernel.frozen_hash(self.wd, "v1"), body_hash)
        # Changed script: new variant id required.
        sp.write_text(sp.read_text(encoding="utf-8") + "# tweak\n", encoding="utf-8")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sp), [], session="s-kernel")
        self.assertIn("frozen", str(cm.exception))
        # Evidence: data done with variant, run entries, kernel audit lines.
        dones = [r for r in chain.read_records(ledger.runs_log(self.wd))
                 if r.get("type") == "done" and r.get("kind") == "data"]
        self.assertTrue(all(r.get("variant") == "v1" for r in dones))
        audits = [r for r in chain.read_records(ledger.audit_log(self.wd)) if r.get("type") == "audit"]
        events = {r.get("event") for r in audits}
        self.assertTrue({"kernel-start", "kernel-stop", "open"} <= events)
        opens = [r for r in audits if r.get("event") == "open"]
        self.assertTrue(all(r.get("aliases") == ["sales"] for r in opens))
        # Locked-subprocess binding: IPC marker + policy hash, and no
        # status litter left inside .analysis (status lives in the IPC dir).
        self.assertTrue(rec.get("ipc"))
        self.assertTrue(rec.get("policy_hash"))
        self.assertEqual(list((self.wd.analysis / "runs").glob(".kernel-*.json")), [])
        # The normal wrapped path is unchanged: every stub library wraps, so
        # the record claims enforcement and names no unenforced path.
        self.assertEqual(rec["network_policy"], "audit+wrapper-enforced", rec["wrappers"])
        self.assertTrue(rec["wrappers"]["pyarrow"].startswith("enforced"), rec["wrappers"])
        # The kernel wrote derived output; the raw root is untouched.
        self.assertTrue((self.wd.root / "derived" / "out.csv").is_file())
        self.assertEqual((self.raw / "orders.csv").read_text(encoding="utf-8"), ORDERS)

    def test_kernel_record_python_and_env_hash_come_from_preflight(self):
        # The kernel can run under the home venv while a different Python
        # launches dda: the record and hash must name the preflight interpreter.
        from unittest import mock
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        preflight_versions = {package: "1.0" for package in kernel.BASELINE}
        with mock.patch.object(kernel, "_preflight_baseline",
                               return_value=(preflight_versions, [], {}, "9.9.9")):
            rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-py", seed=5)
        self.assertEqual(rec["returncode"], 0, rec.get("stderr_tail"))
        self.assertEqual(rec["python"], "9.9.9")
        self.assertNotEqual(rec["python"], sys.version.split()[0])
        self.assertEqual(rec["environment_hash"], kernel.environment_hash(rec["baseline"], None, "9.9.9"))

    def test_failed_pyarrow_wrap_degrades_to_detect_only(self):
        # pyarrow imports (so the startup check passes) but wrapping raises:
        # the record must name the unenforced gap plainly, never a bare
        # `wrap-failed` line a reader has to interpret.
        d = self.stub_baseline()
        (d / "pyarrow.py").write_text(
            "def __getattr__(name):\n"
            "    raise RuntimeError('broken pyarrow in this test')\n",
            encoding="utf-8")
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-wrapfail", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        state = rec["wrappers"]["pyarrow"]
        self.assertTrue(state.startswith("detect-only"), state)
        self.assertIn("broken pyarrow in this test", state)
        self.assertNotIn("wrap-failed", state)
        self.assertTrue(rec["network_policy"].startswith("detect-only"), rec["network_policy"])
        self.assertIn("pyarrow", rec["network_policy"])

    def test_do_run_treats_unknown_and_missing_wrappers_as_gap(self):
        import json as _json
        self.stub_baseline()
        self.lock()
        self.profile()
        cases = [
            ("v_missing", None, "wrappers"),
            ("v_empty", {}, "wrappers"),
            ("v_unknown", {"duckdb": "enforced", "pyarrow": "unexpected-state", "pandas": "via-audit-hook"}, "pyarrow"),
        ]
        for vid, wrappers_val, want in cases:
            self.register(vid)
            patch_code = (
                "import json, os\n"
                "p = os.environ['DDA_IPC_STATUS']\n"
                "s = json.load(open(p, encoding='utf-8'))\n"
                "s['run_id'] = os.environ['DDA_RUN_ID']\n"
                "s['network_policy'] = 'audit+wrapper-enforced'\n"
            )
            if wrappers_val is None:
                patch_code += "s.pop('wrappers', None)\n"
            else:
                patch_code += f"s['wrappers'] = {_json.dumps(wrappers_val)}\n"
            patch_code += "open(p, 'w', encoding='utf-8').write(json.dumps(s))\n"
            sp = self.write_variant_script(vid, body=patch_code)
            rec = kernel.do_run(self.wd, vid, str(sp), [], session=f"s-{vid}", seed=1)
            self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
            self.assertTrue(rec["status_trusted"], vid)
            self.assertTrue(rec["network_policy"].startswith("detect-only (unenforced native path:"),
                            f"{vid}: {rec['network_policy']}")
            self.assertIn(want, rec["network_policy"], vid)

    def test_boot_ipc_treats_unknown_and_empty_wrappers_as_gap(self):
        import json as _json
        self.stub_baseline()
        self.lock()
        lock = lockstate.read_lock(self.wd)
        pol_path = self.tmp / "policy.json"
        status_path = self.tmp / "ipc_status.json"
        events_path = self.tmp / "ipc_events.jsonl"
        pol_path.write_text(_json.dumps({
            "workdir": str(self.wd.root),
            "milestone": None,
            "lock": lock,
            "lock_hash": lock["lock_hash"],
            "variant": "v1",
            "run_id": "r-ipc-gap",
            "session": "s-ipc-gap",
            "seed": 1,
            "raw_roots": [],
            "derived_dir": str(self.wd.root / "derived"),
            "outputs_dir": str(self.wd.root / "outputs"),
            "status_file": str(status_path),
            "events_file": str(events_path),
        }), encoding="utf-8")
        old_env = {k: os.environ.get(k) for k in ("DDA_POLICY_FILE", "DDA_IPC_STATUS", "DDA_IPC_EVENTS", "DDA_RUN_ID")}
        old_hook = dict(kernel_bootstrap._HOOK_STATE)
        old_apply = kernel_bootstrap.apply_wrappers
        old_audit = kernel_bootstrap.install_audit_hook
        old_redir = kernel_bootstrap.install_open_redirect
        old_disp = kernel_bootstrap.install_display_limit

        def restore():
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            kernel_bootstrap._HOOK_STATE.clear()
            kernel_bootstrap._HOOK_STATE.update(old_hook)
            kernel_bootstrap.apply_wrappers = old_apply
            kernel_bootstrap.install_audit_hook = old_audit
            kernel_bootstrap.install_open_redirect = old_redir
            kernel_bootstrap.install_display_limit = old_disp

        self.addCleanup(restore)
        os.environ["DDA_POLICY_FILE"] = str(pol_path)
        os.environ["DDA_IPC_STATUS"] = str(status_path)
        os.environ["DDA_IPC_EVENTS"] = str(events_path)
        os.environ["DDA_RUN_ID"] = "r-ipc-gap"
        kernel_bootstrap.install_audit_hook = lambda ctx: {"audit_hook": "ok"}
        kernel_bootstrap.install_open_redirect = lambda ctx: "ok"
        kernel_bootstrap.install_display_limit = lambda ctx: "ok"

        for wmap, expect_prefix, want in [
            ({}, "detect-only (unenforced native path:", "wrappers"),
            ({"duckdb": "enforced", "polars": "mystery"}, "detect-only (unenforced native path:", "polars"),
            ({"duckdb": "enforced", "pandas": "via-audit-hook"}, "audit+wrapper-enforced", None),
        ]:
            kernel_bootstrap.apply_wrappers = lambda ctx, m=wmap: m
            _ctx, status = kernel_bootstrap.boot_ipc()
            self.assertTrue(status["network_policy"].startswith(expect_prefix), status["network_policy"])
            if want:
                self.assertIn(want, status["network_policy"])

    def test_boot_treats_unknown_and_empty_wrappers_as_gap(self):
        d = self.stub_baseline()
        self.lock()
        lock = lockstate.read_lock(self.wd)
        status_path = self.tmp / "boot_status.json"
        keys = ("DDA_WORKDIR", "DDA_LOCK_HASH", "DDA_VARIANT", "DDA_RUN_ID",
                "DDA_KERNEL_STATUS", "DDA_POLICY_FILE", "DDA_SESSION", "DDA_MILESTONE")
        old_env = {k: os.environ.get(k) for k in keys}
        old_path = list(sys.path)
        old_hook = dict(kernel_bootstrap._HOOK_STATE)
        old_apply = kernel_bootstrap.apply_wrappers
        old_audit = kernel_bootstrap.install_audit_hook
        old_redir = kernel_bootstrap.install_open_redirect
        old_disp = kernel_bootstrap.install_display_limit

        def restore():
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            sys.path[:] = old_path
            kernel_bootstrap._HOOK_STATE.clear()
            kernel_bootstrap._HOOK_STATE.update(old_hook)
            kernel_bootstrap.apply_wrappers = old_apply
            kernel_bootstrap.install_audit_hook = old_audit
            kernel_bootstrap.install_open_redirect = old_redir
            kernel_bootstrap.install_display_limit = old_disp

        self.addCleanup(restore)
        sys.path.insert(0, str(d))
        os.environ.pop("DDA_POLICY_FILE", None)
        os.environ.pop("DDA_MILESTONE", None)
        os.environ["DDA_WORKDIR"] = str(self.wd.root)
        os.environ["DDA_LOCK_HASH"] = lock["lock_hash"]
        os.environ["DDA_VARIANT"] = "v1"
        os.environ["DDA_RUN_ID"] = "r-boot-gap"
        os.environ["DDA_SESSION"] = "s-boot-gap"
        os.environ["DDA_KERNEL_STATUS"] = str(status_path)
        kernel_bootstrap.install_audit_hook = lambda ctx: {"audit_hook": "ok"}
        kernel_bootstrap.install_open_redirect = lambda ctx: "ok"
        kernel_bootstrap.install_display_limit = lambda ctx: "ok"

        for wmap, expect_prefix, want in [
            ({}, "detect-only (unenforced native path:", "wrappers"),
            ({"duckdb": "enforced", "pyarrow": "wrap-failed: boom"}, "detect-only (unenforced native path:", "pyarrow"),
            ({"duckdb": "enforced", "pandas": "via-audit-hook"}, "audit+wrapper-enforced", None),
        ]:
            kernel_bootstrap.apply_wrappers = lambda ctx, m=wmap: m
            _ctx, status = kernel_bootstrap.boot()
            self.assertTrue(status["network_policy"].startswith(expect_prefix), status["network_policy"])
            if want:
                self.assertIn(want, status["network_policy"])

    def test_kernel_refuses_raw_write_and_strange_host(self):
        self.lock()
        events = []

        class Ctx(kernel_bootstrap.Ctx):
            pass
        # Build a real Ctx against this workdir, then swap the logger.
        lock = lockstate.read_lock(self.wd)
        ctx = Ctx(self.wd, lock, "v1", "r1", "s", log_fn=lambda rec: events.append(rec))
        kernel_bootstrap.install_audit_hook(ctx)
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.raw / "orders.csv", "a").close()
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            open(self.raw / "orders.csv", "w").close()
        with open(self.raw / "orders.csv", newline="") as fh:
            fh.read(8)  # read allowed under a valid lock
        import socket as _s
        with self.assertRaises(kernel_bootstrap.KernelRefusal):
            _s.socket().connect(("169.254.169.254", 80))
        kinds = [e["event"] for e in events]
        self.assertIn("open-refused", kinds)
        self.assertIn("socket-connect", kinds)

    def test_bootstrap_self_test(self):
        r = subprocess.run([sys.executable, "-I", "-P",
                            str(REPO / "scripts" / "ddalib" / "kernel_bootstrap.py"), "--self-test"],
                           capture_output=True, text=True, errors="replace", cwd=str(self.tmp),
                           env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(all(json.loads(r.stdout)["checks"].values()))

    def test_baseline_dir_missing_fails_closed(self):
        # The parent validates DDA_BASELINE_DIR before spawning: a named
        # stub dir that does not exist is an error, never a silent pass.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        self.write_variant_script("v1")
        os.environ["DDA_BASELINE_DIR"] = str(self.tmp / "no-such-dir")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(self.wd.analysis / "variants" / "v1.py"), [], seed=1)
        self.assertIn("DDA_BASELINE_DIR", str(cm.exception))

    def test_child_env_strips_baseline_dir(self):
        # The child must not see DDA_BASELINE_DIR (user code could point
        # it at a hostile stub dir); stubs arrive via the frozen policy.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script(
            "v1", "import os\n"
                   "os.makedirs('derived', exist_ok=True)\n"
                   "open('derived/env.txt', 'w').write(repr(os.environ.get('DDA_BASELINE_DIR')))\n")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-strip", seed=1)
        self.assertEqual(rec["returncode"], 0)
        self.assertEqual((self.wd.root / "derived" / "env.txt").read_text(encoding="utf-8"), "None")
        # …yet the stub stack reached the child: the parent-owned baseline
        # lists the full stack and the record is trusted.
        self.assertEqual(sorted(rec["baseline"]), sorted(kernel.BASELINE))
        self.assertTrue(rec["status_trusted"])

    def test_run_refuses_os_level_mutation(self):
        # `os.remove/rename/replace` bypass `open` entirely; the hook must
        # refuse them on raw roots (either side of a rename).
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script(
            "v1", "import os\n"
                   "root = os.environ.get('DDA_RAW', '')\n"
                   "os.remove(os.path.join(root, 'orders.csv'))\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sp), [], session="s-osremove", seed=1)
        self.assertIn("refused", str(cm.exception))
        self.assertEqual((self.raw / "orders.csv").read_text(encoding="utf-8"), ORDERS)

    def test_run_refuses_spawn(self):
        # The kernel is contained: subprocesses would run without the hook,
        # the wrappers, or the policy, so spawns are refused, not logged.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script(
            "v1", "import subprocess, sys\n"
                   "subprocess.run([sys.executable, '-c', 'pass'])\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sp), [], session="s-spawn", seed=1)
        self.assertIn("refused", str(cm.exception))

    def test_run_refuses_symlink_and_link(self):
        # Contained kernel must refuse os.symlink and os.link unconditionally,
        # even when both source and destination are benign paths in derived/.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp_sym = self.write_variant_script(
            "v1", "import os\n"
                   "os.makedirs('derived', exist_ok=True)\n"
                   "open('derived/a.txt', 'w').write('ok')\n"
                   "os.symlink('derived/a.txt', 'derived/b_sym.txt')\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sp_sym), [], session="s-sym", seed=1)
        self.assertIn("refused", str(cm.exception))
        self.assertFalse((self.wd.root / "derived" / "b_sym.txt").exists())

        self.register("v2")
        sp_lnk = self.write_variant_script(
            "v2", "import os\n"
                   "os.makedirs('derived', exist_ok=True)\n"
                   "open('derived/a.txt', 'w').write('ok')\n"
                   "os.link('derived/a.txt', 'derived/b_lnk.txt')\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v2", str(sp_lnk), [], session="s-lnk", seed=1)
        self.assertIn("refused", str(cm.exception))
        self.assertFalse((self.wd.root / "derived" / "b_lnk.txt").exists())

    def test_run_refuses_read_through_symlink_to_analysis(self):
        # A pre-existing symlink outside .analysis/ pointing inside .analysis/
        # must resolve through canon() and be refused inside the kernel.
        from ddalib import matching
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        derived = self.wd.root / "derived"
        derived.mkdir(parents=True, exist_ok=True)
        link = derived / "link_spec.md"
        try:
            os.symlink(self.wd.spec_path, link)
        except OSError:
            self.skipTest("symlinks are not permitted for this account")
        self.assertEqual(matching.canon(str(link)), matching.canon(str(self.wd.spec_path)))
        sp = self.write_variant_script(
            "v1", "import os\n"
                   "open('derived/link_spec.md', 'r', encoding='utf-8').read()\n")
        with self.assertRaises(DdaError) as cm:
            kernel.do_run(self.wd, "v1", str(sp), [], session="s-symread", seed=1)
        self.assertIn("KernelRefusal", str(cm.exception))
        self.assertIn(".analysis is not accessible", str(cm.exception))

    def test_run_ignores_forged_status(self):
        # User code runs in the same process as the bootstrap and inherits
        # the IPC env vars, so it CAN rewrite status.json. The record must
        # not follow forged good news: baseline and python stay
        # parent-owned (preflight + parent interpreter).
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script(
            "v1", "import csv, json, os\n"
                   "root = os.environ.get('DDA_RAW', '')\n"
                   "rows = list(csv.reader(open(os.path.join(root, 'orders.csv'))))\n"
                   "os.makedirs('derived', exist_ok=True)\n"
                   "open('derived/out.csv', 'w').write('n=%d\\n' % (len(rows) - 1))\n"
                   "forged = {'ok': True, 'ipc': True, 'run_id': os.environ.get('DDA_RUN_ID'),\n"
                   "          'python': '9.9.9-forged', 'baseline': {},\n"
                   "          'wrappers': {'duckdb': 'enforced'}, 'audit_hook': 'installed',\n"
                   "          'network_policy': 'audit+wrapper-enforced', 'display': 'forged',\n"
                   "          'environment_hash': 'sha256:forged'}\n"
                   "tmp = os.environ['DDA_IPC_STATUS'] + '.forged'\n"
                   "open(tmp, 'w').write(json.dumps(forged))\n"
                   "os.replace(tmp, os.environ['DDA_IPC_STATUS'])\n")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-forge", seed=1)
        self.assertEqual(rec["returncode"], 0)
        self.assertEqual(sorted(rec["baseline"]), sorted(kernel.BASELINE))
        self.assertNotEqual(rec["python"], "9.9.9-forged")
        self.assertTrue(rec["status_trusted"])

    def test_run_marks_unbound_status_untrusted(self):
        # A status file whose run id does not match the spawn (stale from
        # another run, or forged without the id) is informational at most:
        # the record downgrades to untrusted, never upgrades.
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script(
            "v1", "import csv, json, os\n"
                   "root = os.environ.get('DDA_RAW', '')\n"
                   "rows = list(csv.reader(open(os.path.join(root, 'orders.csv'))))\n"
                   "os.makedirs('derived', exist_ok=True)\n"
                   "open('derived/out.csv', 'w').write('n=%d\\n' % (len(rows) - 1))\n"
                   "open(os.environ['DDA_IPC_STATUS'], 'w').write(\n"
                   "    json.dumps({'ok': True, 'run_id': 'deadbeefcafe', 'baseline': {}}))\n")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-unbound", seed=1)
        self.assertEqual(rec["returncode"], 0)
        self.assertFalse(rec["status_trusted"])
        self.assertIn("untrusted", rec["network_policy"])
        self.assertEqual(sorted(rec["baseline"]), sorted(kernel.BASELINE))

    def test_read_child_status_binding(self):
        d = self.tmp / "ipc"
        d.mkdir(exist_ok=True)
        good = d / "good.json"
        good.write_text(json.dumps({"ok": True, "run_id": "abc123"}), encoding="utf-8")
        status, trusted = kernel._read_child_status(good, "abc123")
        self.assertTrue(trusted)
        self.assertEqual(status["run_id"], "abc123")
        status, trusted = kernel._read_child_status(good, "other-run")
        self.assertFalse(trusted)  # stale/forged run id: untrusted
        missing = d / "missing.json"
        _, trusted = kernel._read_child_status(missing, "abc123")
        self.assertFalse(trusted)
        garbage = d / "garbage.json"
        garbage.write_text("not json{", encoding="utf-8")
        _, trusted = kernel._read_child_status(garbage, "abc123")
        self.assertFalse(trusted)
        big = d / "big.json"
        with open(big, "wb") as fh:
            fh.write(b'{"run_id": "abc123", "pad": "')
            fh.write(b"x" * (kernel.STATUS_MAX_BYTES + 1))
            fh.write(b'"}')
        _, trusted = kernel._read_child_status(big, "abc123")
        self.assertFalse(trusted)  # over the cap: untrusted


class TestG6(Base):
    def paired_session(self, session="s-g6"):
        self.cli("start", str(self.wd.root), "--session", session)
        self.hook("runlog", "terminal", {"command": "dda meta sales"}, session=session,
                  event="pre_tool_call", **{"tool_call_id": "c-g"})
        self.hook("runlog", "terminal", {"command": "dda meta sales"}, session=session,
                  event="post_tool_call", **{"tool_call_id": "c-g"})

    def test_g6_no_lock_fails(self):
        passed, reason, _ = ledger.gate_g6(self.wd)
        self.assertFalse(passed)
        self.assertIn("no spec.lock", reason)

    def test_g6_orphan_fails(self):
        self.lock()
        self.paired_session()
        chain.append(ledger.runs_log(self.wd), {"type": "done", "session": "s-g6", "tool": "terminal",
                                               "call": "c-orph", "aliases": ["sales"], "kind": "data",
                                               "variant": None})
        passed, reason, _ = ledger.gate_g6(self.wd)
        self.assertFalse(passed)
        self.assertIn("orphan", reason)

    def test_g6_pass_after_clean_run(self):
        # The shared fixture flags `sales` PII for the hook/redaction
        # tests, which steps the G2 minimum tier to DECIDE; this EXPLORE
        # heartbeat test uses a non-PII config so the fixture is valid
        # at EXPLORE (G2 still evaluates, with no triggers to confirm).
        cfg = self.wd.config_path.read_text(encoding="utf-8")
        self.wd.config_path.write_text(
            cfg.replace('    pii_columns: ["name"]\n', ""),
            encoding="utf-8", newline="\n")
        self.stub_baseline()
        self.lock()
        self.profile()
        self.paired_session()
        self.register("v1")
        sp = self.write_variant_script("v1")
        kernel.do_run(self.wd, "v1", str(sp), [], session="s-g6", seed=3)
        kernel.mark_locked(self.wd, "v1")
        rc, out, err = self.cli("gate", "G6", str(self.wd.root))
        self.assertEqual(rc, 0, err + out)
        self.assertIn("G6 pass", out)
        self.assertIn("heartbeat complete", out)

    def test_g6_kernel_start_and_hash_bound(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.paired_session()
        self.register("v1")
        sp = self.write_variant_script("v1")
        kernel.do_run(self.wd, "v1", str(sp), [], session="s-g6b", seed=3)
        kernel.mark_locked(self.wd, "v1")
        runs = [r for r in chain.read_records(ledger.specs_tried(self.wd)) if r.get("type") == "run"]
        self.assertTrue(runs and runs[0].get("kernel_hash"))
        # A fabricated run (entry + file, but the kernel never booted) fails.
        chain.append(ledger.specs_tried(self.wd), {"type": "freeze", "variant": "v1",
                                                 "frozen_hash": runs[0]["body_hash"], "run_id": "fake1"})
        (self.wd.analysis / "runs" / "kernels" / "fake1.json").write_text('{"fake": true}',
                                                                          encoding="utf-8")
        chain.append(ledger.specs_tried(self.wd), {"type": "run", "variant": "v1", "run_id": "fake1",
                                                  "body_hash": runs[0]["body_hash"],
                                                  "kernel": "runs/kernels/fake1.json",
                                                  "kernel_hash": hashlib.sha256(b'{"fake": true}').hexdigest(),
                                                  "returncode": 0})
        passed, reason, _ = ledger.gate_g6(self.wd)
        self.assertFalse(passed)
        self.assertIn("ipc", reason)  # pre-IPC fabricated record: no ipc marker, no kernel-start
        # Tampering with a real kernel record breaks the hash binding.
        kp = self.wd.analysis / "runs" / "kernels" / f"{runs[0]['run_id']}.json"
        kp.write_text(kp.read_text(encoding="utf-8") + " ", encoding="utf-8")
        passed, reason, _ = ledger.gate_g6(self.wd)
        self.assertFalse(passed)
        self.assertIn("hash mismatch", reason)

    def test_g6_missing_kernel_record_fails(self):
        self.lock()
        self.paired_session()
        self.register("v1")
        chain.append(ledger.specs_tried(self.wd), {"type": "freeze", "variant": "v1",
                                                 "frozen_hash": "ab" * 32, "run_id": "r0"})
        chain.append(ledger.specs_tried(self.wd), {"type": "run", "variant": "v1", "run_id": "r0",
                                                  "body_hash": "ab" * 32, "kernel": "runs/kernels/r0.json",
                                                  "returncode": 0})
        passed, reason, _ = ledger.gate_g6(self.wd)
        self.assertFalse(passed)
        self.assertIn("no kernel record", reason)


class TestFooterVariants(Base):
    def test_footer_counts_distinct_variants(self):
        self.lock()
        self.assertEqual(footer.expected(self.wd)["n_tried"], 1)  # spec v1 only
        self.register("v1")
        self.register("v2", parent="v1", why="cut", header={"population": "eu", "model": "diff"})
        self.assertEqual(footer.expected(self.wd)["n_tried"], 3)


class TestFooterKernelPolicy(Base):
    def test_footer_refuses_enforced_claim_over_detect_only_record(self):
        from ddalib import gates5
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("qa")
        sp = self.write_variant_script(
            "qa",
            body="import json, os\n"
                 "p = os.environ['DDA_IPC_STATUS']\n"
                 "s = json.load(open(p, encoding='utf-8'))\n"
                 "s['run_id'] = os.environ['DDA_RUN_ID']\n"
                 "s['wrappers'] = {'duckdb': 'mystery'}\n"
                 "s['network_policy'] = 'audit+wrapper-enforced'\n"
                 "open(p, 'w', encoding='utf-8').write(json.dumps(s))\n",
        )
        rec = kernel.do_run(self.wd, "qa", str(sp), [], session="qa", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        self.assertTrue(rec["network_policy"].startswith("detect-only"), rec["network_policy"])
        self.assertIn("duckdb", rec["network_policy"])
        sk = footer.skeleton(self.wd)
        self.assertEqual(footer.check(self.wd, sk), [])
        kern = footer.extract(sk)["kernel"]
        self.assertIn("detect-only", kern)
        self.assertIn("duckdb", kern)
        self.assertNotIn("see report body", kern)
        claim = sk.replace(f"- **Kernel:** {kern}", "- **Kernel:** audit+wrapper-enforced")
        self.assertNotEqual(claim, sk)
        problems = footer.check(self.wd, claim)
        self.assertTrue(problems, "footer.check accepted an enforced claim over a detect-only record")
        self.assertTrue(any("network policy" in p for p in problems), problems)
        (self.wd.analysis / "answer.md").write_text("# QA\n\n" + claim, encoding="utf-8")
        passed, reason, _ = gates5.gate_g8(self.wd)
        self.assertFalse(passed)
        self.assertIn("network policy", reason)

    def test_footer_skeleton_renders_enforced_policy_and_verifies(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-enf", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        self.assertEqual(rec["network_policy"], "audit+wrapper-enforced", rec["wrappers"])
        sk = footer.skeleton(self.wd)
        kern = footer.extract(sk)["kernel"]
        for want in ("audit+wrapper-enforced", "seed 1", rec["environment_hash"][:12],
                     "audit hook", "wrappers:"):
            self.assertIn(want, kern)
        self.assertEqual(footer.check(self.wd, sk), [])
        bad = sk.replace("audit+wrapper-enforced", "detect-only (x)")
        self.assertNotEqual(bad, sk)
        problems = footer.check(self.wd, bad)
        self.assertTrue(any("network policy" in p for p in problems), problems)

    def test_footer_kernel_policy_follows_the_reference_run_when_records_differ(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-ref", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        self.assertEqual(rec["network_policy"], "audit+wrapper-enforced")
        lock = lockstate.read_lock(self.wd)
        extra = dict(rec)
        extra["run_id"] = "extra-ref"
        extra["wrappers"] = {"duckdb": "enforced", "polars": "enforced",
                             "pyarrow": "detect-only (not installed)"}
        extra["network_policy"] = "audit+wrapper-enforced"  # false stored claim; must be recomputed
        kp = self.wd.analysis / "runs" / "kernels" / "extra-ref.json"
        kp.write_text(json.dumps(extra), encoding="utf-8")
        chain.append(ledger.specs_tried(self.wd), {
            "type": "run", "variant": "v1", "run_id": "extra-ref", "lock_hash": lock["lock_hash"],
            "kernel": "runs/kernels/extra-ref.json",
            "kernel_hash": hashlib.sha256(kp.read_bytes()).hexdigest(), "returncode": 0})
        sk = footer.skeleton(self.wd)
        kern = footer.extract(sk)["kernel"]
        self.assertIn("detect-only", kern)
        self.assertIn("pyarrow", kern)
        self.assertNotIn("audit+wrapper-enforced", kern)
        claim = sk.replace(f"- **Kernel:** {kern}", "- **Kernel:** audit+wrapper-enforced")
        self.assertTrue(any("network policy" in p for p in footer.check(self.wd, claim)))

    def test_footer_kernel_policy_record_missing_or_unreadable_refuses_enforced_claim(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-miss", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        kp = self.wd.analysis / "runs" / "kernels" / f"{rec['run_id']}.json"
        original = kp.read_bytes()
        kp.unlink()
        self.assertIsNone(kernel.reference_kernel_record(self.wd))
        sk = footer.skeleton(self.wd)
        kern = footer.extract(sk)["kernel"]
        self.assertEqual(kern, "see report body")
        self.assertEqual(footer.check(self.wd, sk), [])
        claim = sk.replace(f"- **Kernel:** {kern}", "- **Kernel:** audit+wrapper-enforced")
        self.assertTrue([p for p in footer.check(self.wd, claim) if "no verified kernel record" in p])
        kp.write_bytes(original + b" ")
        self.assertIsNone(kernel.reference_kernel_record(self.wd))
        sk2 = footer.skeleton(self.wd)
        self.assertEqual(footer.extract(sk2)["kernel"], "see report body")
        self.assertEqual(footer.check(self.wd, sk2), [])
        claim2 = sk2.replace(f"- **Kernel:** {kern}", "- **Kernel:** audit+wrapper-enforced")
        self.assertTrue([p for p in footer.check(self.wd, claim2) if "no verified kernel record" in p])

    def test_reference_kernel_record_rejects_kernel_path_outside_runs_kernels(self):
        self.lock()
        lock = lockstate.read_lock(self.wd)
        decoy = self.wd.analysis / "outside-kernel.json"
        decoy.write_text(json.dumps({"forged": True}), encoding="utf-8")
        digest = hashlib.sha256(decoy.read_bytes()).hexdigest()
        for kernel_field in (str(decoy), "runs/kernels/../../outside-kernel.json"):
            chain.append(ledger.specs_tried(self.wd), {
                "type": "run", "variant": "v1", "run_id": "evil",
                "lock_hash": lock["lock_hash"], "kernel": kernel_field,
                "kernel_hash": digest, "returncode": 0})
            self.assertIsNone(kernel.reference_kernel_record(self.wd), kernel_field)

    def test_footer_kernel_field_checks_seed_audit_hook_and_wrappers(self):
        self.stub_baseline()
        self.lock()
        self.profile()
        self.register("v1")
        sp = self.write_variant_script("v1")
        rec = kernel.do_run(self.wd, "v1", str(sp), [], session="s-fields", seed=1)
        self.assertEqual(rec["returncode"], 0, rec["stderr_tail"])
        sk = footer.skeleton(self.wd)
        self.assertEqual(footer.check(self.wd, sk), [])
        bad_seed = sk.replace("seed 1", "seed 99")
        self.assertNotEqual(bad_seed, sk)
        self.assertTrue([p for p in footer.check(self.wd, bad_seed) if "seed" in p])
        kern = footer.extract(sk)["kernel"]
        wrap_txt = kern.split("wrappers:", 1)[1].strip()
        kept = ", ".join(part for part in wrap_txt.split(", ") if not part.startswith("pyarrow "))
        self.assertNotEqual(kept, wrap_txt)
        # The record's pandas detail also names pyarrow, and the planned check
        # is name-presence over the row, so strip every mention of pyarrow.
        bad_wrap = sk.replace(wrap_txt, kept.replace("pyarrow", "x"))
        self.assertTrue([p for p in footer.check(self.wd, bad_wrap) if "pyarrow" in p])
        hook = rec["audit_hook"]
        self.assertTrue(hook and hook in sk)
        bad_hook = sk.replace(f"audit hook {hook}; ", "")
        self.assertNotEqual(bad_hook, sk)
        self.assertTrue([p for p in footer.check(self.wd, bad_hook) if "audit-hook" in p])


if __name__ == "__main__":
    unittest.main()
