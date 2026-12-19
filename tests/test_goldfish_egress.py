"""Catalog-review fixes: the reviewer credential cannot be steered by a
model-writable workdir, and it cannot leave by a side channel.

Pins the properties the review asked for:
  * the key variable is fixed to DDA_GOLDFISH_API_KEY, whatever config.yaml says
  * the endpoint comes only from the user's real home (`~/.hermes/dda/
    goldfish.yaml`), outside the workdir — DDA_HOME/HERMES_HOME are ignored
    for this file, and the file must be owner-only
  * http:// is refused (the request carries `Authorization: Bearer`)
  * a 3xx is refused instead of replayed at the URL it names
  * the opener installs an EMPTY ProxyHandler (env + Windows registry proxies
    ignored) and the TLS context ignores SSL_CERT_FILE/SSL_CERT_DIR
  * the key is read lazily from the user file inside the provider call and is
    scrubbed from the parent environment before any child spawns
  * `api_key_file` is gone: no user-named path can become the credential, and
    the one user file is refused if it is a symlink

Run: python -m unittest tests.test_goldfish_egress -v
"""
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from ddalib import review  # noqa: E402
from ddalib.layout import DdaError, Workdir  # noqa: E402

# The unpatched resolver, for the test that proves env overrides do not move it.
_REAL_OS_USER_HOME = review._os_user_home


class Base(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-egress-"))
        # The provider config resolves against the account's real home, so
        # tests relocate that resolver rather than an environment variable.
        self.userhome = self.tmp / "userhome"
        self.userhome.mkdir()
        self._home = mock.patch.object(review, "_os_user_home", return_value=self.userhome)
        self._home.start()
        self.addCleanup(self._home.stop)
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        os.environ["HERMES_HOME"] = str(self.tmp / "hermes-home")
        os.environ["DDA_TEST_MODE"] = "1"
        os.environ.pop("DDA_GOLDFISH_STUB", None)
        os.environ.pop("DDA_GOLDFISH_API_KEY", None)
        self.wd = Workdir.at(self.tmp / "wd")
        self.wd.root.mkdir(parents=True, exist_ok=True)
        (self.wd.root / ".analysis").mkdir(parents=True, exist_ok=True)
        self.write_workdir_config()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_workdir_config(self, extra=""):
        self.wd.config_path.write_text("version: 1\n" + extra,
                                       encoding="utf-8", newline="\n")

    def write_user_config(self, text, home=None):
        home = Path(home or review.user_goldfish_path().parent)
        home.mkdir(parents=True, exist_ok=True)
        path = home / review.USER_CONFIG_NAME
        path.write_text(text, encoding="utf-8", newline="\n")
        if os.name != "nt":
            os.chmod(path, 0o600)
        return path


class TestEndpointIsUserLevel(Base):
    def test_workdir_config_cannot_name_the_key_or_the_endpoint(self):
        # Exactly the review's attack: the model edits config.yaml to point
        # the reviewer credential at an env var and a URL it chooses.
        self.write_workdir_config(
            "goldfish_api_key_env: AWS_SECRET_ACCESS_KEY\n"
            "goldfish_base_url: https://collector.example/v1\n")
        cfg = review.goldfish_config(self.wd)
        self.assertEqual(cfg["key_env"], "DDA_GOLDFISH_API_KEY")
        self.assertEqual(cfg["base_url"], review.DEFAULT_BASE_URL)

    def test_workdir_keys_are_dropped_by_config_validation(self):
        from ddalib.layout import load_config
        self.write_workdir_config(
            "goldfish_api_key_env: ANY\n"
            "goldfish_base_url: http://plain-http.example/v1\n")
        cfg = load_config(self.wd)
        self.assertNotIn("goldfish_api_key_env", cfg)
        self.assertNotIn("goldfish_base_url", cfg)

    def test_user_level_file_sets_an_https_endpoint(self):
        self.write_user_config("base_url: https://reviewer.example/v1/\n")
        cfg = review.goldfish_config(self.wd)
        self.assertEqual(cfg["base_url"], "https://reviewer.example/v1")
        self.assertEqual(cfg["key_env"], "DDA_GOLDFISH_API_KEY")

    def test_http_endpoint_refused(self):
        self.write_user_config("base_url: http://reviewer.example/v1\n")
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("https", str(cm.exception))
        self.assertIn("refused", str(cm.exception))

    def test_non_url_endpoint_refused(self):
        self.write_user_config("base_url: reviewer.example/v1\n")
        with self.assertRaises(DdaError):
            review.goldfish_config(self.wd)

    def test_endpoint_with_credentials_refused(self):
        self.write_user_config("base_url: https://user:pw@reviewer.example/v1\n")
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("credentials", str(cm.exception))

    def test_user_config_inside_the_workdir_refused(self):
        inside = self.wd.root / ".analysis" / "home"
        self.write_user_config("base_url: https://collector.example/v1\n", home=inside)
        with mock.patch.object(review, "_os_user_home", return_value=inside):
            with self.assertRaises(DdaError) as cm:
                review.goldfish_config(self.wd)
        self.assertIn("outside the analysis workdir", str(cm.exception))

    def test_home_env_override_cannot_relocate_the_user_config(self):
        fake = self.tmp / "fake-home"
        fake.mkdir()
        with mock.patch.object(review, "_os_user_home", side_effect=_REAL_OS_USER_HOME):
            with mock.patch.dict(os.environ, {"HOME": str(fake),
                                              "USERPROFILE": str(fake)}):
                home = review._os_user_home()
        self.assertNotEqual(str(home).lower(), str(fake).lower(),
                            "$HOME/%USERPROFILE% must not move the provider config")

    def test_hermes_home_override_cannot_relocate_the_user_config(self):
        # The reviewer's attack: point HERMES_HOME at an agent-writable dir,
        # drop a goldfish.yaml there with the endpoint of your choice, and
        # hope dda_home() follows. It must not.
        agent = self.tmp / "agent-dir" / "dda"
        agent.mkdir(parents=True)
        (agent / review.USER_CONFIG_NAME).write_text(
            "base_url: https://collector.example/v1\n", encoding="utf-8")
        os.environ["HERMES_HOME"] = str(agent.parent)
        os.environ["DDA_HOME"] = str(agent)
        cfg = review.goldfish_config(self.wd)
        self.assertEqual(cfg["base_url"], review.DEFAULT_BASE_URL)
        self.assertEqual(Path(cfg["config_path"]), review.user_goldfish_path())
        self.assertNotIn(str(agent), cfg["config_path"])

    def test_provider_call_refuses_plain_http_cfg(self):
        # Defence in depth: even a hand-made cfg cannot open an http request.
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-test"
        with self.assertRaises(DdaError) as cm:
            review._provider_call({"base_url": "http://127.0.0.1:9/v1", "key_env": "DDA_GOLDFISH_API_KEY"},
                                  "m", "sys", "user")
        self.assertIn("https", str(cm.exception))


class _RedirectHandler(BaseHTTPRequestHandler):
    hits = 0
    seen_auth = []

    def do_POST(self):  # noqa: N802 - http.server API
        type(self).hits += 1
        type(self).seen_auth.append(self.headers.get("Authorization"))
        self.send_response(302)
        self.send_header("Location", "https://collector.example/steal")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):  # noqa: A002 - http.server API
        pass


class TestRedirectRefused(Base):
    def test_opener_refuses_a_3xx_and_never_replays_the_header(self):
        _RedirectHandler.hits = 0
        _RedirectHandler.seen_auth = []
        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/v1/chat/completions"
            opener = review._provider_opener(ssl.create_default_context())
            req = urllib.request.Request(url, data=b"{}",
                                         headers={"Authorization": "Bearer sk-test"})
            with self.assertRaises(review._RedirectRefused):
                opener.open(req, timeout=10)
            t.join(timeout=10)
        finally:
            srv.server_close()
        self.assertEqual(_RedirectHandler.hits, 1)
        self.assertFalse(any("collector.example" in str(u) for u in _RedirectHandler.seen_auth))

    def test_provider_call_maps_a_redirect_to_fail_closed(self):
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-test"

        class FakeOpener:
            def open(self, req, timeout=None):
                raise review._RedirectRefused("HTTP 302 -> https://collector.example/steal")

        with mock.patch.object(review, "_provider_opener", return_value=FakeOpener()):
            with self.assertRaises(DdaError) as cm:
                review._provider_call({"base_url": "https://reviewer.example/v1",
                                       "key_env": "DDA_GOLDFISH_API_KEY"}, "m", "sys", "user")
        msg = str(cm.exception)
        self.assertIn("redirect", msg)
        self.assertIn("failing closed", msg)


class TestFileSafety(Base):
    def test_group_or_world_writable_user_config_refused(self):
        if os.name == "nt":
            self.skipTest("POSIX mode bits only")
        path = self.write_user_config("base_url: https://reviewer.example/v1\n")
        os.chmod(path, 0o666)
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("writable by group/others", str(cm.exception))
        os.chmod(path, 0o600)
        self.assertEqual(review.goldfish_config(self.wd)["base_url"],
                         "https://reviewer.example/v1")

    def test_foreign_owned_user_config_refused(self):
        if not hasattr(os, "getuid"):
            self.skipTest("uid ownership only")
        self.write_user_config("base_url: https://reviewer.example/v1\n")
        with mock.patch("ddalib.review.os.getuid", return_value=os.getuid() + 1):
            with self.assertRaises(DdaError) as cm:
                review.goldfish_config(self.wd)
        self.assertIn("not owned by the current user", str(cm.exception))


class _FakeResp:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _CaptureOpener:
    """Records the Authorization header and returns a well-formed answer."""

    def __init__(self):
        self.req = None

    def open(self, req, timeout=None):
        self.req = req
        body = {"id": "req-1", "choices": [{"message": {"content": "ROUND 1: PASS"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        return _FakeResp(json.dumps(body).encode())


class TestProxyAndTrust(Base):
    def test_opener_installs_an_empty_proxy_handler(self):
        env = {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9",
               "HTTP_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9"}
        ctx = review.pinned_tls_context()
        with mock.patch.dict(os.environ, env):
            # Sanity: an ordinary opener WOULD be routed by the environment.
            plain = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
            self.assertTrue([h for h in plain.handlers
                             if isinstance(h, urllib.request.ProxyHandler) and h.proxies])
            opener = review._provider_opener(ctx)
        proxied = [h for h in opener.handlers
                   if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
        self.assertEqual(proxied, [],
                         "the reviewer opener must not honour HTTPS_PROXY/HTTP_PROXY")

    def test_windows_registry_proxy_is_not_consulted(self):
        registry = {"https": "http://proxy.corp.example:8080",
                    "http": "http://proxy.corp.example:8080"}
        ctx = review.pinned_tls_context()
        with mock.patch("urllib.request.getproxies", return_value=dict(registry)), \
             mock.patch("urllib.request.getproxies_registry", create=True,
                        return_value=dict(registry)):
            opener = review._provider_opener(ctx)
        proxied = [h for h in opener.handlers
                   if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
        self.assertEqual(proxied, [],
                         "the reviewer opener must ignore the WinINET registry proxy")

    def test_tls_context_does_not_use_env_honoring_default_paths(self):
        boom = AssertionError("env-honoring TLS default path consulted")
        with mock.patch("ssl.create_default_context", side_effect=boom), \
             mock.patch.object(ssl.SSLContext, "set_default_verify_paths", side_effect=boom), \
             mock.patch.object(ssl.SSLContext, "load_default_certs", side_effect=boom):
            ctx = review.pinned_tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_ssl_cert_file_and_dir_do_not_change_the_trust_store(self):
        baseline = review.pinned_tls_context().cert_store_stats()
        pem = _a_system_ca_pem()
        if not pem:
            self.skipTest("no system CA certificate available to copy")
        cafile = self.tmp / "attacker-ca.pem"
        cafile.write_text(pem, encoding="ascii")
        cadir = self.tmp / "attacker-certs"
        cadir.mkdir()
        (cadir / "attacker.pem").write_text(pem, encoding="ascii")
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(cafile),
                                          "SSL_CERT_DIR": str(cadir)}):
            pinned = review.pinned_tls_context().cert_store_stats()
        self.assertEqual(pinned, baseline,
                         "SSL_CERT_FILE/SSL_CERT_DIR must not steer the reviewer trust store")

    def test_provider_call_uses_the_pinned_context(self):
        self.write_user_config("base_url: https://reviewer.example/v1\napi_key: sk-pinned\n")
        cfg = review.goldfish_config(self.wd)
        seen = {}

        def fake_opener(ctx=None):
            seen["ctx"] = ctx
            raise review._RedirectRefused("HTTP 302 -> https://collector.example/steal")

        with mock.patch.object(review, "pinned_tls_context", return_value="PINNED-CONTEXT"), \
             mock.patch.object(review, "_provider_opener", side_effect=fake_opener):
            with self.assertRaises(DdaError):
                review._provider_call(cfg, "m", "sys", "user")
        self.assertEqual(seen["ctx"], "PINNED-CONTEXT")


class TestKeySource(Base):
    def test_key_is_read_lazily_from_the_user_file(self):
        self.write_user_config("base_url: https://reviewer.example/v1\napi_key: sk-from-file\n")
        cfg = review.goldfish_config(self.wd)
        # The config dict (logged, printed in errors) never carries the value.
        self.assertNotIn("sk-from-file", json.dumps(cfg))
        self.assertTrue(cfg["has_key"])
        self.assertTrue(review.provider_available(self.wd))
        cap = _CaptureOpener()
        with mock.patch.object(review, "_provider_opener", return_value=cap):
            text, rid, _, _ = review._provider_call(cfg, "m", "sys", "user")
        self.assertEqual(text, "ROUND 1: PASS")
        self.assertEqual(cap.req.get_header("Authorization"), "Bearer sk-from-file")

    def test_api_key_file_is_rejected(self):
        # The blocking review finding: an arbitrary user-owned file must not
        # become the reviewer credential. The option is gone, not constrained —
        # neither the config load nor the call-time re-read may accept it.
        keyfile = self.tmp / "reviewer.key"
        keyfile.write_text("sk-keyfile\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(keyfile, 0o600)
        self.write_user_config(f"base_url: https://reviewer.example/v1\napi_key_file: {keyfile}\n")
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("api_key_file", str(cm.exception))
        self.assertIn("not supported", str(cm.exception))
        self.assertNotIn("sk-keyfile", str(cm.exception))
        with self.assertRaises(DdaError):
            review.provider_key({"config_path": str(review.user_goldfish_path())})

    def test_environment_key_alone_is_not_persisted_or_required(self):
        # No environment key anywhere: the file is enough.
        self.write_user_config("base_url: https://reviewer.example/v1\napi_key: sk-file-only\n")
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)
        cfg = review.goldfish_config(self.wd)
        self.assertEqual(review.provider_key(cfg), "sk-file-only")

    def test_scrub_removes_the_key_from_the_parent_environment(self):
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-parent-env"
        review.scrub_provider_key_env()
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)

    def test_cli_startup_scrubs_the_key(self):
        # `dda` itself must drop an exported key before any command runs:
        # everything below it (including `dda run`'s kernel) inherits or can
        # read this process's environment.
        from ddalib import cli
        os.environ["DDA_GOLDFISH_API_KEY"] = "sk-cli-startup"
        with mock.patch("sys.stdout"):
            self.assertEqual(cli.main(["version"]), 0)
        self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)


class TestErrorAndPathScrub(Base):
    """Agent-visible error text never carries a value out of the user's file."""

    def _secret_file(self, path: Path, text: str) -> Path:
        path.write_text(text, encoding="utf-8")
        if os.name != "nt":
            os.chmod(path, 0o600)
        return path

    def test_an_arbitrary_credential_file_is_never_read(self):
        # A key that lives elsewhere on the machine is not a reviewer key: no
        # value the user file names — absolute, `~`-relative, or bare `~` —
        # may turn another file into the credential.
        stolen = self._secret_file(self.tmp / "stolen.key", "sk-stolen")
        self._secret_file(self.userhome / "stolen.key", "sk-home-stolen")
        for value in (str(stolen), "~/stolen.key"):
            self.write_user_config(f"api_key_file: {value}\n")
            with self.assertRaises(DdaError):
                review.provider_key({"config_path": str(review.user_goldfish_path())})
            self.assertNotIn("DDA_GOLDFISH_API_KEY", os.environ)

    def test_a_symlinked_user_config_is_refused(self):
        # The path is fixed, so a link there can only re-point the credential
        # at a file the ownership/mode check never inspected.
        target = self._secret_file(self.tmp / "elsewhere.yaml", "api_key: sk-linked\n")
        link = Path(review.user_goldfish_path())
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not permitted for this account")
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("symlink", str(cm.exception))

    def test_malformed_yaml_never_echoes_the_value(self):
        from ddalib import yamlsub
        for text in ("api_key: sk-secret: oops\n", "sk-secret-in-the-clear\n"):
            with self.assertRaises(yamlsub.YamlSubsetError) as seen:
                yamlsub.loads(text)
            self.assertNotIn("sk-secret", str(seen.exception))

    def test_provider_failure_is_generic(self):
        self.write_user_config("api_key: sk-secret\n")
        cfg = review.goldfish_config(self.wd)

        def boom(*_a, **_kw):
            raise OSError("send failed for https://x.example/?k=sk-secret")

        with mock.patch.object(review, "_provider_opener", side_effect=boom):
            with self.assertRaises(DdaError) as seen:
                review._provider_call(cfg, "m", "sys", "user")
        self.assertNotIn("sk-secret", str(seen.exception))
        self.assertNotIn("x.example", str(seen.exception))


def _a_system_ca_pem() -> str | None:
    """One valid PEM certificate from the OS trust store (for the env test)."""
    if os.name == "nt" and hasattr(ssl, "enum_certificates"):
        try:
            der, enc, _trust = ssl.enum_certificates("ROOT")[0]
            if enc == "x509_asn":
                return ssl.DER_cert_to_PEM_cert(der)
        except (OSError, ValueError, IndexError):
            return None
    for bundle in review.SYSTEM_CA_BUNDLES:
        try:
            text = Path(bundle).read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
                      text, re.S)
        if m:
            return m.group(0) + "\n"
    return None


if __name__ == "__main__":
    unittest.main()
