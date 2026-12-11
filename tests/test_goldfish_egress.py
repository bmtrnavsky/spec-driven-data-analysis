"""Catalog-review fixes: the reviewer credential cannot be steered by a
model-writable workdir.

Pins the four properties the review asked for:
  * the key variable is fixed to DDA_GOLDFISH_API_KEY, whatever config.yaml says
  * the endpoint comes only from `$DDA_HOME/goldfish.yaml`, outside the workdir
  * http:// is refused (the request carries `Authorization: Bearer`)
  * a 3xx is refused instead of replayed at the URL it names

Run: python -m unittest tests.test_goldfish_egress -v
"""
import os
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
from ddalib.layout import DdaError, Workdir, dda_home  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self.tmp = Path(tempfile.mkdtemp(prefix="dda-egress-"))
        os.environ["DDA_HOME"] = str(self.tmp / "home")
        os.environ["DDA_TEST_MODE"] = "1"
        os.environ.pop("DDA_GOLDFISH_STUB", None)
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
        home = Path(home or dda_home())
        home.mkdir(parents=True, exist_ok=True)
        (home / review.USER_CONFIG_NAME).write_text(text, encoding="utf-8", newline="\n")
        return home / review.USER_CONFIG_NAME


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
        os.environ["DDA_HOME"] = str(inside)
        with self.assertRaises(DdaError) as cm:
            review.goldfish_config(self.wd)
        self.assertIn("outside the analysis workdir", str(cm.exception))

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


if __name__ == "__main__":
    unittest.main()
