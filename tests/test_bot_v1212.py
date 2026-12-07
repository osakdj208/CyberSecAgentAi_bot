"""Bot v12.12 exposed sensitive-files card:
(1) bounded probes of 48 well-known exposure paths on ONE host,
    measured against a soft-404 baseline from a random path;
(2) «مكشوف مؤكد» only on a content-signature match (magic
    bytes, format tokens, or a v12.8 secret pattern — masked);
    a differing bare 200 is «يُشتبه» at low confidence, and a
    response byte-identical to the baseline is NOT exposed;
(3) 64 KB read cap per response; a redirect leaving the host
    voids the probe; found secrets are never shown raw.
All network access is faked except one localhost fixture test.
Sample secrets below are FAKE fixtures assembled from fragments."""
import http.server
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

FAKE_AWS = "AKIA" + "K7X9P2QW8ZRT4MNB"
SOFT404 = b"<html><body>not found, but with status 200</body></html>"


def resp(status, body, final="https://site.example/x"):
    if isinstance(body, str):
        body = body.encode()
    return {"status": status, "body": body, "final_url": final}


BASE_404 = {"status": 404, "body": b"real 404",
            "netlocs": {"site.example"}}
BASE_SOFT = {"status": 200, "body": SOFT404,
             "netlocs": {"site.example"}}


class PathListTest(unittest.TestCase):
    def test_exactly_48_unique_paths(self):
        paths = [p for p, _ in bot._EXPOSED_PATHS]
        self.assertEqual(len(paths), 48)
        self.assertEqual(len(set(paths)), 48)

    def test_mandated_paths_present(self):
        paths = {p for p, _ in bot._EXPOSED_PATHS}
        for mandated in ("/.env", "/.env.local", "/.env.production",
                         "/.git/HEAD", "/.git/config", "/.gitignore",
                         "/.svn/entries", "/.hg/hgrc", "/backup.zip",
                         "/backup.tar.gz", "/backup.sql", "/db.sql",
                         "/dump.sql", "/config.php.bak",
                         "/config.bak", "/wp-config.php.bak",
                         "/.DS_Store", "/phpinfo.php", "/info.php",
                         "/server-status", "/.aws/credentials",
                         "/credentials.txt", "/debug.log",
                         "/error.log"):
            self.assertIn(mandated, paths)


class SignatureTest(unittest.TestCase):
    def sig(self, kind, body):
        if isinstance(body, str):
            body = body.encode()
        return bot._exposed_signature(kind, body,
                                      body.decode("utf-8", "replace"))

    def test_env_secret_hit(self):
        sev, ev = self.sig("env", f"AWS_KEY={FAKE_AWS}\nX=1\n")
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIn(bot._mask_secret(FAKE_AWS), ev)
        self.assertNotIn(FAKE_AWS, ev)

    def test_env_structure_only(self):
        sev, ev = self.sig("env", "APP_NAME=shop\nAPP_ENV=prod\n"
                                  "DB_HOST=db.internal\n")
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIn("APP_NAME", ev)

    def test_env_placeholder_values_no_secret_evidence(self):
        body = ("API_KEY=your-api-key-here\n"
                "SECRET=example-secret-value\n")
        self.assertIsNone(bot._exposed_secret_evidence(body))

    def test_env_two_lines_not_structure(self):
        self.assertIsNone(self.sig("env", "A=1\nB=2\n"))

    def test_git_head_ref_and_detached(self):
        sev, ev = self.sig("git_head", "ref: refs/heads/main\n")
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIn("refs/heads/main", ev)
        sev, _ = self.sig("git_head", "a" * 40)
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIsNone(self.sig("git_head", "<html>home</html>"))

    def test_git_config_core(self):
        sev, _ = self.sig("git_config",
                          "[core]\n\trepositoryformatversion = 0\n")
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIsNone(self.sig("git_config", "random text"))

    def test_svn_and_hg(self):
        self.assertIsNotNone(self.sig("svn", "12\n\ndir\n"))
        self.assertIsNotNone(self.sig("hg", "[paths]\ndefault = x\n"))
        self.assertIsNone(self.sig("svn", "just text"))

    def test_archive_magic_bytes(self):
        self.assertIsNotNone(self.sig("zip", b"PK\x03\x04" + b"\x00" * 30))
        self.assertIsNotNone(self.sig("gzip", b"\x1f\x8b\x08" + b"\x00" * 20))
        self.assertIsNone(self.sig("zip", b"NOTAZIP........"))
        self.assertIsNone(self.sig("gzip", b"\x1f\x00rest"))

    def test_sql_markers(self):
        self.assertIsNotNone(self.sig(
            "sql", "-- MySQL dump 10.13\nCREATE TABLE users (id int);"))
        self.assertIsNotNone(self.sig("sql", "INSERT INTO t VALUES (1);"))
        self.assertIsNone(self.sig("sql", "select a poem about tables"))

    def test_phpbak(self):
        self.assertIsNotNone(self.sig(
            "phpbak", "<?php define('DB_PASSWORD', 'x');"))
        self.assertIsNone(self.sig("phpbak", "plain backup notes"))

    def test_dsstore_magic(self):
        self.assertIsNotNone(self.sig(
            "dsstore", b"\x00\x00\x00\x01Bud1" + b"\x00" * 16))
        self.assertIsNone(self.sig("dsstore", b"\x00\x00\x00\x01Xud1"))

    def test_phpinfo(self):
        body = ("<title>phpinfo()</title><h1>PHP Version 8.2.1</h1>"
                "<h2>Configuration</h2>")
        self.assertIsNotNone(self.sig("phpinfo", body))
        self.assertIsNone(self.sig("phpinfo", "PHP Version mentioned"))

    def test_server_status(self):
        self.assertIsNotNone(self.sig(
            "server_status", "<h1>Apache Server Status for x</h1>"))
        self.assertIsNotNone(self.sig("server_status", "Scoreboard: ___"))

    def test_aws_creds(self):
        body = f"[default]\naws_access_key_id = {FAKE_AWS}\n"
        sev, ev = self.sig("aws_creds", body)
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertNotIn(FAKE_AWS, ev)
        self.assertIsNone(self.sig("aws_creds", "nothing here"))

    def test_log_lines(self):
        body = ("2024-01-01 10:00:00 INFO boot\n"
                "2024-01-01 10:00:01 ERROR failed\n")
        self.assertIsNotNone(self.sig("log", body))
        self.assertIsNone(self.sig("log", "one line only\n"))

    def test_plain_kind_has_no_signature(self):
        self.assertIsNone(self.sig("plain", "node_modules/\n*.pyc\n"))


class EvaluateTest(unittest.TestCase):
    def test_non_200_not_exposed(self):
        self.assertIsNone(bot.exposed_evaluate(
            "/.env", "env", resp(403, "x"), BASE_404))
        self.assertIsNone(bot.exposed_evaluate(
            "/.env", "env", resp(404, "x"), BASE_404))

    def test_catchall_identical_body_not_exposed(self):
        # soft-404 host: even a signature-shaped catch-all body
        # identical to the baseline is NOT exposed.
        body = f"APP=1\nKEY={FAKE_AWS}\nDB=2\n"
        base = {"status": 200, "body": body.encode(),
                "netlocs": {"site.example"}}
        self.assertIsNone(bot.exposed_evaluate(
            "/.env", "env", resp(200, body), base))

    def test_confirmed_against_soft404(self):
        body = f"APP=1\nAWS_KEY={FAKE_AWS}\nDB=2\n"
        found = bot.exposed_evaluate(
            "/.env", "env", resp(200, body), BASE_SOFT)
        self.assertEqual(found["verdict"], "confirmed")
        self.assertNotIn(FAKE_AWS, found["evidence"])

    def test_confirmed_against_real_404(self):
        found = bot.exposed_evaluate(
            "/.git/HEAD", "git_head",
            resp(200, "ref: refs/heads/main"), BASE_404)
        self.assertEqual(found["verdict"], "confirmed")

    def test_differing_200_without_signature_is_suspected(self):
        found = bot.exposed_evaluate(
            "/.gitignore", "plain",
            resp(200, "node_modules/\n"), BASE_404)
        self.assertEqual(found["verdict"], "suspected")
        self.assertEqual(found["severity"], bot._SEV_LOW)

    def test_cross_host_redirect_voids_probe(self):
        found = bot.exposed_evaluate(
            "/.env", "env",
            resp(200, "ref: refs/heads/main",
                 final="https://other.example/.env"), BASE_404)
        self.assertIsNone(found)


def make_fetch(routes, baseline_resp):
    """Fake fetcher keyed by path suffix; the baseline probe is
    any URL containing 'haris-baseline-'."""
    def fetch(url):
        if "haris-baseline-" in url:
            return baseline_resp
        for suffix, r in routes.items():
            if url.endswith(suffix):
                if isinstance(r, Exception):
                    raise r
                return r
        return resp(404, "nf", final=url)
    return fetch


class CardTest(unittest.TestCase):
    def test_card_confirms_planted_and_ignores_catchall(self):
        env_body = f"APP=shop\nAWS_KEY={FAKE_AWS}\nDB_HOST=db\n"
        routes = {
            "/.env": resp(200, env_body,
                          final="https://site.example/.env"),
            "/.git/HEAD": resp(200, "ref: refs/heads/main",
                               final="https://site.example/.git/HEAD"),
            # catch-all clone: same body as baseline -> ignored
            "/.env.local": resp(200, SOFT404,
                                final="https://site.example/.env.local"),
            # differing 200 without signature -> suspected
            "/.gitignore": resp(200, "node_modules/\n*.log\n",
                                final="https://site.example/.gitignore"),
        }
        baseline = resp(200, SOFT404,
                        final="https://site.example/haris-baseline-x")
        card = bot.exposed_card_lookup(
            "site.example", fetch=make_fetch(routes, baseline))
        self.assertIn("مؤكّد 2", card)
        self.assertIn("يُشتبه 1", card)
        self.assertIn("/.env", card)
        self.assertIn("/.git/HEAD", card)
        self.assertIn("يُشتبه: ملف (.gitignore)", card)
        self.assertNotIn("/.env.local", card)
        self.assertNotIn(FAKE_AWS, card)
        self.assertIn(bot._mask_secret(FAKE_AWS), card)
        self.assertIn("soft-404", card)

    def test_card_honest_zero_all_404(self):
        baseline = resp(404, "nf", final="https://site.example/x")
        card = bot.exposed_card_lookup(
            "site.example", fetch=make_fetch({}, baseline))
        self.assertIn("لا ملفات حساسة مكشوفة", card)
        self.assertIn("لا soft-404", card)

    def test_card_unreachable_host(self):
        def dead(url):
            raise OSError("no route")
        card = bot.exposed_card_lookup("site.example", fetch=dead)
        self.assertTrue(card.startswith("❌"))

    def test_card_invalid_input(self):
        card = bot.exposed_card_lookup("not a host!!")
        self.assertTrue(card.startswith("❌"))

    def test_card_partial_failure_declared(self):
        routes = {"/.env": OSError("boom")}
        baseline = resp(404, "nf", final="https://site.example/x")
        card = bot.exposed_card_lookup(
            "site.example", fetch=make_fetch(routes, baseline))
        self.assertIn("تعذّر فحص 1 مساراً", card)


class LocalhostFixtureTest(unittest.TestCase):
    """Real HTTP end-to-end against a local fixture server:
    planted /.env + /.git/HEAD confirmed, catch-all ignored."""

    def test_fixture_server(self):
        env_body = (f"APP=shop\nAWS_KEY={FAKE_AWS}\n"
                    "DB_HOST=db.internal\n").encode()
        soft = SOFT404

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/.env":
                    body = env_body
                elif self.path == "/.git/HEAD":
                    body = b"ref: refs/heads/main\n"
                else:
                    body = soft          # catch-all soft-404
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            card = bot.exposed_card_lookup(
                f"http://127.0.0.1:{port}")
        finally:
            server.shutdown()
        self.assertIn("مؤكّد 2", card)
        self.assertIn("يُشتبه 0", card)
        self.assertNotIn(FAKE_AWS, card)
        self.assertIn(bot._mask_secret(FAKE_AWS), card)


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("exposed_files", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_read_cap_is_64kb(self):
        self.assertEqual(bot._EXPOSED_MAX_BYTES, 65536)

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99121},
                                "from": {"id": 99121},
                                "text": "/exposed"})
        self.assertEqual(bot.STATE[99121]["step"],
                         "exposed_await_target")
        self.assertTrue(any("ملفات مكشوفة" in t or
                            "الملفات الحساسة" in t for t in sent))
        bot.STATE.pop(99121, None)


if __name__ == "__main__":
    unittest.main()
