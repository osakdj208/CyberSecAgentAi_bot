"""Bot v12.18 error-leak card (/errors) + its main-host
section inside /exposure. Three polite GETs (homepage, a
random nonexistent path, homepage with ?a[]=1) are mined
for information-disclosure signatures: stack traces, SQL
errors, debug pages (signature presence ONLY — the bot
never interacts with a debugger console), absolute
internal paths and version banners inside error bodies.
Path/banner signatures are mined from error responses
only, and a path inside an already-reported trace of the
same response is not double-counted. A styled custom
error page with no signature is clean. All network access
is faked."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

PY_TRACE = ("Traceback (most recent call last):\n"
            "  File \"/srv/app/main.py\", line 42, in <module>\n"
            "    boom()\nValueError: boom")
PHP_FATAL = ("Fatal error: Uncaught Error: Call to undefined "
             "function x() in /var/www/html/index.php on "
             "line 12")
CUSTOM_404 = ("<html><head><title>Oops</title></head><body>"
              "<h1>Page not found</h1><p>Sorry, that page "
              "moved.</p></body></html>")
NGINX_404 = ("<html><head><title>404 Not Found</title></head>"
             "<body><center><h1>404 Not Found</h1></center>"
             "<hr><center>nginx</center></body></html>")


def _ids(hits):
    return {h["id"] for h in hits}


class SignatureTest(unittest.TestCase):
    def test_python_traceback_and_path_not_doubled(self):
        hits = bot.errors_scan_response(PY_TRACE, 500)
        self.assertEqual(_ids(hits), {"python_traceback"})

    def test_php_fatal(self):
        hits = bot.errors_scan_response(PHP_FATAL, 500)
        self.assertEqual(_ids(hits), {"php_fatal"})

    def test_php_warning(self):
        body = ("Warning: include(): Failed opening in "
                "/var/www/html/a.php on line 3")
        self.assertIn("php_warning",
                      _ids(bot.errors_scan_response(body, 200)))

    def test_java_stack(self):
        body = ("java.lang.NullPointerException\n"
                "\tat com.example.App.run(App.java:88)")
        self.assertIn("java_stack",
                      _ids(bot.errors_scan_response(body, 500)))

    def test_dotnet_error(self):
        body = "Server Error in '/' Application. Runtime Error"
        self.assertIn("dotnet_error",
                      _ids(bot.errors_scan_response(body, 500)))

    def test_node_stack(self):
        body = "Error\n    at Module._compile (node:internal/x)"
        self.assertIn("node_stack",
                      _ids(bot.errors_scan_response(body, 500)))

    def test_sql_families(self):
        cases = {
            "sql_mysql": "You have an error in your SQL syntax; "
                         "check the manual that corresponds to "
                         "your MySQL server version",
            "sql_postgres": "pg_query(): Query failed: ERROR: "
                            "syntax error at or near \"x\"",
            "sql_mssql": "Microsoft OLE DB Provider for SQL "
                         "Server error",
            "sql_oracle": "ORA-00933: SQL command not properly "
                          "ended",
        }
        for sid, body in cases.items():
            self.assertIn(
                sid, _ids(bot.errors_scan_response(body, 500)),
                sid)

    def test_django_debug_high(self):
        body = ("You're seeing this error because you have "
                "DEBUG = True in your settings.")
        hits = bot.errors_scan_response(body, 500)
        self.assertEqual(_ids(hits), {"django_debug"})
        self.assertEqual(hits[0]["severity"], bot._SEV_HIGH)

    def test_werkzeug_debugger_high(self):
        body = ("<title>Werkzeug Debugger</title>"
                "The debugger caught an exception")
        hits = bot.errors_scan_response(body, 500)
        self.assertIn("werkzeug_debug", _ids(hits))
        hit = [h for h in hits if h["id"] == "werkzeug_debug"]
        self.assertEqual(hit[0]["severity"], bot._SEV_HIGH)

    def test_laravel_and_rails(self):
        self.assertIn("laravel_debug", _ids(
            bot.errors_scan_response(
                "Whoops, looks like something went wrong.",
                500)))
        self.assertIn("rails_debug", _ids(
            bot.errors_scan_response(
                "Action Controller: Exception caught", 500)))

    def test_internal_path_error_pages_only(self):
        body = "failed to open /home/deploy/app/config.yml"
        self.assertIn("internal_path", _ids(
            bot.errors_scan_response(body, 500)))
        self.assertEqual(bot.errors_scan_response(body, 200),
                         [])

    def test_version_banner_error_pages_only(self):
        body = "Apache/2.4.49 (Unix) Server at x Port 80"
        self.assertIn("version_banner", _ids(
            bot.errors_scan_response(body, 404)))
        self.assertEqual(bot.errors_scan_response(body, 200),
                         [])

    def test_negatives_are_clean(self):
        self.assertEqual(bot.errors_scan_response(
            CUSTOM_404, 404), [])
        self.assertEqual(bot.errors_scan_response(
            NGINX_404, 404), [])
        self.assertEqual(bot.errors_scan_response(
            "<html>welcome</html>", 200), [])


def _probe_fetch(routes):
    def fake_fetch(url):
        for marker, resp in routes:
            if marker in url:
                if resp == "boom":
                    raise OSError("down")
                return resp
        raise OSError("unrouted " + url)
    return fake_fetch


def _resp(status, body):
    return {"final_url": "x", "status": status,
            "headers": {}, "body": body}


class CollectCardTest(unittest.TestCase):
    def _routes(self, array_resp):
        return [("?a[]=1", array_resp),
                ("haris-404-", _resp(404, CUSTOM_404)),
                ("leak.example/", _resp(200, "<html>ok</html>"))]

    def test_collect_attributes_to_probe(self):
        fetch = _probe_fetch(self._routes(_resp(500, PY_TRACE)))
        res = bot.errors_collect("https://leak.example/",
                                 fetch=fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["probes"]), 3)
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual(res["findings"][0]["id"],
                         "python_traceback")
        self.assertEqual(res["findings"][0]["source"],
                         bot._ERROR_PROBE_ARRAY)

    def test_collect_clean_zero(self):
        fetch = _probe_fetch(
            self._routes(_resp(404, CUSTOM_404)))
        res = bot.errors_collect("https://leak.example/",
                                 fetch=fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(res["findings"], [])

    def test_collect_all_down_is_honest_failure(self):
        fetch = _probe_fetch([("leak.example/", "boom")])
        res = bot.errors_collect("https://leak.example/",
                                 fetch=fetch)
        self.assertFalse(res["ok"])

    def test_card_zero_and_finding_rendering(self):
        clean = _probe_fetch(
            self._routes(_resp(404, CUSTOM_404)))
        with mock.patch.object(bot, "_errors_fetch", clean):
            card = bot.errors_card_lookup(
                "https://leak.example/")
        self.assertIn("لا تسرّب معلومات ظاهر في ردود الأخطاء",
                      card)
        dirty = _probe_fetch(
            self._routes(_resp(500, PY_TRACE)))
        with mock.patch.object(bot, "_errors_fetch", dirty):
            card = bot.errors_card_lookup(
                "https://leak.example/")
        self.assertIn("تتبّع استثناء Python", card)
        self.assertIn("Traceback (most recent call last)",
                      card)


class ExposureIntegrationTest(unittest.TestCase):
    def test_errors_component_scores(self):
        import test_bot_v1214 as v14

        def errors_fetch(url):
            if "?a[]=1" in url:
                return _resp(500, PY_TRACE)
            return _resp(404, CUSTOM_404)

        deps = v14.clean_deps(errors_fetch=errors_fetch)
        data = bot.exposure_build("clean.example", deps=deps)
        errs = [f for f in data["findings"]
                if f["category"] == "errors"]
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["severity"], bot._SEV_MED)
        self.assertEqual(data["score"], 95)
        comp = [c for c in data["components"]
                if c["category"] == "errors"]
        self.assertTrue(comp and comp[0]["ok"])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_prompt_catalog_button(self):
        self.assertIn("تسرّب الأخطاء", bot.ERRORS_PROMPT)
        self.assertIn("(28) تسرّب الأخطاء", bot.CATALOG_NOTE)
        flat = [cb for row in bot.MAIN_KB["inline_keyboard"]
                for btn in row for cb in [btn["callback_data"]]]
        self.assertIn("errors_card", flat)
        self.assertIn("errors", bot._EXPOSURE_CATEGORY_CAPS)


if __name__ == "__main__":
    unittest.main()
