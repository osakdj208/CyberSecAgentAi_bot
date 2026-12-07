"""Bot v12.34 — «🖥️ لوحات الإدارة وقوائم المجلدات»
(/exposed expansion). The base table stays exactly 48
(the v12.12/v12.14 pins); two NEW sets ride the same
soft-404 + signature discipline: 13 admin-panel paths
(confirmed ONLY by a real login form: password field
inside a <form> + a login marker) and 9 listing paths
(confirmed ONLY by an autoindex signature, reporting
entry count + at most 5 names). Both new kinds are
signature-only: a differing bare 200 is NOT even
«يُشتبه» for them — while the classic kinds keep the
suspected tier. Decoys: a marketing page with a
password-less form, a listing-lookalike without the
signature, soft-404 clones."""
import os
import sys
import tempfile
import unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

LOGIN_PAGE = """<html><title>Login</title><body>
<form method="post" action="/login">
<label>Username</label><input type="text" name="u">
<label>Password</label><input type="password" name="p">
<button>Sign in</button></form></body></html>"""

LISTING_PAGE = """<html><head><title>Index of /uploads/</title>
</head><body><h1>Index of /uploads/</h1><table>
<tr><td><a href="../">Parent Directory</a></td></tr>
<tr><td><a href="a.txt">a.txt</a></td></tr>
<tr><td><a href="b.zip">b.zip</a></td></tr>
<tr><td><a href="c.png">c.png</a></td></tr>
<tr><td><a href="d.pdf">d.pdf</a></td></tr>
<tr><td><a href="e.log">e.log</a></td></tr>
<tr><td><a href="f.sql">f.sql</a></td></tr>
<tr><td><a href="?C=N;O=D">Name</a></td></tr>
</table></body></html>"""

DECOY_FORM = """<html><body>
<form method="get" action="/subscribe">
<input type="email" name="email"></form>
<p>Login to our newsletter soon</p></body></html>"""

DECOY_LISTING = """<html><body><h1>Our files</h1>
<a href="x.txt">x.txt</a></body></html>"""

SOFT = "<html><body>not found, sorry</body></html>"


def resp(status, body, final="https://site.example/x"):
    if isinstance(body, str):
        body = body.encode()
    return {"status": status, "body": body, "final_url": final}


BASE_404 = {"status": 404, "body": b"real 404",
            "netlocs": {"site.example"}}
BASE_SOFT = {"status": 200, "body": SOFT.encode(),
             "netlocs": {"site.example"}}


class PathSetsTest(unittest.TestCase):
    def test_base_table_untouched(self):
        self.assertEqual(len(bot._EXPOSED_PATHS), 48)

    def test_new_sets_documented_sizes(self):
        self.assertEqual(len(bot._EXPOSED_PANEL_PATHS), 13)
        self.assertEqual(len(bot._EXPOSED_LISTING_PATHS), 9)
        all_paths = (bot._EXPOSED_PATHS
                     + bot._EXPOSED_PANEL_PATHS
                     + bot._EXPOSED_LISTING_PATHS)
        self.assertEqual(len({p for p, _ in all_paths}), 70)
        for _p, kind in all_paths:
            self.assertIn(kind, bot._EXPOSED_LABELS)
            self.assertIn(kind, bot._EXPOSED_FIXES
                          if kind in bot._EXPOSED_FIXES
                          else bot._EXPOSED_LABELS)


class PanelSignatureTest(unittest.TestCase):
    def sig(self, kind, body):
        if isinstance(body, str):
            body = body.encode()
        return bot._exposed_signature(
            kind, body, body.decode("utf-8", "replace"))

    def test_real_login_form_confirmed_low(self):
        sev, ev = self.sig("admin_panel", LOGIN_PAGE)
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIn("حقل كلمة مرور", ev)

    def test_password_field_without_form_no(self):
        body = '<input type="password" name="p"> login'
        self.assertIsNone(self.sig("admin_panel", body))

    def test_form_without_password_no(self):
        self.assertIsNone(self.sig("admin_panel", DECOY_FORM))

    def test_arabic_login_marker(self):
        body = ('<form><input type="password" name="p">'
                '<span>تسجيل الدخول</span></form>')
        self.assertIsNotNone(self.sig("admin_panel", body))


class ListingSignatureTest(unittest.TestCase):
    def sig(self, kind, body):
        if isinstance(body, str):
            body = body.encode()
        return bot._exposed_signature(
            kind, body, body.decode("utf-8", "replace"))

    def test_apache_listing_count_and_names(self):
        sev, ev = self.sig("dir_listing", LISTING_PAGE)
        self.assertEqual(sev, bot._SEV_MED)
        self.assertIn("6 عنصراً", ev)
        self.assertIn("a.txt", ev)
        self.assertIn("e.log", ev)
        self.assertNotIn("f.sql", ev)   # beyond the 5 shown

    def test_lookalike_without_signature_no(self):
        self.assertIsNone(self.sig("dir_listing",
                                   DECOY_LISTING))

    def test_iis_signature(self):
        body = ("<pre><a href=\"/\">[To Parent Directory]"
                "</a><br><a href=\"f.txt\">f.txt</a></pre>")
        self.assertIsNotNone(self.sig("dir_listing", body))


class EvaluateDisciplineTest(unittest.TestCase):
    def test_panel_bare_200_not_even_suspected(self):
        found = bot.exposed_evaluate(
            "/login", "admin_panel",
            resp(200, "<html>landing</html>"), BASE_404)
        self.assertIsNone(found)

    def test_listing_bare_200_not_even_suspected(self):
        found = bot.exposed_evaluate(
            "/", "dir_listing",
            resp(200, "<html>home sweet home</html>"),
            BASE_404)
        self.assertIsNone(found)

    def test_classic_kind_still_suspected(self):
        found = bot.exposed_evaluate(
            "/.gitignore", "plain",
            resp(200, "node_modules/\n"), BASE_404)
        self.assertEqual(found["verdict"], "suspected")

    def test_panel_confirmed_against_soft404(self):
        found = bot.exposed_evaluate(
            "/admin", "admin_panel",
            resp(200, LOGIN_PAGE), BASE_SOFT)
        self.assertEqual(found["verdict"], "confirmed")

    def test_listing_identical_to_baseline_ignored(self):
        base = {"status": 200, "body": LISTING_PAGE.encode(),
                "netlocs": {"site.example"}}
        found = bot.exposed_evaluate(
            "/uploads/", "dir_listing",
            resp(200, LISTING_PAGE), base)
        self.assertIsNone(found)


class CollectCardTest(unittest.TestCase):
    def make_fetch(self, routes, baseline_resp):
        def fetch(url):
            if "haris-baseline-" in url:
                return baseline_resp
            for suffix, r in routes.items():
                if url.endswith(suffix):
                    return r
            return resp(404, "nf", final=url)
        return fetch

    def test_card_confirms_exactly_the_two(self):
        routes = {
            "/admin": resp(200, LOGIN_PAGE,
                           final="https://site.example/admin"),
            "/uploads/": resp(
                200, LISTING_PAGE,
                final="https://site.example/uploads/"),
            "/login": resp(200, DECOY_FORM,
                           final="https://site.example/login"),
            "/files/": resp(
                200, DECOY_LISTING,
                final="https://site.example/files/"),
        }
        baseline = resp(404, "nf",
                        final="https://site.example/x")
        card = bot.exposed_card_lookup(
            "site.example",
            fetch=self.make_fetch(routes, baseline))
        self.assertIn("مؤكّد 2", card)
        self.assertIn("يُشتبه 0", card)
        expected = 70 + len(
            bot._derived_backup_paths("site.example"))
        self.assertIn(f"المسارات المفحوصة: {expected}", card)
        self.assertIn("صفحة دخول/لوحة إدارة", card)
        self.assertIn("قائمة مجلد مفتوحة", card)

    def test_collect_paths_checked(self):
        baseline = resp(404, "nf",
                        final="https://site.example/x")
        res = bot.exposed_collect(
            "site.example",
            fetch=self.make_fetch({}, baseline))
        self.assertTrue(res["ok"])
        # v12.36 adds host-derived backup candidates on
        # top of the 70 fixed probes.
        self.assertEqual(
            res["paths_checked"],
            70 + len(bot._derived_backup_paths(
                "site.example")))
        self.assertEqual(res["findings"], [])


class ExposureInheritanceTest(unittest.TestCase):
    def test_exposure_rides_the_shared_collect(self):
        # /exposure composes exposed_collect's findings
        # verbatim — a panel finding must surface with
        # its label through exposure_build's deps.
        def exposed_fetch(url):
            if "haris-baseline-" in url:
                return {"final_url": url, "status": 404,
                        "body": b"nf"}
            if url.endswith("/admin"):
                return {"final_url": url, "status": 200,
                        "body": LOGIN_PAGE.encode()}
            return {"final_url": url, "status": 404,
                    "body": b"nf"}
        deps = {
            "crtsh_entries": lambda domain: [],
            "secrets_fetch": lambda url: {
                "final_url": url, "status": 200,
                "body": "<html>clean</html>"},
            "exposed_fetch": exposed_fetch,
            "headers_fetch": lambda url, origin=None: {
                "status": 200, "final_url": url,
                "headers": {}},
            "gh_sg_fetch": lambda q: [],
            "gh_grep_fetch": lambda q: [],
            "archive_cdx_fetch": lambda domain: [],
            "archive_avail_fetch": lambda original: None,
            "archive_cap_fetch": lambda ts, original: "",
            "tls_probe": lambda host: {"default": {"ok": False}},
            "tech_fetch": lambda url: {
                "final_url": url, "status": 200, "headers": {},
                "cookies": "", "body": ""},
            "email_data": lambda domain: {
                "mx": [], "mx_failed": False,
                "txt_failed": False, "spf": {"state": "absent"},
                "dmarc": {"state": "absent"},
                "dkim": {"found": [], "checked": 0,
                         "failed": False}},
            "doh_query": lambda name, rtype: [],
            "doh_txt": lambda name: [],
            "ip_light": lambda ip: {
                "ip": ip, "ok": True, "owner": "Fixture",
                "asn": "AS64500", "kind": "استضافة",
                "hits": [], "checked": [], "agree": None,
                "error": None},
            "takeover_fetch": lambda host: None,
            "cert_light": lambda host: {"days_left": 90},
            "errors_fetch": lambda url: {
                "final_url": url, "status": 404, "headers": {},
                "body": "Not Found"},
            "buckets_fetch": lambda url: {
                "status": 404, "body": "<Error><Code>"
                "NoSuchBucket</Code></Error>", "error": None},
            "osv_fetch": lambda eco, name, ver: {"vulns": []},
            "kev_fetch": lambda: [],
        }
        data = bot.exposure_build("panel.example", deps=deps)
        titles = [f["title"] for f in data["findings"]
                  if f["category"] == "exposed"]
        self.assertTrue(any("صفحة دخول" in t for t in titles),
                        titles)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_prompt_count_updated(self):
        self.assertIn("أكثر من 70 مسار", bot.EXPOSED_PROMPT)


if __name__ == "__main__":
    unittest.main()
