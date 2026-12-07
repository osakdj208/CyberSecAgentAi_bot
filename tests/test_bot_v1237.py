"""Bot v12.37 — «🎯 ثلاثي البوابة» (gated trio).
Three ACTIVE checks that exist ONLY inside the
admin-approved flows: GraphQL introspection
(counts only, schema never dumped), open redirect
(Location header judged, never followed),
credentialed CORS deepening (preflight + first API
endpoint). Recorded transports for positive and
hardened-negative variants of each; gate-wiring
tests prove the section is ABSENT from report
formats when the key is missing (every ungated
path) and that both run_approved_* flows attach it.
Cache poisoning is a documented DROP — the section
footer itself says why."""
import json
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

SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [{"name": f"T{i}"} for i in range(42)]}}}
REFUSAL = {"errors": [{"message": "introspection "
                                 "disabled"}]}

HOME_HTML = """<html><body>
<a href="/go?next=/home">go</a>
<a href="/out?url=https://old.example/x">out</a>
<a href="https://other.example/?url=a">cross</a>
<a href="/plain">plain</a>
</body></html>"""


def resp(status, body=b"", headers=None, url=""):
    if isinstance(body, str):
        body = body.encode()
    return {"status": status, "headers": headers or {},
            "body": body, "final_url": url}


def post_returning(payload, status=200):
    def post(url):
        return resp(status, json.dumps(payload), url=url)
    return post


class GraphqlTest(unittest.TestCase):
    def test_open_counts_only(self):
        out = bot._trio_graphql(
            "https://t.example", [], post_returning(SCHEMA))
        self.assertEqual(out["state"], "open")
        self.assertEqual(out["types"], 42)
        self.assertTrue(out["query"])
        self.assertTrue(out["mutation"])
        self.assertEqual(out["path"], "/graphql")
        self.assertNotIn("T41", json.dumps(out))

    def test_discovered_path_preferred(self):
        seen = []

        def post(url):
            seen.append(url)
            return resp(404, b"", url=url)
        bot._trio_graphql("https://t.example",
                          ["/api/users", "/api/graphql"],
                          post)
        self.assertEqual(seen[0],
                         "https://t.example/api/graphql")

    def test_refusal_is_refused(self):
        out = bot._trio_graphql(
            "https://t.example", [],
            post_returning(REFUSAL, status=400))
        self.assertEqual(out["state"], "refused")

    def test_404_everywhere_is_absent(self):
        out = bot._trio_graphql(
            "https://t.example", [],
            lambda url: resp(404, b"", url=url))
        self.assertEqual(out["state"], "absent")

    def test_unreachable_is_absent(self):
        out = bot._trio_graphql("https://t.example", [],
                                lambda url: None)
        self.assertEqual(out["state"], "absent")


class RedirectTest(unittest.TestCase):
    def test_candidates_extraction(self):
        out = bot._trio_redirect_candidates(
            "https://t.example/", [
                "/go?next=/home", "/out?url=x",
                "https://other.example/?url=a", "/plain",
                "/x?foo=1"])
        params = [p for p, _u in out]
        self.assertEqual(params, ["next", "url"])
        for _p, url in out:
            self.assertIn("example.com%2Fharis-marker",
                          url)

    def test_location_judged_never_followed(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return resp(302, b"", headers={
                "location": ["https://example.com/"
                              "haris-marker"]}, url=url)
        hit = bot._trio_open_redirect(
            [("next", "https://t.example/go?next=m")],
            fetch)
        self.assertEqual(hit["param"], "next")
        # exactly one request — to the target, never to
        # the marker host itself
        self.assertEqual(len(calls), 1)
        self.assertNotIn("example.com/haris-marker",
                         calls[0].split("?")[0])

    def test_internal_location_not_reported(self):
        def fetch(url):
            return resp(302, b"", headers={
                "location": ["/home"]}, url=url)
        self.assertIsNone(bot._trio_open_redirect(
            [("next", "https://t.example/go?next=m")],
            fetch))

    def test_no_redirect_not_reported(self):
        def fetch(url):
            return resp(200, b"ok", url=url)
        self.assertIsNone(bot._trio_open_redirect(
            [("url", "https://t.example/o?url=m")], fetch))


class CorsTest(unittest.TestCase):
    def test_critical_reflection_with_credentials(self):
        r = resp(200, b"", headers={
            "access-control-allow-origin":
                [bot._TRIO_ORIGIN],
            "access-control-allow-credentials": ["true"]})
        self.assertEqual(bot._trio_cors_verdict(r),
                         "critical")

    def test_reflection_without_credentials(self):
        r = resp(200, b"", headers={
            "access-control-allow-origin":
                [bot._TRIO_ORIGIN]})
        self.assertEqual(bot._trio_cors_verdict(r),
                         "reflected")

    def test_wildcard_with_credentials_noted(self):
        r = resp(200, b"", headers={
            "access-control-allow-origin": ["*"],
            "access-control-allow-credentials": ["true"]})
        self.assertEqual(bot._trio_cors_verdict(r),
                         "wildcard_credentials")

    def test_fixed_origin_clean(self):
        r = resp(200, b"", headers={
            "access-control-allow-origin":
                ["https://t.example"],
            "access-control-allow-credentials": ["true"]})
        self.assertIsNone(bot._trio_cors_verdict(r))

    def test_preflight_only_critical(self):
        def fetch(url, headers=None):
            return resp(200, b"", url=url)

        def options(url, headers=None):
            return resp(200, b"", headers={
                "access-control-allow-origin":
                    [bot._TRIO_ORIGIN],
                "access-control-allow-credentials":
                    ["true"]}, url=url)
        self.assertEqual(
            bot._trio_cors("https://t.example/", fetch,
                           options), "critical")


def fake_page_fetch(url):
    return {"final_url": "https://trio.example/",
            "status": 200, "body": HOME_HTML}


class CollectAssemblyTest(unittest.TestCase):
    def setUp(self):
        self._apimap = bot.apimap_collect
        bot.apimap_collect = lambda text, fetch=None: {
            "ok": True,
            "endpoints": [{"path": "/api/graphql"},
                          {"path": "/api/users"}]}

    def tearDown(self):
        bot.apimap_collect = self._apimap

    def test_dirty_target_all_three_fire(self):
        marker_url = ("https://trio.example/go?next="
                      "https%3A%2F%2Fexample.com"
                      "%2Fharis-marker")

        def request(url, method="GET", data=None,
                    headers=None):
            headers = headers or {}
            if method == "POST" and \
                    url.endswith("/api/graphql"):
                return resp(200, json.dumps(SCHEMA),
                            url=url)
            if url == marker_url:
                return resp(302, b"", headers={
                    "location": ["https://example.com/"
                                  "haris-marker"]}, url=url)
            if headers.get("Origin") == bot._TRIO_ORIGIN:
                return resp(200, b"", headers={
                    "access-control-allow-origin":
                        [bot._TRIO_ORIGIN],
                    "access-control-allow-credentials":
                        ["true"]}, url=url)
            return resp(200, b"<html></html>", url=url)

        out = bot.gated_trio_collect(
            "trio.example", request=request,
            page_fetch=fake_page_fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["graphql"]["state"], "open")
        self.assertEqual(out["graphql"]["path"],
                         "/api/graphql")
        self.assertIsNotNone(out["redirect"])
        self.assertEqual(out["redirect"]["param"], "next")
        verdicts = {(c["where"], c["verdict"])
                    for c in out["cors"]}
        self.assertIn(("الصفحة الرئيسية", "critical"),
                      verdicts)

    def test_hardened_target_all_negative(self):
        def request(url, method="GET", data=None,
                    headers=None):
            if method == "POST":
                return resp(400, json.dumps(REFUSAL),
                            url=url)
            if "haris-marker" in url:
                return resp(302, b"", headers={
                    "location": ["/home"]}, url=url)
            return resp(200, b"<html></html>", headers={
                "access-control-allow-origin":
                    ["https://trio.example"]}, url=url)

        out = bot.gated_trio_collect(
            "trio.example", request=request,
            page_fetch=fake_page_fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["graphql"]["state"],
                         "refused")
        self.assertIsNone(out["redirect"])
        self.assertEqual(out["cors"], [])
        section = bot.format_gated_trio_section(out)
        self.assertIn("✅ GraphQL", section)
        self.assertIn("✅ إعادة التوجيه", section)
        self.assertIn("تسميم الكاش ليس ضمن الثلاثي",
                      section)

    def test_dead_target_honest_not_ok(self):
        out = bot.gated_trio_collect(
            "trio.example",
            request=lambda url, method="GET", data=None,
            headers=None: None,
            page_fetch=fake_page_fetch)
        self.assertFalse(out["ok"])
        section = bot.format_gated_trio_section(out)
        self.assertIn("تعذّر تنفيذ الثلاثي", section)


class GateWiringTest(unittest.TestCase):
    REQ = {"ip": "trio.example", "auth_ref": "REF-1"}

    def test_section_absent_without_key(self):
        self.assertNotIn(
            "ثلاثي البوابة",
            bot.format_web_report(self.REQ, {}))
        self.assertNotIn(
            "ثلاثي البوابة",
            bot.format_full_report(self.REQ, {}))

    def test_section_present_with_key(self):
        trio = {"ok": True,
                "graphql": {"state": "absent"},
                "redirect": None, "redirect_checked": 0,
                "cors": []}
        self.assertIn(
            "ثلاثي البوابة",
            bot.format_web_report(
                self.REQ, {"gated_trio": trio}))
        self.assertIn(
            "ثلاثي البوابة",
            bot.format_full_report(
                self.REQ, {"gated_trio": trio}))

    def test_no_ungated_surface(self):
        # no button and no command state for the trio
        self.assertNotIn("gated_trio", str(bot.MAIN_KB))
        self.assertNotIn("ثلاثي", str(bot.MAIN_KB))

    def test_both_approved_flows_attach(self):
        saved = (bot.engine_call, bot.resolve_host_ips,
                 bot.create_web_permit,
                 bot.create_full_permit,
                 bot.gated_trio_collect)
        try:
            bot.engine_call = lambda *a, **k: {"ok": True}
            bot.resolve_host_ips = lambda h: ["192.0.2.1"]
            bot.create_web_permit = lambda *a: "p"
            bot.create_full_permit = lambda *a: "p"
            sentinel = {"ok": True, "marker": 1}
            bot.gated_trio_collect = lambda host: sentinel
            req = {"ip": "trio.example", "id": "r1",
                   "auth_ref": "REF"}
            out_web = bot.run_approved_web_scan(req)
            out_full = bot.run_approved_full_scan(req)
            self.assertIs(out_web["gated_trio"], sentinel)
            self.assertIs(out_full["gated_trio"], sentinel)
        finally:
            (bot.engine_call, bot.resolve_host_ips,
             bot.create_web_permit,
             bot.create_full_permit,
             bot.gated_trio_collect) = saved

    def test_attach_failure_is_declared(self):
        saved = bot.gated_trio_collect
        try:
            def boom(host):
                raise RuntimeError("x")
            bot.gated_trio_collect = boom
            result = {}
            bot._attach_gated_trio(result, "t.example")
            self.assertEqual(result["gated_trio"],
                             {"ok": False,
                              "host": "t.example"})
        finally:
            bot.gated_trio_collect = saved


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")


if __name__ == "__main__":
    unittest.main()
