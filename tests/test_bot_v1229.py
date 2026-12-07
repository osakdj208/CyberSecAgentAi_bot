"""Bot v12.29 — «خريطة واجهات API» (/apimap). Recorded
JS/HTML samples only. Extraction from fetch/axios/XHR/
baseURL call contexts and API-shaped string literals;
normalization (numeric/UUID/hex segments collapse,
template params keep their names); dedup across files;
segment-token tagging («devices» never trips «dev»);
host extraction; caps; honest zero on a JS-free page;
the /exposure section rides as INFO findings only."""
import importlib.util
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

_spec = importlib.util.spec_from_file_location(
    "v1214tests", os.path.join(os.path.dirname(__file__),
                               "test_bot_v1214.py"))
_v14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_v14)

APP_JS = """
const cfg = { baseURL: "https://api.fixture.example/v3" };
fetch("/api/v1/users/123");
fetch('/api/v1/users/456/profile');
axios.get("/api/v2/admin/users");
axios.post('/api/v2/auth/login', creds);
xhr.open("GET", "/api/v1/orders/9f8e7d6c5b4a39281706f5e4d3c2b1a0", true);
const tpl = `/api/v2/users/${userId}/posts/${postId}`;
const plain = "/about";
const devices = "/api/v1/devices/latest";
const gql = "/graphql";
const up = "/api/v1/upload/avatar";
fetch("https://api.fixture.example/v3/items/77");
"""

HOME = ('<html><head><script src="/app.js"></script>'
        '<script src="https://cdn.other.example/lib.js">'
        '</script></head><body>مرحبا</body></html>')


def site_fetch(pages):
    def fetch(url):
        if url not in pages:
            raise RuntimeError("no page: " + url)
        return {"final_url": url, "status": 200,
                "body": pages[url]}
    return fetch


def fixture_fetch():
    return site_fetch({
        "https://fixture.example": HOME,
        "https://fixture.example/app.js": APP_JS})


def paths_of(res):
    return {e["path"] for e in res["endpoints"]}


class NormalizeTest(unittest.TestCase):
    def test_numeric_and_uuid_and_hex_collapse(self):
        self.assertEqual(
            bot._apimap_normalize("/api/v1/users/123"),
            ("/api/v1/users/{id}", None))
        self.assertEqual(
            bot._apimap_normalize(
                "/api/v1/jobs/123e4567-e89b-12d3-a456-"
                "426614174000"),
            ("/api/v1/jobs/{uuid}", None))
        self.assertEqual(
            bot._apimap_normalize(
                "/api/v1/o/9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
            ("/api/v1/o/{id}", None))

    def test_template_and_named_params_keep_names(self):
        self.assertEqual(
            bot._apimap_normalize("/api/v2/users/${userId}"),
            ("/api/v2/users/{userId}", None))
        self.assertEqual(
            bot._apimap_normalize("/api/v2/users/:userId"),
            ("/api/v2/users/{userId}", None))
        self.assertEqual(
            bot._apimap_normalize("/api/v2/users/{userId}"),
            ("/api/v2/users/{userId}", None))

    def test_query_and_fragment_dropped(self):
        self.assertEqual(
            bot._apimap_normalize("/api/v1/x?page=2#top"),
            ("/api/v1/x", None))

    def test_absolute_url_gives_host(self):
        path, host = bot._apimap_normalize(
            "https://api.example.com/v3/items/77")
        self.assertEqual(path, "/v3/items/{id}")
        self.assertEqual(host, "api.example.com")

    def test_unqualified_plain_path_rejected(self):
        self.assertIsNone(bot._apimap_normalize("/about"))
        self.assertIsNone(bot._apimap_normalize("/contact/us"))

    def test_call_context_qualifies_any_path(self):
        self.assertEqual(
            bot._apimap_normalize("/submit/form", in_call=True),
            ("/submit/form", None))

    def test_static_files_rejected(self):
        self.assertIsNone(
            bot._apimap_normalize("/api/v1/assets/app.js"))
        self.assertIsNone(
            bot._apimap_normalize("/static/site.css",
                                  in_call=True))


class TagTest(unittest.TestCase):
    def test_segment_tokens(self):
        self.assertEqual(
            bot._apimap_tags("/api/v2/admin/users"),
            ["admin"])
        self.assertEqual(
            bot._apimap_tags("/api/v1/devices/latest"), [])
        self.assertEqual(
            bot._apimap_tags("/api/v1/internal-debug/export"),
            ["debug", "export", "internal"])
        self.assertEqual(
            bot._apimap_tags("/api/v1/users/{id}"), [])


class GroupTest(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(bot._apimap_group("/api/v2/users"),
                         "v2")
        self.assertEqual(bot._apimap_group("/v10/items"),
                         "v10")
        self.assertEqual(bot._apimap_group("/graphql"),
                         "GraphQL")
        self.assertEqual(bot._apimap_group("/api/users"),
                         "API بلا إصدار")
        self.assertEqual(bot._apimap_group("/rest/things"),
                         "REST")


class CollectTest(unittest.TestCase):
    def test_fixture_site_map_exact(self):
        res = bot.apimap_collect("fixture.example",
                                 fetch=fixture_fetch())
        self.assertTrue(res["ok"])
        self.assertEqual(res["files_scanned"], 2)
        self.assertEqual(paths_of(res), {
            "/api/v1/users/{id}",
            "/api/v1/users/{id}/profile",
            "/api/v2/admin/users",
            "/api/v2/auth/login",
            "/api/v1/orders/{id}",
            "/api/v2/users/{userId}/posts/{postId}",
            "/api/v1/devices/latest",
            "/graphql",
            "/api/v1/upload/avatar",
            "/v3",
            "/v3/items/{id}",
        })
        # /about never qualifies; cross-origin script never
        # fetched (same-host discipline)
        self.assertNotIn("/about", paths_of(res))

    def test_dedup_merges_and_methods_union(self):
        res = bot.apimap_collect("fixture.example",
                                 fetch=fixture_fetch())
        users = [e for e in res["endpoints"]
                 if e["path"] == "/api/v1/users/{id}"][0]
        self.assertEqual(users["hits"], 1)
        admin = [e for e in res["endpoints"]
                 if e["path"] == "/api/v2/admin/users"][0]
        self.assertEqual(admin["methods"], ["GET"])
        self.assertEqual(admin["tags"], ["admin"])
        login = [e for e in res["endpoints"]
                 if e["path"] == "/api/v2/auth/login"][0]
        self.assertEqual(login["methods"], ["POST"])
        self.assertEqual(login["tags"], ["auth"])

    def test_base_hosts_reported(self):
        res = bot.apimap_collect("fixture.example",
                                 fetch=fixture_fetch())
        self.assertIn("api.fixture.example", res["base_hosts"])
        self.assertEqual(res["tagged"], 3)

    def test_js_free_page_honest_zero(self):
        fetch = site_fetch({
            "https://plain.example":
                "<html><body>لا كود هنا</body></html>"})
        res = bot.apimap_collect("plain.example", fetch=fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(res["endpoints"], [])
        with mock.patch.object(bot, "_secrets_fetch", fetch):
            card = bot.apimap_card_lookup("plain.example")
        self.assertIn("لا واجهات مكتشفة", card)

    def test_homepage_failure_is_honest(self):
        def boom(url):
            raise RuntimeError("down")
        res = bot.apimap_collect("fixture.example", fetch=boom)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّبت زيارة الصفحة", res["text"])

    def test_failed_js_counted_partial(self):
        pages = {"https://fixture.example": HOME}
        res = bot.apimap_collect("fixture.example",
                                 fetch=site_fetch(pages))
        self.assertTrue(res["ok"])
        self.assertEqual(res["failed"], 1)

    def test_file_cap(self):
        scripts = "".join(
            f'<script src="/f{i}.js"></script>'
            for i in range(30))
        pages = {"https://cap.example": f"<html>{scripts}</html>"}
        for i in range(30):
            pages[f"https://cap.example/f{i}.js"] = \
                'fetch("/api/v1/x");'
        res = bot.apimap_collect("cap.example",
                                 fetch=site_fetch(pages))
        self.assertEqual(res["files_scanned"],
                         1 + bot._SECRETS_MAX_FILES)


class CardTest(unittest.TestCase):
    def test_card_groups_tags_and_no_probe_note(self):
        with mock.patch.object(bot, "_secrets_fetch",
                               fixture_fetch()):
            card = bot.apimap_card_lookup("fixture.example")
        self.assertIn("[v2]", card)
        self.assertIn("/api/v2/admin/users", card)
        self.assertIn("يستحق المراجعة", card)
        self.assertIn("لم يُطلب أيٌّ من نقاط النهاية", card)
        self.assertIn("api.fixture.example", card)

    def test_card_input_validation(self):
        self.assertIn("❌", bot.apimap_card_lookup("!!"))


class ExposureSectionTest(unittest.TestCase):
    def test_tagged_endpoints_ride_as_info(self):
        home = ('<html><script src="/app.js"></script>'
                '</html>')
        js = 'axios.get("/api/v2/admin/users");' \
             'fetch("/api/v1/ping");'

        def secrets_fetch(url):
            body = js if url.endswith("/app.js") else home
            return {"final_url": url, "status": 200,
                    "body": body}
        deps = _v14.clean_deps(secrets_fetch=secrets_fetch)
        data = bot.exposure_build("fixture.example", deps=deps)
        comps = [c for c in data["components"]
                 if c["category"] == "apimap"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "apimap"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["severity"], bot._SEV_INFO)
        self.assertIn("/api/v2/admin/users", mine[0]["title"])
        # INFO deducts nothing
        self.assertEqual(
            data["score"],
            bot.exposure_score(data["findings"])[0])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("apimap_card", datas)
        self.assertIn("🗺️", bot.APIMAP_PROMPT)


if __name__ == "__main__":
    unittest.main()
