"""Bot v12.16 source-map leak extension of the secrets card:
(1) for every same-host JS file the v12.8 scan fetched, its
    source map is resolved (sourceMappingURL trailer, else
    <file>.map), fetched (dedicated ~2 MB cap in production)
    and parsed as JSON;
(2) every embedded source in sourcesContent is scanned with
    the same 25 secret families — findings attributed
    «خريطة مصدر: <map> ← <original source>» with line numbers
    inside the source content, values masked as always;
(3) a map carrying sourcesContent is itself a finding —
    «الكود المصدري الكامل منشور علناً» 🟠, upgraded to 🔴
    when secrets are found inside it;
(4) data-URI trailers and cross-host maps are skipped
    (third-party scope is v12.17); a missing/unparseable map
    changes nothing — the pre-v12.16 zero stays honest.
All network access is faked; nothing here touches the
internet. All sample secrets are FAKE fixtures assembled
from fragments, as in the v12.8 suite."""
import json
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

FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc"
FAKE_AWS = "AKIA" + "K7X9P2QW8ZRT4MNB"


def _map_body(sources, contents):
    return json.dumps({
        "version": 3, "file": "app.js",
        "sources": sources, "sourcesContent": contents,
        "names": [], "mappings": "AAAA"})


def _pages_fetch(pages, calls=None):
    def fake_fetch(url):
        if calls is not None:
            calls.append(url)
        if url not in pages:
            raise OSError("404 fixture")
        return {"final_url": url, "status": 200,
                "body": pages[url]}
    return fake_fetch


class SourceMapParseTest(unittest.TestCase):
    def test_valid_map(self):
        sources, contents = bot._sourcemap_parse(
            _map_body(["src/a.js"], ["var a = 1;"]))
        self.assertEqual(sources, ["src/a.js"])
        self.assertEqual(contents, ["var a = 1;"])

    def test_map_without_sources_content(self):
        sources, contents = bot._sourcemap_parse(
            json.dumps({"version": 3, "sources": ["src/a.js"]}))
        self.assertEqual(sources, ["src/a.js"])
        self.assertEqual(contents, [])

    def test_invalid_json_is_not_a_map(self):
        self.assertIsNone(bot._sourcemap_parse("<html>404</html>"))
        self.assertIsNone(bot._sourcemap_parse(""))
        self.assertIsNone(bot._sourcemap_parse("[1,2,3]"))

    def test_json_without_sources_is_not_a_map(self):
        self.assertIsNone(bot._sourcemap_parse(
            json.dumps({"version": 3, "mappings": "AAAA"})))


class SourceMapUrlTest(unittest.TestCase):
    HOST = "h.example"

    def test_relative_trailer(self):
        url = bot._sourcemap_url(
            "https://h.example/static/app.js",
            "code();\n//# sourceMappingURL=app.js.map",
            self.HOST)
        self.assertEqual(
            url, "https://h.example/static/app.js.map")

    def test_absolute_same_host_trailer(self):
        url = bot._sourcemap_url(
            "https://h.example/static/app.js",
            "//# sourceMappingURL=/maps/app.map",
            self.HOST)
        self.assertEqual(url, "https://h.example/maps/app.map")

    def test_last_trailer_wins(self):
        body = ("//# sourceMappingURL=old.map\ncode();\n"
                "//# sourceMappingURL=new.map")
        url = bot._sourcemap_url(
            "https://h.example/a/b.js", body, self.HOST)
        self.assertEqual(url, "https://h.example/a/new.map")

    def test_data_uri_trailer_skipped(self):
        body = ("//# sourceMappingURL=data:application/json;"
                "base64,eyJ2ZXJzaW9uIjozfQ==")
        self.assertIsNone(bot._sourcemap_url(
            "https://h.example/app.js", body, self.HOST))

    def test_cross_host_trailer_skipped(self):
        body = "//# sourceMappingURL=https://cdn.other.net/a.map"
        self.assertIsNone(bot._sourcemap_url(
            "https://h.example/app.js", body, self.HOST))

    def test_fallback_dot_map(self):
        url = bot._sourcemap_url(
            "https://h.example/static/app.js?v=3", "var a = 1;",
            self.HOST)
        self.assertEqual(
            url, "https://h.example/static/app.js.map")

    def test_non_js_without_trailer_has_no_map(self):
        self.assertIsNone(bot._sourcemap_url(
            "https://h.example/app", "var a = 1;", self.HOST))


class SourceMapCollectTest(unittest.TestCase):
    def _dirty_pages(self):
        source = ("// original config\n"
                  f"const stripe = \"{FAKE_STRIPE}\";\n")
        return {
            "https://map.example/":
                '<script src="/app.js"></script>',
            "https://map.example/app.js":
                "minified();\n//# sourceMappingURL=app.js.map",
            "https://map.example/app.js.map": _map_body(
                ["webpack:///./src/config.js"], [source]),
        }

    def test_secret_in_sources_content_detected_masked(self):
        fetch = _pages_fetch(self._dirty_pages())
        res = bot.secrets_collect("https://map.example/", fetch=fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(res["maps_scanned"], 1)
        typed = [f for f in res["findings"]
                 if f.get("kind") != "sourcemap"]
        self.assertEqual(len(typed), 1)
        hit = typed[0]
        self.assertIn("Stripe", hit["type"])
        self.assertIn("خريطة مصدر:", hit["source"])
        self.assertIn("src/config.js", hit["source"])
        self.assertEqual(hit["line"], 2)
        self.assertEqual(hit["masked"],
                         bot._mask_secret(FAKE_STRIPE))
        self.assertNotIn(FAKE_STRIPE, repr(res))

    def test_map_with_secret_upgrades_exposure_to_high(self):
        fetch = _pages_fetch(self._dirty_pages())
        res = bot.secrets_collect("https://map.example/", fetch=fetch)
        expo = [f for f in res["findings"]
                if f.get("kind") == "sourcemap"]
        self.assertEqual(len(expo), 1)
        self.assertEqual(expo[0]["severity"], bot._SEV_HIGH)
        self.assertIn("الكود المصدري الكامل", expo[0]["type"])

    def test_clean_map_is_medium_exposure_only(self):
        pages = {
            "https://clean.example/":
                '<script src="/app.js"></script>',
            "https://clean.example/app.js":
                "x();\n//# sourceMappingURL=app.js.map",
            "https://clean.example/app.js.map": _map_body(
                ["src/util.js"], ["export const ok = 1;\n"]),
        }
        res = bot.secrets_collect(
            "https://clean.example/", fetch=_pages_fetch(pages))
        self.assertEqual(res["maps_scanned"], 1)
        self.assertEqual(len(res["findings"]), 1)
        only = res["findings"][0]
        self.assertEqual(only.get("kind"), "sourcemap")
        self.assertEqual(only["severity"], bot._SEV_MED)
        self.assertEqual(only["masked"], "")

    def test_map_without_content_is_not_a_finding(self):
        pages = {
            "https://bare.example/":
                '<script src="/app.js"></script>',
            "https://bare.example/app.js":
                "x();\n//# sourceMappingURL=app.js.map",
            "https://bare.example/app.js.map": json.dumps(
                {"version": 3, "sources": ["src/a.js"],
                 "mappings": "AAAA"}),
        }
        res = bot.secrets_collect(
            "https://bare.example/", fetch=_pages_fetch(pages))
        self.assertEqual(res["maps_scanned"], 1)
        self.assertEqual(res["findings"], [])

    def test_missing_map_keeps_honest_zero(self):
        pages = {
            "https://nomap.example/":
                '<script src="/app.js"></script>',
            "https://nomap.example/app.js": "var ok = 1;",
        }
        res = bot.secrets_collect(
            "https://nomap.example/", fetch=_pages_fetch(pages))
        self.assertEqual(res["maps_scanned"], 0)
        self.assertEqual(res["findings"], [])

    def test_data_uri_trailer_never_fetched(self):
        calls = []
        pages = {
            "https://data.example/":
                '<script src="/app.js"></script>',
            "https://data.example/app.js":
                "x();\n//# sourceMappingURL=data:application/"
                "json;base64,eyJ9",
        }
        res = bot.secrets_collect(
            "https://data.example/",
            fetch=_pages_fetch(pages, calls))
        self.assertEqual(res["maps_scanned"], 0)
        self.assertFalse(any(".map" in c for c in calls))

    def test_unparseable_map_body_ignored(self):
        pages = {
            "https://soft.example/":
                '<script src="/app.js"></script>',
            "https://soft.example/app.js": "var ok = 1;",
            "https://soft.example/app.js.map":
                "<html>custom 404</html>",
        }
        res = bot.secrets_collect(
            "https://soft.example/", fetch=_pages_fetch(pages))
        self.assertEqual(res["maps_scanned"], 0)
        self.assertEqual(res["findings"], [])


class SourceMapCardTest(unittest.TestCase):
    def test_card_shows_map_count_and_masked_hit(self):
        source = f"const aws = \"{FAKE_AWS}\";\n"
        pages = {
            "https://card.example/":
                '<script src="/app.js"></script>',
            "https://card.example/app.js":
                "x();\n//# sourceMappingURL=app.js.map",
            "https://card.example/app.js.map": _map_body(
                ["src/keys.js"], [source]),
        }
        fetch = _pages_fetch(pages)
        with mock.patch.object(bot, "_secrets_fetch", fetch):
            card = bot.secrets_card_lookup("https://card.example/")
        self.assertIn("خرائط المصدر المفحوصة: 1", card)
        self.assertIn("الكود المصدري الكامل منشور علناً", card)
        self.assertIn(bot._mask_secret(FAKE_AWS), card)
        self.assertNotIn(FAKE_AWS, card)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_prompt_mentions_source_maps(self):
        self.assertIn("خرائط مصدرها", bot.SECRETS_PROMPT)

    def test_catalog_mentions_source_maps(self):
        self.assertIn("خرائط مصدر", bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
