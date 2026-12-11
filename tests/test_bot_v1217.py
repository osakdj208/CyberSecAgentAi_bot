"""Bot v12.17 third-party scripts extension of the secrets
card: cross-origin <script src> files the page loads are
fetched too (bounded: <= _SECRETS_MAX_EXTERNAL_FILES,
standard ~750 KB cap), scanned with the same 25 families
(and their source maps, resolved against the script's own
host), but every finding is attributed to the external
host that serves the file and rendered under its own
subheading «من ملفات خارجية» — attribution honesty: the
leak lives in a vendor file the page loads. Header counts
split (ملفات النطاق N · خارجية M). Same-host behavior is
unchanged. All network access is faked; all sample secrets
are FAKE fixtures assembled from fragments."""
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

FAKE_GH = "ghp_" + "Ab3dEf5hIj7kLm9nOp1qRs3tUv5wXy7zAb3d"
FAKE_SLACK = ("xoxb-" + "274839201847-2748392018473-"
              + "Ab3dEf5hIj7kLm9nOp1q")


def _pages_fetch(pages, calls=None):
    def fake_fetch(url):
        if calls is not None:
            calls.append(url)
        if url not in pages:
            raise OSError("404 fixture")
        return {"final_url": url, "status": 200,
                "body": pages[url]}
    return fake_fetch


def _mixed_pages():
    return {
        "https://site.example/": (
            '<script src="/own.js"></script>'
            '<script src="https://cdn.vendor.net/widget.js">'
            "</script>"),
        "https://site.example/own.js": "var clean = 1;",
        "https://cdn.vendor.net/widget.js":
            f'var tok = "{FAKE_GH}";',
    }


class ExternalCollectTest(unittest.TestCase):
    def test_external_dirty_attributed(self):
        res = bot.secrets_collect(
            "https://site.example/",
            fetch=_pages_fetch(_mixed_pages()))
        self.assertTrue(res["ok"])
        self.assertEqual(res["files_scanned"], 2)
        self.assertEqual(res["external_scanned"], 1)
        self.assertEqual(len(res["findings"]), 1)
        hit = res["findings"][0]
        self.assertEqual(hit.get("external_host"),
                         "cdn.vendor.net")
        self.assertTrue(
            hit["source"].startswith("cdn.vendor.net"))
        self.assertEqual(hit["masked"],
                         bot._mask_secret(FAKE_GH))
        self.assertNotIn(FAKE_GH, repr(res))

    def test_external_cap(self):
        scripts = "".join(
            f'<script src="https://cdn{i}.vendor.net/x.js">'
            "</script>" for i in range(12))
        pages = {"https://cap.example/": scripts}
        for i in range(12):
            pages[f"https://cdn{i}.vendor.net/x.js"] = \
                "var ok = 1;"
        calls = []
        res = bot.secrets_collect(
            "https://cap.example/",
            fetch=_pages_fetch(pages, calls))
        self.assertEqual(res["external_scanned"],
                         bot._SECRETS_MAX_EXTERNAL_FILES)
        ext_calls = [c for c in calls
                     if "vendor.net" in c
                     and c.endswith("/x.js")]
        self.assertEqual(len(ext_calls),
                         bot._SECRETS_MAX_EXTERNAL_FILES)

    def test_external_failure_counted_not_fatal(self):
        pages = {
            "https://down.example/":
                '<script src="https://gone.vendor.net/x.js">'
                "</script>",
        }
        res = bot.secrets_collect(
            "https://down.example/",
            fetch=_pages_fetch(pages))
        self.assertTrue(res["ok"])
        self.assertEqual(res["external_scanned"], 0)
        self.assertEqual(res["failed"], 1)
        self.assertEqual(res["findings"], [])

    def test_external_source_map_attributed(self):
        source = f'var s = "{FAKE_SLACK}";\n'
        map_body = json.dumps({
            "version": 3,
            "sources": ["src/widget.js"],
            "sourcesContent": [source],
            "names": [], "mappings": "AAAA"})
        pages = {
            "https://shop.example/":
                '<script src="https://cdn.vendor.net/w.js">'
                "</script>",
            "https://cdn.vendor.net/w.js":
                "w();\n//# sourceMappingURL=w.js.map",
            "https://cdn.vendor.net/w.js.map": map_body,
        }
        res = bot.secrets_collect(
            "https://shop.example/",
            fetch=_pages_fetch(pages))
        self.assertEqual(res["maps_scanned"], 1)
        typed = [f for f in res["findings"]
                 if f.get("kind") != "sourcemap"]
        self.assertEqual(len(typed), 1)
        self.assertEqual(typed[0].get("external_host"),
                         "cdn.vendor.net")
        self.assertIn("خريطة مصدر:", typed[0]["source"])
        self.assertNotIn(FAKE_SLACK, repr(res))


class ExternalCardTest(unittest.TestCase):
    def test_card_external_subheading_and_split_counts(self):
        fetch = _pages_fetch(_mixed_pages())
        with mock.patch.object(bot, "_secrets_fetch", fetch):
            card = bot.secrets_card_lookup(
                "https://site.example/")
        self.assertIn("ملفات النطاق 2 · خارجية 1", card)
        self.assertIn("منها من ملفات خارجية: 1", card)
        self.assertIn("🧩 من ملفات خارجية", card)
        head, _, tail = card.partition("🧩 من ملفات خارجية")
        self.assertNotIn("cdn.vendor.net", head)
        self.assertIn("cdn.vendor.net", tail)
        self.assertIn(bot._mask_secret(FAKE_GH), tail)
        self.assertNotIn(FAKE_GH, card)

    def test_card_without_external_has_no_subheading(self):
        pages = {
            "https://plain.example/":
                '<script src="/a.js"></script>',
            "https://plain.example/a.js": "var ok = 1;",
        }
        fetch = _pages_fetch(pages)
        with mock.patch.object(bot, "_secrets_fetch", fetch):
            card = bot.secrets_card_lookup(
                "https://plain.example/")
        self.assertIn("خارجية 0", card)
        self.assertNotIn("🧩 من ملفات خارجية", card)
        self.assertIn("لا تسرّب ظاهر", card)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_prompt_and_catalog_mention_external(self):
        self.assertIn("خارجية", bot.SECRETS_PROMPT)
        self.assertIn("من ملفات خارجية", bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
