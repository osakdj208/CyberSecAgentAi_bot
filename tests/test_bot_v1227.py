"""Bot v12.27 brand-name packages (/packages). Recorded
registry payloads only. The two finding kinds are kept
distinct under test: a planted FAKE key in one npm
description is a masked SECRET finding, while the other
packages are name-matches only; a PyPI 404 set is an
honest zero (404 is a clean signal, not a failure);
candidate generation is bounded and deduped."""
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

FAKE_GH = "ghp_" + "Ab3dEf6hIj9Kl2Mn4Op5Qr6St7Uv8Wx9Yz0A"

NPM_PAYLOAD = {"objects": [
    {"package": {"name": "fixturebrand",
                 "description": f"official sdk, token "
                                f"{FAKE_GH} inside docs",
                 "author": {"name": "Fixture Team"},
                 "version": "1.0.0"},
     "downloads": {"monthly": 12345}},
    {"package": {"name": "fixturebrand-utils",
                 "description": "helpers for the brand",
                 "publisher": {"username": "someoneelse"},
                 "version": "0.3.0"},
     "downloads": {"monthly": 50}},
    {"package": {"name": "fixturebrand-react",
                 "description": "react bindings",
                 "version": "2.0.0"},
     "downloads": {"monthly": 7}}]}

PYPI_HIT = {"info": {"name": "fixturebrand",
                     "version": "1.2.3",
                     "author": "Fixture Team",
                     "summary": "brand client",
                     "description": "long text, no secrets"}}


def npm_fetch(url):
    return dict(NPM_PAYLOAD)


def pypi_fetch_factory(hits=None):
    hits = hits or {}

    def fetch(url):
        name = url.rsplit("/pypi/", 1)[1].split("/json")[0]
        return hits.get(name)
    return fetch


def boom(*a, **k):
    raise RuntimeError("blocked")


class CandidatesTest(unittest.TestCase):
    def test_bounded_dedup_documented(self):
        cands = bot.packages_pypi_candidates("fixturebrand")
        self.assertEqual(len(cands), len(set(cands)))
        self.assertLessEqual(len(cands), 30)
        for want in ("fixturebrand", "fixturebrand-io",
                     "fixturebrandio", "fixturebrand-api",
                     "fixturebrand-sdk", "fixturebrand-cli"):
            self.assertIn(want, cands)

    def test_normalizes_domain_label(self):
        cands = bot.packages_pypi_candidates("my-brand")
        self.assertIn("my-brand", cands)
        self.assertIn("mybrand", cands)


class CollectTest(unittest.TestCase):
    def test_npm_secret_masked_and_matches_separate(self):
        secrets, matches, sources = bot.packages_collect(
            "fixturebrand.example",
            npm_fetch=npm_fetch,
            pypi_fetch=pypi_fetch_factory())
        self.assertTrue(sources["npm"])
        self.assertTrue(sources["PyPI"])
        self.assertEqual(len(secrets), 1)
        self.assertIn("GitHub", secrets[0]["type"])
        self.assertEqual(secrets[0]["masked"],
                         bot._mask_secret(FAKE_GH))
        self.assertNotIn(FAKE_GH, repr(secrets))
        names = {m["name"] for m in matches}
        self.assertEqual(names, {"fixturebrand",
                                 "fixturebrand-utils",
                                 "fixturebrand-react"})
        # name-matches carry registry detail, no secrets
        utils_match = [m for m in matches
                       if m["name"]
                       == "fixturebrand-utils"][0]
        self.assertIn("someoneelse", utils_match["detail"])
        self.assertIn("50", utils_match["detail"])

    def test_pypi_hit_scanned_and_listed(self):
        secrets, matches, _ = bot.packages_collect(
            "fixturebrand",
            npm_fetch=lambda url: {"objects": []},
            pypi_fetch=pypi_fetch_factory(
                {"fixturebrand": dict(PYPI_HIT)}))
        self.assertEqual(secrets, [])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["registry"], "PyPI")
        self.assertIn("1.2.3", matches[0]["detail"])

    def test_pypi_404_set_honest_zero(self):
        secrets, matches, sources = bot.packages_collect(
            "fixturebrand",
            npm_fetch=lambda url: {"objects": []},
            pypi_fetch=pypi_fetch_factory())
        self.assertTrue(sources["PyPI"])   # 404s answered
        self.assertEqual(secrets, [])
        self.assertEqual(matches, [])

    def test_pypi_secret_in_description(self):
        hit = {"info": {"name": "fixturebrand",
                        "version": "0.1", "author": "",
                        "summary": "",
                        "description": f"key {FAKE_GH}"}}
        secrets, _, _ = bot.packages_collect(
            "fixturebrand",
            npm_fetch=lambda url: {"objects": []},
            pypi_fetch=pypi_fetch_factory(
                {"fixturebrand": hit}))
        self.assertEqual(len(secrets), 1)
        self.assertNotIn(FAKE_GH, repr(secrets))

    def test_registry_failure_declared(self):
        secrets, matches, sources = bot.packages_collect(
            "fixturebrand", npm_fetch=boom,
            pypi_fetch=boom)
        self.assertFalse(sources["npm"])
        self.assertFalse(sources["PyPI"])


class CardTest(unittest.TestCase):
    def test_card_two_kinds_distinct(self):
        with mock.patch.object(bot, "_packages_get_json",
                               npm_fetch), \
                mock.patch.object(
                    bot, "_packages_get_json_or_none",
                    pypi_fetch_factory()):
            card = bot.packages_card_lookup("fixturebrand")
        self.assertIn("أسرار بأنماط معروفة", card)
        self.assertIn("حزم تحمل الاسم", card)
        self.assertIn("لا يثبت الانتحال", card)
        self.assertNotIn(FAKE_GH, card)
        self.assertIn(bot._mask_secret(FAKE_GH), card)

    def test_card_all_down(self):
        with mock.patch.object(bot, "_packages_get_json",
                               boom), \
                mock.patch.object(
                    bot, "_packages_get_json_or_none", boom):
            card = bot.packages_card_lookup("fixturebrand")
        self.assertIn("تعذّر الوصول إلى سجلّات الحزم",
                      card)

    def test_card_input_validation(self):
        self.assertIn("❌", bot.packages_card_lookup("x"))


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("packages_card", datas)
        self.assertIn("📦", bot.PACKAGES_PROMPT)


if __name__ == "__main__":
    unittest.main()
