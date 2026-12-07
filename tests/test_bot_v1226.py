"""Bot v12.26 paste-site leak hunt (/pastes). Both wired
sources are exercised with RECORDED payloads: psbdmp
(API v3 shape, verified against the service's own API
reference) and the GitHub Gists public firehose.
Discipline under test: a gist that does not mention the
query is never a finding even when its content carries
a secret pattern; raw paste text never reaches the
card; a failed source is declared, and when both fail
the card gives no verdict."""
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

# Fake Stripe-style key assembled from fragments.
FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDar" + "jt1zdp7dc"
FAKE_AWS_ID = "AKIA" + "IOSFODNN7" + "QWERTY1"

# Recorded NORMALIZED fetcher payloads (the shape
# _pastes_psbdmp returns after parsing the API v3 body).
PSBDMP_DIRTY = [{
    "id": "AbC123xY", "date": "2024-05-01 10:00",
    "text": f"config for fixture.example\nkey: {FAKE_STRIPE}\n"}]
PSBDMP_PLAIN = [{
    "id": "ZzZ999aa", "date": "2024-06-02 11:00",
    "text": "notes about fixture.example hosting\n"}]

# Recorded NORMALIZED page (the shape _pastes_gists_page
# returns after parsing the API body).
GISTS_PAGE = [
    {"id": "g1", "url": "https://gist.github.com/u/g1",
     "description": "deploy notes for fixture.example",
     "created": "2026-12-01T00:00:00Z",
     "files": [{"name": "deploy.txt",
                "raw_url": "https://raw/g1"}]},
    {"id": "g2", "url": "https://gist.github.com/u/g2",
     "description": "random snippets",
     "created": "2026-12-01T00:01:00Z",
     "files": [{"name": "fixture.example.md",
                "raw_url": "https://raw/g2"}]},
    {"id": "g3", "url": "https://gist.github.com/u/g3",
     "description": "unrelated stuff",
     "created": "2026-12-01T00:02:00Z",
     "files": [{"name": "other.txt",
                "raw_url": "https://raw/g3"}]}]

GIST_CONTENTS = {
    "https://raw/g1": f"host fixture.example\n"
                      f"aws key {FAKE_AWS_ID}\n",
    "https://raw/g2": "just a mention of the domain in "
                      "prose, nothing else\n",
    # g3 carries a secret but never mentions the query:
    # query-scoping discipline says it is NOT a finding
    "https://raw/g3": f"someone else's key {FAKE_STRIPE}\n"}


def boom(*a, **k):
    raise RuntimeError("blocked")


class PsbdmpTest(unittest.TestCase):
    def test_dirty_dump_typed_masked(self):
        findings, sources, _ = bot.pastes_collect(
            "fixture.example",
            psbdmp_fetch=lambda q: list(PSBDMP_DIRTY),
            gists_fetch=boom)
        self.assertTrue(sources["psbdmp"])
        self.assertFalse(sources["GitHub Gists"])
        self.assertEqual(len(findings), 1)
        hit = findings[0]
        self.assertIn("Stripe", hit["type"])
        self.assertEqual(hit["masked"],
                         bot._mask_secret(FAKE_STRIPE))
        self.assertEqual(hit["date"], "2024-05-01 10:00")
        self.assertNotIn(FAKE_STRIPE, repr(findings))

    def test_plain_dump_is_mention(self):
        findings, _, _ = bot.pastes_collect(
            "fixture.example",
            psbdmp_fetch=lambda q: list(PSBDMP_PLAIN),
            gists_fetch=boom)
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0]["type"])

    def test_empty_result_honest_zero(self):
        findings, sources, _ = bot.pastes_collect(
            "fixture.example",
            psbdmp_fetch=lambda q: [],
            gists_fetch=lambda: [])
        self.assertTrue(all(sources.values()))
        self.assertEqual(findings, [])


class GistsTest(unittest.TestCase):
    def _collect(self):
        return bot.pastes_collect(
            "fixture.example",
            psbdmp_fetch=boom,
            gists_fetch=lambda: [dict(g) for g in
                                 GISTS_PAGE],
            raw_fetch=lambda url: GIST_CONTENTS[url])

    def test_description_hit_with_secret(self):
        findings, sources, _ = self._collect()
        self.assertTrue(sources["GitHub Gists"])
        typed = [f for f in findings if f["type"]]
        self.assertEqual(len(typed), 1)
        self.assertIn("AWS", typed[0]["type"])
        self.assertNotIn(FAKE_AWS_ID, repr(findings))

    def test_filename_hit_is_plain_mention(self):
        findings, _, _ = self._collect()
        plain = [f for f in findings if not f["type"]]
        self.assertTrue(any("g2" in f["where"]
                            for f in plain))

    def test_unrelated_gist_secret_never_reported(self):
        findings, _, _ = self._collect()
        self.assertNotIn(bot._mask_secret(FAKE_STRIPE),
                         repr(findings))
        self.assertFalse(any("g3" in f["where"]
                             for f in findings))

    def test_raw_fetch_budget_enforced(self):
        many = [{"id": f"x{i}",
                 "url": f"https://gist.github.com/u/x{i}",
                 "description": "fixture.example",
                 "created": None,
                 "files": [{"name": f"f{j}.txt",
                            "raw_url": f"https://raw/x{i}/{j}"}
                           for j in range(3)]}
                for i in range(30)]
        calls = []

        def raw(url):
            calls.append(url)
            return "fixture.example mention"

        bot.pastes_collect(
            "fixture.example", psbdmp_fetch=boom,
            gists_fetch=lambda: many, raw_fetch=raw)
        self.assertLessEqual(len(calls),
                             bot._PASTES_MAX_RAW)


class CardTest(unittest.TestCase):
    def test_card_declares_failed_source(self):
        with mock.patch.object(bot, "_pastes_psbdmp",
                               boom), \
                mock.patch.object(
                    bot, "_pastes_gists_page",
                    lambda: [dict(g) for g in GISTS_PAGE]), \
                mock.patch.object(
                    bot, "_pastes_get",
                    lambda url, limit:
                        GIST_CONTENTS[url]):
            card = bot.pastes_card_lookup("fixture.example")
        self.assertIn("psbdmp: تعذّر", card)
        self.assertIn("GitHub Gists: أجاب", card)
        self.assertNotIn(FAKE_AWS_ID, card)
        self.assertNotIn("aws key", card)  # no raw snippet

    def test_card_all_sources_down(self):
        with mock.patch.object(bot, "_pastes_psbdmp",
                               boom), \
                mock.patch.object(bot, "_pastes_gists_page",
                                  boom):
            card = bot.pastes_card_lookup("fixture.example")
        self.assertIn("تعذّر الوصول إلى مصادر اللصق",
                      card)

    def test_card_input_validation(self):
        self.assertIn("❌", bot.pastes_card_lookup("ab"))


class ParserTest(unittest.TestCase):
    """The fetchers' raw-API -> normalized parsing, fed
    recorded raw bodies through _pastes_get."""

    def test_psbdmp_raw_shape(self):
        import json as _json
        raw = _json.dumps([{
            "id": "KF7hDTp1", "tags": "none",
            "time": "2018-11-29 14:18",
            "text": "hello fixture"}])
        with mock.patch.object(bot, "_pastes_get",
                               lambda url, limit: raw):
            out = bot._pastes_psbdmp("fixture")
        self.assertEqual(out, [{
            "id": "KF7hDTp1", "date": "2018-11-29 14:18",
            "text": "hello fixture"}])

    def test_gists_raw_shape(self):
        import json as _json
        raw = _json.dumps([{
            "id": "abc", "html_url": "https://gist/abc",
            "description": "d",
            "created_at": "2026-01-01T00:00:00Z",
            "files": {"a.txt": {"raw_url": "https://r/a"},
                      "b.txt": {"language": "Text"}}}])
        with mock.patch.object(bot, "_pastes_get",
                               lambda url, limit: raw):
            out = bot._pastes_gists_page()
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["url"], "https://gist/abc")
        # files without a raw_url are dropped
        self.assertEqual(out[0]["files"],
                         [{"name": "a.txt",
                           "raw_url": "https://r/a"}])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("pastes_card", datas)
        self.assertIn("📋", bot.PASTES_PROMPT)


if __name__ == "__main__":
    unittest.main()
