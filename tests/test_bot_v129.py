"""Bot v12.9 GitHub public-leaks card:
(1) bounded queries over two unauthenticated public code
    indexes (Sourcegraph GraphQL + grep.app): the bare domain,
    then the domain paired with five secret keywords;
(2) matched lines pass through the v12.8 secret patterns —
    typed findings show MASKED values only, raw snippets are
    never rendered anywhere;
(3) dedupe by (repo, path, masked value) and a 20-finding cap;
(4) honest zero state, and honest per-source failure: a dead
    source is declared, both dead is an explicit error card.
All network access is mocked; nothing here touches the internet.
Sample secrets below are FAKE fixtures assembled from fragments."""
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

FAKE_AWS = "AKIA" + "K7X9P2QW8ZRT4MNB"
FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc"


def sg_match(repo, path, lines):
    return {"repo": repo, "path": path,
            "lines": [(n, t) for n, t in lines]}


def make_fetch(matches_by_marker, fail=False):
    """Fake source fetcher: returns matches whose marker word
    appears in the query text; raises when fail=True."""
    def fetch(query):
        if fail:
            raise OSError("source down")
        out = []
        for marker, matches in matches_by_marker.items():
            if marker in query:
                out.extend(matches)
        return out
    return fetch


class QueryBuildingTest(unittest.TestCase):
    def test_six_bounded_queries(self):
        queries = bot.ghleaks_build_queries("example.com")
        self.assertEqual(len(queries), 6)
        self.assertEqual(queries[0], "example.com")
        joined = " ".join(queries)
        for kw in ("api_key", "secret", "password", "token",
                   "config"):
            self.assertIn(f"example.com {kw}", queries)
        self.assertTrue(all("example.com" in q for q in queries))


class SourcegraphQueryShapeTest(unittest.TestCase):
    def test_query_braces_balanced(self):
        # Regression: a missing closing brace made the live API
        # reject every query while mocked parser tests stayed
        # green — the live proof caught it, this pins it.
        q = bot._GHLEAKS_SG_QUERY
        self.assertEqual(q.count("{"), q.count("}"))
        self.assertIn("FileMatch", q)


class SourcegraphParsingTest(unittest.TestCase):
    # Trimmed REAL response shape captured live from
    # sourcegraph.com/.api/graphql (query: example.com api_key).
    PAYLOAD = {
        "data": {"search": {"results": {"matchCount": 2, "results": [
            {"__typename": "FileMatch",
             "file": {"path": "docs/env-set.md"},
             "repository": {"name": "github.com/wheels-dev/wheels"},
             "lineMatches": [
                 {"preview": "wheels env set API_KEY=<redacted>",
                  "lineNumber": 160, "offsetAndLengths": [[20, 7]]}]},
            {"__typename": "CommitSearchResult",
             "message": "ignore me"},
        ]}}}}

    def test_parses_file_matches_only(self):
        raw = json.dumps(self.PAYLOAD).encode()

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return raw

        with mock.patch.object(bot.urllib.request, "urlopen",
                               lambda req, timeout=0: Resp()):
            out = bot._ghleaks_sourcegraph("example.com api_key")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["repo"],
                         "github.com/wheels-dev/wheels")
        self.assertEqual(out[0]["path"], "docs/env-set.md")
        # lineNumber is 0-based in the API; the card is 1-based.
        self.assertEqual(out[0]["lines"][0][0], 161)

    def test_api_errors_raise(self):
        raw = json.dumps({"errors": [{"message": "bad"}]}).encode()

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return raw

        with mock.patch.object(bot.urllib.request, "urlopen",
                               lambda req, timeout=0: Resp()):
            with self.assertRaises(RuntimeError):
                bot._ghleaks_sourcegraph("example.com")


class GrepAppParsingTest(unittest.TestCase):
    PAYLOAD = {"facets": {}, "hits": {"total": 1, "hits": [
        {"repo": {"raw": "owner/repo"},
         "path": {"raw": "config/app.py"},
         "content": {"snippet":
                     "10\tKEY = <mark>\"abc\"</mark>\n"}}]}}

    def test_parses_and_strips_markup(self):
        raw = json.dumps(self.PAYLOAD).encode()

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return raw

        with mock.patch.object(bot.urllib.request, "urlopen",
                               lambda req, timeout=0: Resp()):
            out = bot._ghleaks_grepapp("example.com")
        self.assertEqual(out[0]["repo"], "owner/repo")
        self.assertEqual(out[0]["path"], "config/app.py")
        self.assertNotIn("<mark>", out[0]["lines"][0][1])


class CollectTest(unittest.TestCase):
    def test_typed_finding_masked_and_attributed(self):
        match = sg_match("github.com/acme/app", "config/prod.py",
                         [(41, f'AWS_KEY = "{FAKE_AWS}"')])
        findings, sources = bot.ghleaks_collect(
            "acme.example", sg_fetch=make_fetch({"acme": [match]}),
            grep_fetch=make_fetch({}))
        self.assertTrue(sources["Sourcegraph"])
        self.assertTrue(sources["grep.app"])
        typed = [f for f in findings if f["type"]]
        self.assertEqual(len(typed), 1)
        self.assertIn("AWS", typed[0]["type"])
        self.assertEqual(typed[0]["masked"],
                         bot._mask_secret(FAKE_AWS))
        self.assertEqual(typed[0]["line"], 41)
        self.assertNotIn(FAKE_AWS, repr(findings))

    def test_plain_mention_has_no_secret_type(self):
        match = sg_match("github.com/acme/site", "README.md",
                         [(3, "see https://acme.example/docs")])
        findings, _ = bot.ghleaks_collect(
            "acme.example", sg_fetch=make_fetch({"acme": [match]}),
            grep_fetch=make_fetch({}))
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0]["type"])

    def test_typed_file_suppresses_its_plain_mention(self):
        plain = sg_match("github.com/acme/app", "config/prod.py",
                         [(1, "# acme.example config")])
        typed = sg_match("github.com/acme/app", "config/prod.py",
                         [(9, f'K = "{FAKE_STRIPE}"')])
        findings, _ = bot.ghleaks_collect(
            "acme.example",
            sg_fetch=make_fetch({"acme.example": [plain],
                                 "secret": [typed]}),
            grep_fetch=make_fetch({}))
        files = {(f["repo"], f["path"]) for f in findings}
        self.assertEqual(len(files), 1)
        self.assertTrue(all(f["type"] for f in findings))

    def test_dedupe_and_cap(self):
        matches = [sg_match(f"github.com/o/r{i}", "a.py",
                            [(1, f'K = "{FAKE_AWS}"')])
                   for i in range(30)]
        findings, _ = bot.ghleaks_collect(
            "acme.example",
            sg_fetch=make_fetch({"acme": matches}),
            grep_fetch=make_fetch({"acme": matches}))
        self.assertLessEqual(len(findings),
                             bot._GHLEAKS_MAX_FINDINGS)

    def test_dead_source_declared_not_fatal(self):
        findings, sources = bot.ghleaks_collect(
            "acme.example", sg_fetch=make_fetch({}, fail=True),
            grep_fetch=make_fetch({}))
        self.assertFalse(sources["Sourcegraph"])
        self.assertTrue(sources["grep.app"])
        self.assertEqual(findings, [])


class CardTest(unittest.TestCase):
    def test_zero_state_and_source_status(self):
        with mock.patch.object(bot, "ghleaks_collect",
                               lambda d: ([], {"Sourcegraph": True,
                                               "grep.app": False})):
            card = bot.ghleaks_card_lookup("acme.example")
        self.assertIn("لا تسرّبات ظاهرة", card)
        self.assertIn("Sourcegraph: أجاب ✓", card)
        self.assertIn("grep.app: تعذّر ✖", card)
        self.assertIn("لا يستخدم أي رمز وصول شخصي", card)

    def test_both_sources_dead_is_honest_error(self):
        with mock.patch.object(
                bot, "ghleaks_collect",
                lambda d: ([], {"Sourcegraph": False,
                                "grep.app": False})):
            card = bot.ghleaks_card_lookup("acme.example")
        self.assertIn("لا فحص ولا تخمين", card)

    def test_card_never_shows_raw_secret_or_snippet(self):
        match = sg_match("github.com/acme/app", "config/prod.py",
                         [(41, f'AWS_KEY = "{FAKE_AWS}"')])
        with mock.patch.object(bot, "_ghleaks_sourcegraph",
                               make_fetch({"acme": [match]})), \
                mock.patch.object(bot, "_ghleaks_grepapp",
                                  make_fetch({})):
            card = bot.ghleaks_card_lookup("acme.example")
        self.assertNotIn(FAKE_AWS, card)
        self.assertNotIn("AWS_KEY =", card)   # raw snippet text
        self.assertIn(bot._mask_secret(FAKE_AWS), card)
        self.assertIn("github.com/acme/app", card)
        self.assertIn("السطر 41", card)

    def test_invalid_domain_rejected(self):
        card = bot.ghleaks_card_lookup("not a host!!")
        self.assertTrue(card.startswith("❌"))

    def test_url_input_reduced_to_domain(self):
        seen = {}

        def fake_collect(domain):
            seen["domain"] = domain
            return [], {"Sourcegraph": True, "grep.app": True}

        with mock.patch.object(bot, "ghleaks_collect", fake_collect):
            bot.ghleaks_card_lookup("https://sub.acme.example/path")
        self.assertEqual(seen["domain"], "sub.acme.example")


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("gh_leaks", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99129},
                                "from": {"id": 99129},
                                "text": "/ghleaks"})
        self.assertEqual(bot.STATE[99129]["step"], "gh_await_domain")
        self.assertTrue(any("تسرّبات GitHub" in t for t in sent))
        bot.STATE.pop(99129, None)


if __name__ == "__main__":
    unittest.main()
