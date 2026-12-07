"""Tests for bot v12.78 — «⛏️ منقّب الكود
الموحّد» (/codemine), stage S4: the
stronger sibling of /ghleaks.

One query (a domain or an organization
name) is mined across the public code
indexes — Sourcegraph's stream API and
grep.app wired, GitHub's code search
gated on the owner's GITHUB_TOKEN — the
answers normalized to (repo, file,
matched line) and DEDUPLICATED across
sources by (repo, path): a file two
sources saw is ONE entry naming both.
Matched lines are SHOWN (the deliberate
difference from the sibling) under the
published masking rules, pinned here:
an assignment-shaped value of 16+ token
chars is cut to its first 4 + «•••» and
flagged, a 15-char value is NOT masked,
a bare 24+ char token line is masked
wholesale, an identifier-shaped line is
not, and masking runs before the
120-char display cut. Every source's
state (answered / failed / unconfigured)
is declared by name on the card, each
source is queried exactly once, and the
privacy suite proves zero storage
statements on the card path.
"""
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 781001
CHAT = 787781

FAKE_VALUE = "FAKEKEY1234567890abcd"   # 21 chars
SHORT_VALUE = "abcdefghijklmno"        # 15 chars
EDGE_VALUE = "abcdefghijklmnop"        # 16 chars
BARE_TOKEN = ("a1b2c3d4e5f6a7b8c9d0e1f2"
              "a3b4c5d6e7f8a9b0")      # 40 hex chars


# ------------------------- stub fetchers

def sg_matches(*specs):
    """specs: (repo, path, [(line_no, text)])."""
    def fetch(_q):
        return [{"repo": r, "path": p,
                 "lines": list(ls)}
                for r, p, ls in specs]
    return fetch


def boom(_q):
    raise RuntimeError("source down")


SG_ONE = sg_matches(
    ("acme/widgets", "src/config.py",
     [(5, f'API_KEY = "{FAKE_VALUE}"'),
      (9, "DEBUG = True")]),
    ("acme/widgets", "README.md",
     [(1, "See https://example.com/docs")]),
    ("other/tool", "main.py",
     [(3, "import example_client")]))

GREP_ONE = sg_matches(
    ("acme/widgets", "src/config.py",
     [(None, f'API_KEY = "{FAKE_VALUE}"')]),
    ("acme/widgets", "docs/usage.md",
     [(None, "run with example.com today")]))

GH_ONE = sg_matches(
    ("acme/widgets", "src/config.py",
     [(None, "plain mention of example.com")]),
    ("acme/widgets", "app/main.py",
     [(None, "import example_client")]))


# ------------------------- real-shape HTTP

class _Resp:

    def __init__(self, body):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        if n is None or n < 0:
            return self._body
        return self._body[:n]


def urlopen_returning(body, capture=None):
    def fake(req, timeout=None):
        if capture is not None:
            capture.append(req)
        return _Resp(body)
    return fake


SG_SSE = (
    "event: filters\n"
    'data: [{"value":"archived:yes"}]\n'
    "\n"
    "event: matches\n"
    "data: [{\"type\": \"content\", "
    "\"path\": \"src/config.py\", "
    "\"repository\": \"github.com/acme/widgets\", "
    "\"lineMatches\": [{\"line\": \"API_KEY = "
    "\\\"FAKEKEY1234567890abcd\\\"\", "
    "\"lineNumber\": 4}]}]\n"
    "\n"
    "event: matches\n"
    "data: [{\"type\": \"content\", "
    "\"path\": \"lib/util.py\", "
    "\"repository\": \"github.com/acme/widgets\", "
    "\"lineMatches\": [{\"line\": \"plain line\", "
    "\"lineNumber\": 9}]}]\n"
    "\n"
    "event: done\n"
    "data: {}\n").encode("utf-8")

GREP_JSON = json.dumps({
    "facets": {"count": 1},
    "hits": {"total": 2, "hits": [
        {"repo": {"raw": "acme/widgets"},
         "path": {"raw": "src/config.py"},
         "content": {"snippet":
                     "API_KEY = &quot;"
                     + FAKE_VALUE + "&quot;\n"
                     "other = 1"}},
        {"repo": {"raw": "acme/widgets"},
         "path": {"raw": "docs/usage.md"},
         "content": {"snippet":
                     "run with <span>example.com"
                     "</span> today"}}]}}).encode("utf-8")

GH_JSON = json.dumps({
    "total_count": 2, "incomplete_results": False,
    "items": [
        {"name": "config.py", "path": "src/config.py",
         "repository": {"full_name": "acme/widgets"},
         "text_matches": [
             {"fragment": f'API_KEY = "{FAKE_VALUE}"'
                          "\nDEBUG = True",
              "matches": [{"text": "example.com",
                           "indices": [0, 11]}]}]},
        {"name": "main.py", "path": "app/main.py",
         "repository": {"full_name": "acme/widgets"},
         "text_matches": [
             {"fragment": "import example_client",
              "matches": []}]}]}).encode("utf-8")


class MaskingTests(unittest.TestCase):

    def test_assignment_value_masked(self):
        disp, sec = bot.codemine_mask_line(
            f'API_KEY = "{FAKE_VALUE}"')
        self.assertTrue(sec)
        self.assertIn("FAKE•••", disp)
        self.assertNotIn(FAKE_VALUE, disp)

    def test_assignment_colon_and_unquoted(self):
        disp, sec = bot.codemine_mask_line(
            f"token: {FAKE_VALUE}")
        self.assertTrue(sec)
        self.assertIn("FAKE•••", disp)
        self.assertNotIn(FAKE_VALUE, disp)

    def test_short_value_not_masked(self):
        line = f'token = "{SHORT_VALUE}"'
        disp, sec = bot.codemine_mask_line(line)
        self.assertFalse(sec)
        self.assertEqual(disp, line)

    def test_edge_value_16_masked(self):
        disp, sec = bot.codemine_mask_line(
            f'password = "{EDGE_VALUE}"')
        self.assertTrue(sec)
        self.assertIn("abcd•••", disp)
        self.assertNotIn(EDGE_VALUE, disp)

    def test_normal_line_shown(self):
        line = 'print("hello example.com world")'
        disp, sec = bot.codemine_mask_line(line)
        self.assertFalse(sec)
        self.assertEqual(disp, line)

    def test_bare_token_masked_wholesale(self):
        disp, sec = bot.codemine_mask_line(BARE_TOKEN)
        self.assertTrue(sec)
        self.assertEqual(disp, "a1b2•••")
        self.assertNotIn(BARE_TOKEN, disp)

    def test_identifier_line_not_masked(self):
        line = "this_is_a_very_long_function_name_here"
        disp, sec = bot.codemine_mask_line(line)
        self.assertFalse(sec)
        self.assertEqual(disp, line)

    def test_long_line_truncated(self):
        line = "word " * 40
        disp, sec = bot.codemine_mask_line(line)
        self.assertFalse(sec)
        self.assertEqual(len(disp), 121)
        self.assertTrue(disp.endswith("…"))

    def test_masking_before_truncation(self):
        line = ("padding " * 20
                + f'api_key = "{FAKE_VALUE}"')
        disp, sec = bot.codemine_mask_line(line)
        self.assertTrue(sec)
        self.assertNotIn(FAKE_VALUE, disp)


class QueryTests(unittest.TestCase):

    def test_domain(self):
        self.assertEqual(
            bot._codemine_query("example.com"),
            "example.com")

    def test_url_unwrapped(self):
        self.assertEqual(
            bot._codemine_query(
                "https://example.com/some/path?x=1"),
            "example.com")

    def test_org_token(self):
        self.assertEqual(
            bot._codemine_query("my-org"), "my-org")
        self.assertEqual(
            bot._codemine_query("Acme_Inc"), "Acme_Inc")

    def test_refusals(self):
        for bad in ("", "   ", "exa mple.com",
                    "foo bar", "a;b.com", "x"):
            with self.assertRaises(ValueError,
                                   msg=bad):
                bot._codemine_query(bad)


class ParserShapeTests(unittest.TestCase):

    def test_sourcegraph_stream_shape(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                urlopen_returning(SG_SSE)):
            out = bot._codemine_sourcegraph(
                "example.com")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["repo"],
                         "acme/widgets")
        self.assertEqual(out[0]["path"],
                         "src/config.py")
        self.assertEqual(
            out[0]["lines"],
            [(5, f'API_KEY = "{FAKE_VALUE}"')])
        self.assertEqual(out[1]["lines"],
                         [(10, "plain line")])

    def test_sourcegraph_failure_raises(self):
        def dead(req, timeout=None):
            raise urllib.error.URLError("no route")
        with mock.patch.object(
                bot.urllib.request, "urlopen", dead):
            with self.assertRaises(Exception):
                bot._codemine_sourcegraph("example.com")

    def test_grepapp_shape(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                urlopen_returning(GREP_JSON)):
            out = bot._codemine_grepapp("example.com")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["repo"], "acme/widgets")
        self.assertEqual(
            out[0]["lines"][0],
            (None, f'API_KEY = "{FAKE_VALUE}"'))
        self.assertEqual(
            out[1]["lines"],
            [(None, "run with example.com today")])

    def test_github_shape_and_auth_header(self):
        capture = []
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                urlopen_returning(GH_JSON, capture)):
            out = bot._codemine_github(
                "example.com", "TESTTOKEN-SYNTH")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["repo"], "acme/widgets")
        self.assertEqual(out[0]["path"], "src/config.py")
        self.assertEqual(
            out[0]["lines"][0],
            (None, f'API_KEY = "{FAKE_VALUE}"'))
        req = capture[0]
        self.assertEqual(req.get_header("Authorization"),
                         "Bearer TESTTOKEN-SYNTH")
        self.assertIn("text-match",
                      req.get_header("Accept"))

    def test_github_401_raises(self):
        def unauth(req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 401, "Unauthorized",
                {}, io.BytesIO(b"{}"))
        with mock.patch.object(
                bot.urllib.request, "urlopen", unauth):
            with self.assertRaises(Exception):
                bot._codemine_github(
                    "example.com", "TESTTOKEN-SYNTH")


class CollectTests(unittest.TestCase):

    def test_dedupe_exact_across_sources(self):
        entries, sources, total = bot.codemine_collect(
            "example.com", sg_fetch=SG_ONE,
            grep_fetch=GREP_ONE, gh_fetch=GH_ONE)
        self.assertEqual(total, 5)
        self.assertEqual(len(entries), 5)
        config = [e for e in entries
                  if e["path"] == "src/config.py"]
        self.assertEqual(len(config), 1)
        self.assertEqual(
            config[0]["sources"],
            ["Sourcegraph", "grep.app", "GitHub"])
        for name in ("Sourcegraph", "grep.app",
                     "GitHub"):
            self.assertEqual(sources[name]["state"],
                             "ok")
        self.assertEqual(
            sources["Sourcegraph"]["hits"], 3)
        self.assertEqual(sources["grep.app"]["hits"], 2)
        self.assertEqual(sources["GitHub"]["hits"], 2)

    def test_secret_line_preferred_for_display(self):
        entries, _s, _t = bot.codemine_collect(
            "example.com", sg_fetch=SG_ONE,
            grep_fetch=boom, gh_fetch=None,
            github_token="")
        config = [e for e in entries
                  if e["path"] == "src/config.py"][0]
        self.assertTrue(config["secret"])
        self.assertEqual(config["line"], 5)
        self.assertIn("FAKE•••", config["snippet"])
        self.assertNotIn(FAKE_VALUE,
                         config["snippet"])

    def test_source_states_declared(self):
        _e, sources, _t = bot.codemine_collect(
            "example.com", sg_fetch=boom,
            grep_fetch=GREP_ONE, gh_fetch=None,
            github_token="")
        self.assertEqual(
            sources["Sourcegraph"]["state"], "failed")
        self.assertEqual(
            sources["grep.app"]["state"], "ok")
        self.assertEqual(
            sources["GitHub"]["state"],
            "unconfigured")

    def test_github_env_token_used_once(self):
        calls = []

        def fake_gh(q, token):
            calls.append((q, token))
            return []
        with mock.patch.object(bot, "_codemine_github",
                               fake_gh):
            _e, sources, _t = bot.codemine_collect(
                "example.com", sg_fetch=sg_matches(),
                grep_fetch=sg_matches(),
                github_token="TESTTOKEN-SYNTH")
        self.assertEqual(
            calls, [("example.com", "TESTTOKEN-SYNTH")])
        self.assertEqual(sources["GitHub"]["state"],
                         "ok")

    def test_github_never_called_unconfigured(self):
        calls = []

        def fake_gh(q, token):
            calls.append((q, token))
            return []
        with mock.patch.object(bot, "_codemine_github",
                               fake_gh):
            bot.codemine_collect(
                "example.com", sg_fetch=sg_matches(),
                grep_fetch=sg_matches(),
                github_token="")
        self.assertEqual(calls, [])

    def test_caps_and_overflow(self):
        many = sg_matches(*[
            ("github.com/acme/widgets",
             f"f{i:03d}.py", [(1, "x")])
            for i in range(105)])
        entries, _s, total = bot.codemine_collect(
            "example.com", sg_fetch=many,
            grep_fetch=sg_matches(), gh_fetch=None,
            github_token="")
        self.assertEqual(total, 105)
        self.assertEqual(len(entries), 100)

    def test_sorting(self):
        entries, _s, _t = bot.codemine_collect(
            "example.com", sg_fetch=SG_ONE,
            grep_fetch=GREP_ONE, gh_fetch=GH_ONE)
        keys = [(e["repo"].lower(), e["path"])
                for e in entries]
        self.assertEqual(keys, sorted(keys))


class CardTests(unittest.TestCase):

    def card(self, **kw):
        kw.setdefault("sg_fetch", SG_ONE)
        kw.setdefault("grep_fetch", GREP_ONE)
        kw.setdefault("gh_fetch", GH_ONE)
        return bot.codemine_card_lookup(
            "example.com", **kw)

    def test_full_card(self):
        card = self.card()
        self.assertIn("⛏️ منقّب الكود الموحّد — "
                      "example.com", card)
        self.assertIn("Sourcegraph: أجاب ✓ — 3 ملفاً",
                      card)
        self.assertIn("grep.app: أجاب ✓ — 2 ملفاً",
                      card)
        self.assertIn("GitHub: أجاب ✓ — 2 ملفاً",
                      card)
        self.assertIn("5 ملفاً مميزاً في 2 مستودعاً",
                      card)
        self.assertIn("📦 acme/widgets", card)
        self.assertIn("src/config.py — السطر 5",
                      card)
        self.assertIn("[Sourcegraph + grep.app "
                      "+ GitHub]", card)
        self.assertIn("FAKE•••", card)
        self.assertNotIn(FAKE_VALUE, card)
        self.assertIn("⚠️ سطر على شكل سرّ — "
                      "القيمة مقنّعة", card)
        self.assertIn(
            "التنقيب يعرض مؤشرات علنية — التحقق "
            "من أي سرّ مزعوم يكون يدوياً وعلى "
            "أصولك أو بتصريح", card)

    def test_failure_and_unconfigured_declared(self):
        card = self.card(sg_fetch=boom, gh_fetch=None,
                         github_token="")
        # re-run with the unconfigured GitHub leg
        card = bot.codemine_card_lookup(
            "example.com", sg_fetch=boom,
            grep_fetch=GREP_ONE, gh_fetch=None,
            github_token="")
        self.assertIn("Sourcegraph: تعذّر الوصول ✖",
                      card)
        self.assertIn("GitHub: غير مهيّأة", card)
        self.assertIn("GITHUB_TOKEN", card)

    def test_all_down_card(self):
        card = bot.codemine_card_lookup(
            "example.com", sg_fetch=boom,
            grep_fetch=boom, gh_fetch=None,
            github_token="")
        self.assertIn("لم يُجب أي مصدر مهيّأ", card)

    def test_zero_hits_card(self):
        card = bot.codemine_card_lookup(
            "example.com", sg_fetch=sg_matches(),
            grep_fetch=sg_matches(), gh_fetch=None,
            github_token="")
        self.assertIn("لا أثر لهذا الهدف", card)

    def test_overflow_counted_on_card(self):
        many = sg_matches(*[
            ("github.com/acme/widgets",
             f"f{i:03d}.py", [(1, "x")])
            for i in range(105)])
        card = bot.codemine_card_lookup(
            "example.com", sg_fetch=many,
            grep_fetch=sg_matches(), gh_fetch=None,
            github_token="")
        self.assertIn("5 ملفاً إضافياً", card)
        self.assertIn("105 ملفاً مميزاً", card)

    def test_bad_query_card(self):
        card = bot.codemine_card_lookup(
            "not a target!", sg_fetch=SG_ONE)
        self.assertTrue(card.startswith("❌"))


class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *a):
        return self._real.__exit__(*a)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


class PrivacyTests(unittest.TestCase):

    def test_zero_storage_on_card_path(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            card = bot.codemine_card_lookup(
                "example.com", sg_fetch=SG_ONE,
                grep_fetch=GREP_ONE, gh_fetch=GH_ONE)
        self.assertIn("منقّب الكود الموحّد", card)
        self.assertEqual(log, [])


class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        bot.send = fake_send
        bot.send_long = fake_long
        self._patches = [
            mock.patch.object(
                bot, "_codemine_sourcegraph", SG_ONE),
            mock.patch.object(
                bot, "_codemine_grepapp", boom),
            mock.patch.dict(os.environ, {},
                            clear=False)]
        for p in self._patches:
            p.start()
        os.environ.pop("GITHUB_TOKEN", None)

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/codemine example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "منقّب الكود الموحّد" in t
            and "acme/widgets" in t
            for t in self.texts()))
        self.assertTrue(any(
            "grep.app: تعذّر الوصول" in t
            for t in self.texts()))
        self.assertTrue(any(
            "GitHub: غير مهيّأة" in t
            for t in self.texts()))
        for t in self.texts():
            self.assertNotIn(FAKE_VALUE, t)

    def test_two_step(self):
        bot.handle_message(self.msg("/codemine"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "codemine_await_query")
        bot.handle_message(self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "منقّب الكود الموحّد" in t
            for t in self.texts()))

    def test_menu_button(self):
        self.cb("codemine_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "codemine_await_query")
        self.assertTrue(any(
            "منقّب الكود الموحّد" in t
            for t in self.texts()))


class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_catalog_item(self):
        self.assertIn("(73) منقّب الكود الموحّد",
                      bot.CATALOG_NOTE)
        self.assertIn("GITHUB_TOKEN",
                      bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("codemine_card", callbacks)


if __name__ == "__main__":
    unittest.main()
