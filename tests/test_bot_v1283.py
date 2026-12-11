"""Tests for bot v12.83 — «📡 رادار
أسرار منظمة GitHub» (/ghradar +
/ghcheck + /ghlist + /ghremove),
expert-list stage E3: a continuous
watch over a GitHub organization's
PUBLIC code for NEW secret-shaped
lines, reusing the Code Miner's
(v12.78) sources and classifier.

Pinned here: the baseline build exact
(only classifier-secret-shaped lines
enter; the benign «password» comment
and the short-value assignment are
excluded by the published boundary;
a foreign org's line is excluded by
the local owner filter); the
never-store rule (a whole-DB scan for
the synthetic values after registration
AND after an alert round, and their
absence from every card); the
new-entry alert fixture (round 2 adds
one -> exactly one alert entry,
masked); disappeared entries counted,
never alerted, and gone only on
complete rounds (an incomplete round
counts none); the all-sources-fail
round (no baseline, declared, retried);
the GitHub leg's unconfigured
declaration while Sourcegraph works,
and its configured merge into one
entry's sources; caps; the
own-data-only discipline (non-leak);
the due window; and the handler flows
for all four commands.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 831001
OTHER = 831002
CHAT = 837831

T0 = 1_800_000_000.0
DAY = 86400.0

ORG = "acme"

SECRET_A = "ALPHASECRET1111aaaa"     # 19 chars
SECRET_B = "BRAVOSECRET2222bbbb"     # 19 chars
SECRET_FOREIGN = "FOREIGNSECRET3333cccc"
BARE_TOKEN = ("a1b2c3d4e5f6a7b8c9d0"
              "e1f2a3b4c5d6e7f8a9b0")  # 40 hex

CONFIG_LINE = f'API_KEY = "{SECRET_A}"'
TOKEN_LINE = f'ACCESS_TOKEN = "{SECRET_B}"'


# ------------------------- stub fetchers

def sg_round(table):
    """table: {keyword: [matches]}; a
    missing keyword answers []. Fetchers
    take (org, keyword) like the real
    scoped legs."""
    def fetch(_org, keyword):
        return table.get(keyword, [])
    return fetch


def boom_fetch(_org, _keyword):
    raise RuntimeError("source down")


def flaky_fetch(table, bad_keyword):
    """Answers the table except one
    keyword, which raises — an incomplete
    round."""
    def fetch(org, keyword):
        if keyword == bad_keyword:
            raise RuntimeError("one query down")
        return table.get(keyword, [])
    return fetch


BASE_TABLE = {
    "api_key": [
        {"repo": "github.com/acme/widgets",
         "path": "src/config.py",
         "lines": [(5, CONFIG_LINE),
                   (9, "DEBUG = True")]}],
    "password": [
        {"repo": "acme/widgets",
         "path": "src/auth.py",
         "lines": [(3, "# the password is "
                       "stored in the vault"),
                   (7, 'password = "short"')]}],
    "secret": [
        {"repo": "other-org/tool",
         "path": "x.py",
         "lines": [(1, f'SECRET = '
                       f'"{SECRET_FOREIGN}"')]}],
    "private_key": [
        {"repo": "acme/keys",
         "path": "keys.txt",
         "lines": [(1, BARE_TOKEN)]}],
}

ROUND2_TABLE = dict(BASE_TABLE)
ROUND2_TABLE["access_token"] = [
    {"repo": "acme/api",
     "path": "svc/tokens.py",
     "lines": [(12, TOKEN_LINE)]}]

EMPTY_TABLE = {}


def clean_db():
    with bot.db() as c:
        c.execute("DELETE FROM gh_radar_orgs")
        c.execute(
            "DELETE FROM gh_radar_entries")


def db_dump():
    """Every value in every table, as text
    — the never-store scan surface."""
    chunks = []
    with bot.db() as c:
        tables = [r[0] for r in c.execute(
            "SELECT name FROM sqlite_master"
            " WHERE type='table'").fetchall()]
        for t in tables:
            for row in c.execute(
                    f"SELECT * FROM {t}"):
                chunks.append(str(tuple(row)))
    return "\n".join(chunks)


class RadarCase(unittest.TestCase):

    def setUp(self):
        clean_db()

    def register(self, table=BASE_TABLE,
                 org=ORG, uid=USER, **kw):
        kw.setdefault("github_token", "")
        return bot.ghradar_register_card(
            uid, org, sg_fetch=sg_round(table),
            now=T0, **kw)


# ------------------------- org parsing

class OrgParseTest(unittest.TestCase):

    def test_valid_forms(self):
        self.assertEqual(bot._ghr_org("acme"),
                         "acme")
        self.assertEqual(bot._ghr_org("@acme"),
                         "acme")
        self.assertEqual(
            bot._ghr_org("https://github.com/acme"),
            "acme")
        self.assertEqual(
            bot._ghr_org("github.com/acme/"),
            "acme")
        self.assertEqual(
            bot._ghr_org("my-org-2"), "my-org-2")
        # a pasted repo path resolves to its
        # owner org (the documented URL-form
        # tolerance, as in the other parsers)
        self.assertEqual(
            bot._ghr_org(
                "https://github.com/acme/widgets"),
            "acme")
        self.assertEqual(
            bot._ghr_org("acme/widgets"), "acme")

    def test_invalid_forms(self):
        for bad in ("", "  ", "-acme", "acme-",
                    "ac--me", "ac me", "acme!",
                    "a" * 40):
            with self.assertRaises(ValueError):
                bot._ghr_org(bad)


# ------------------------- census

class CensusTest(RadarCase):

    def test_baseline_census_exact(self):
        entries, sources, complete = \
            bot.ghradar_census(
                ORG, sg_fetch=sg_round(BASE_TABLE),
                github_token="")
        self.assertTrue(complete)
        self.assertEqual(len(entries), 2)
        keys = {(e["repo"], e["path"])
                for e in entries.values()}
        self.assertEqual(
            keys, {("acme/widgets",
                    "src/config.py"),
                   ("acme/keys", "keys.txt")})
        cfg = next(e for e in entries.values()
                   if e["path"] == "src/config.py")
        self.assertEqual(cfg["line"], 5)
        self.assertEqual(cfg["preview"],
                         'API_KEY = "ALPH•••"')
        self.assertEqual(cfg["sources"],
                         ["Sourcegraph"])
        bare = next(e for e in entries.values()
                    if e["path"] == "keys.txt")
        self.assertEqual(bare["preview"],
                         "a1b2•••")
        self.assertEqual(
            sources["Sourcegraph"]["state"], "ok")
        self.assertEqual(
            sources["Sourcegraph"]["answered"], 7)
        self.assertEqual(
            sources["Sourcegraph"]["entries"], 2)
        self.assertEqual(
            sources["GitHub"]["state"],
            "unconfigured")

    def test_benign_and_foreign_excluded(self):
        entries, _s, _c = bot.ghradar_census(
            ORG, sg_fetch=sg_round(BASE_TABLE),
            github_token="")
        paths = {e["path"]
                 for e in entries.values()}
        # the benign password comment + the
        # short-value assignment live in
        # auth.py: not assignment-shaped at
        # the published boundary, so the
        # file never enters the radar set.
        self.assertNotIn("src/auth.py", paths)
        # the foreign org's secret-shaped
        # line is filtered locally.
        self.assertNotIn("x.py", paths)
        for e in entries.values():
            self.assertNotIn(SECRET_FOREIGN,
                             e["preview"])

    def test_same_line_two_keywords_dedupes(self):
        table = dict(BASE_TABLE)
        table["secret"] = [
            {"repo": "acme/widgets",
             "path": "src/config.py",
             "lines": [(5, CONFIG_LINE)]}]
        entries, _s, _c = bot.ghradar_census(
            ORG, sg_fetch=sg_round(table),
            github_token="")
        self.assertEqual(len(entries), 2)

    def test_github_configured_merges_sources(self):
        def gh_fetch(_org, keyword):
            if keyword == "api_key":
                return [{"repo": "acme/widgets",
                         "path": "src/config.py",
                         "lines": [(5, CONFIG_LINE)]}]
            return []
        entries, sources, complete = \
            bot.ghradar_census(
                ORG, sg_fetch=sg_round(BASE_TABLE),
                gh_fetch=gh_fetch,
                github_token="synthetic")
        self.assertTrue(complete)
        self.assertEqual(len(entries), 2)
        cfg = next(e for e in entries.values()
                   if e["path"] == "src/config.py")
        self.assertEqual(
            cfg["sources"],
            ["Sourcegraph", "GitHub"])
        self.assertEqual(
            sources["GitHub"]["state"], "ok")

    def test_all_sources_fail(self):
        entries, sources, complete = \
            bot.ghradar_census(
                ORG, sg_fetch=boom_fetch,
                github_token="")
        self.assertEqual(entries, {})
        self.assertEqual(
            sources["Sourcegraph"]["state"],
            "failed")
        self.assertFalse(complete)

    def test_partial_failure_is_incomplete(self):
        entries, sources, complete = \
            bot.ghradar_census(
                ORG,
                sg_fetch=flaky_fetch(BASE_TABLE,
                                     "secret"),
                github_token="")
        self.assertFalse(complete)
        self.assertEqual(
            sources["Sourcegraph"]["answered"], 6)
        self.assertEqual(len(entries), 2)


# ------------------------- registration

class RegisterTest(RadarCase):

    def test_register_builds_baseline(self):
        card = self.register()
        self.assertIn("خط الأساس: 2 إدخالاً",
                      card)
        self.assertIn("Sourcegraph: أجاب ✓",
                      card)
        self.assertIn("GitHub: غير مهيّأة",
                      card)
        row = bot.ghradar_get_org(USER, ORG)
        self.assertTrue(row["has_baseline"])
        stored = bot.ghradar_entries_for(
            USER, ORG)
        self.assertEqual(len(stored), 2)
        cfg = next(e for e in stored
                   if e["path"] == "src/config.py")
        self.assertEqual(cfg["preview"],
                         'API_KEY = "ALPH•••"')
        self.assertEqual(cfg["line_no"], 5)
        self.assertEqual(
            cfg["sources"], ["Sourcegraph"])
        self.assertEqual(len(cfg["line_hash"]),
                         64)

    def test_register_never_stores_values(self):
        self.register()
        dump = db_dump()
        self.assertNotIn(SECRET_A, dump)
        self.assertNotIn(SECRET_FOREIGN, dump)
        self.assertNotIn(BARE_TOKEN, dump)

    def test_register_duplicate_and_cap(self):
        self.register()
        card = self.register()
        self.assertIn("مسجّلة في رادار", card)
        self.register(org="org-two")
        self.register(org="org-three")
        card = self.register(org="org-four")
        self.assertIn("بلغت حدّ الرادار", card)
        self.assertIsNone(
            bot.ghradar_get_org(USER, "org-four"))

    def test_register_all_fail_no_baseline(self):
        card = bot.ghradar_register_card(
            USER, ORG, sg_fetch=boom_fetch,
            github_token="", now=T0)
        self.assertIn("فشلت جولة الأساس كلها",
                      card)
        self.assertIn("Sourcegraph: تعذّر "
                      "الوصول", card)
        row = bot.ghradar_get_org(USER, ORG)
        self.assertIsNotNone(row)
        self.assertFalse(row["has_baseline"])
        self.assertEqual(
            bot.ghradar_entries_for(USER, ORG),
            [])
        # retried: a later manual check with
        # a working source builds the
        # baseline then, silently as news.
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=sg_round(BASE_TABLE),
            github_token="", now=T0 + 60)
        self.assertIn("بُني خط الأساس الآن",
                      card)
        self.assertTrue(bot.ghradar_get_org(
            USER, ORG)["has_baseline"])
        self.assertEqual(
            len(bot.ghradar_entries_for(
                USER, ORG)), 2)

    def test_register_invalid_org(self):
        card = bot.ghradar_register_card(
            USER, "not an org!",
            sg_fetch=sg_round(BASE_TABLE),
            github_token="", now=T0)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(
            bot.ghradar_orgs_for(USER), [])


# ------------------------- check rounds

class CheckTest(RadarCase):

    def test_no_news_round(self):
        self.register()
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=sg_round(BASE_TABLE),
            github_token="", now=T0 + 3600)
        self.assertIn("لا جديد", card)
        self.assertEqual(
            len(bot.ghradar_entries_for(
                USER, ORG)), 2)

    def test_new_entry_exactly_one(self):
        self.register()
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=sg_round(ROUND2_TABLE),
            github_token="", now=T0 + 3600)
        self.assertIn("أسطر جديدة على شكل "
                      "أسرار (1)", card)
        self.assertIn("svc/tokens.py", card)
        self.assertIn('ACCESS_TOKEN = '
                      '"BRAV•••"', card)
        self.assertNotIn(SECRET_B, card)
        stored = bot.ghradar_entries_for(
            USER, ORG)
        self.assertEqual(len(stored), 3)
        # and the value never reached storage
        self.assertNotIn(SECRET_B, db_dump())

    def test_disappeared_counted_not_alerted(self):
        self.register()
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=sg_round(EMPTY_TABLE),
            github_token="", now=T0 + 3600)
        self.assertIn("لا جديد", card)
        self.assertIn("اختفى 2 إدخالاً", card)
        self.assertEqual(
            bot.ghradar_entries_for(USER, ORG),
            [])
        # a reappearance is news again
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=sg_round(BASE_TABLE),
            github_token="", now=T0 + 7200)
        self.assertIn("أسطر جديدة على شكل "
                      "أسرار (2)", card)

    def test_incomplete_round_counts_no_gone(self):
        self.register()
        card = bot.ghradar_check_card(
            USER, ORG,
            sg_fetch=flaky_fetch(EMPTY_TABLE,
                                 "secret"),
            github_token="", now=T0 + 3600)
        self.assertIn("لم تُحسب الاختفاءات",
                      card)
        self.assertEqual(
            len(bot.ghradar_entries_for(
                USER, ORG)), 2)

    def test_failed_round_changes_nothing(self):
        self.register()
        card = bot.ghradar_check_card(
            USER, ORG, sg_fetch=boom_fetch,
            github_token="", now=T0 + 3600)
        self.assertIn("فشلت جولة الفحص كلها",
                      card)
        self.assertEqual(
            len(bot.ghradar_entries_for(
                USER, ORG)), 2)

    def test_check_not_own_org(self):
        self.register()
        card = bot.ghradar_check_card(
            OTHER, ORG,
            sg_fetch=sg_round(BASE_TABLE),
            github_token="", now=T0 + 3600)
        self.assertIn("ليست من منظماتك", card)


# ------------------------- due + alert

class DueAlertTest(RadarCase):

    def test_due_window(self):
        self.register()
        self.assertEqual(
            bot.ghradar_due(T0 + 23 * 3600), [])
        due = bot.ghradar_due(T0 + 25 * 3600)
        self.assertIn((USER, ORG), due)

    def test_run_due_alerts_new_only(self):
        self.register()
        sent = []
        res = bot.ghradar_run_due(
            [(USER, ORG)],
            sg_fetch=sg_round(ROUND2_TABLE),
            github_token="", now=T0 + 25 * 3600,
            notify=lambda uid, text:
                sent.append((uid, text)))
        self.assertEqual(len(sent), 1)
        uid, text = sent[0]
        self.assertEqual(uid, USER)
        self.assertIn("تنبيه رادار أسرار",
                      text)
        self.assertIn("svc/tokens.py", text)
        self.assertIn("BRAV•••", text)
        self.assertNotIn(SECRET_B, text)
        self.assertEqual(
            len(res[(USER, ORG)]["new"]), 1)
        self.assertNotIn(SECRET_B, db_dump())

    def test_run_due_silent_on_disappear(self):
        self.register()
        sent = []
        res = bot.ghradar_run_due(
            [(USER, ORG)],
            sg_fetch=sg_round(EMPTY_TABLE),
            github_token="", now=T0 + 25 * 3600,
            notify=lambda uid, text:
                sent.append((uid, text)))
        self.assertEqual(sent, [])
        self.assertEqual(
            res[(USER, ORG)]["gone"], 2)

    def test_run_due_silent_on_failure(self):
        self.register()
        sent = []
        res = bot.ghradar_run_due(
            [(USER, ORG)], sg_fetch=boom_fetch,
            github_token="", now=T0 + 25 * 3600,
            notify=lambda uid, text:
                sent.append((uid, text)))
        self.assertEqual(sent, [])
        self.assertFalse(res[(USER, ORG)]["ok"])


# ------------------------- list + remove

class ListRemoveTest(RadarCase):

    def test_list_and_remove(self):
        self.register()
        card = bot.ghradar_list_card(USER)
        self.assertIn("منظمة «acme»", card)
        self.assertIn("خط الأساس: 2 إدخالاً",
                      card)
        self.assertTrue(
            bot.ghradar_remove(USER, ORG))
        self.assertEqual(
            bot.ghradar_orgs_for(USER), [])
        self.assertEqual(
            bot.ghradar_entries_for(USER, ORG),
            [])
        card = bot.ghradar_list_card(USER)
        self.assertIn("لا منظمات مسجّلة", card)

    def test_non_leak(self):
        self.register()
        card = bot.ghradar_list_card(OTHER)
        self.assertNotIn("acme", card)
        self.assertFalse(
            bot.ghradar_remove(OTHER, ORG))
        self.assertIsNotNone(
            bot.ghradar_get_org(USER, ORG))
        self.assertEqual(
            len(bot.ghradar_entries_for(
                USER, ORG)), 2)


# ------------------------- handler flows

def _sg_dispatcher(table):
    """A bot._codemine_sourcegraph stub:
    the composed query ends with the
    keyword, so dispatch on it."""
    def fetch(query_text):
        for keyword in bot._GHR_KEYWORDS:
            if query_text.rstrip().endswith(
                    keyword):
                return table.get(keyword, [])
        return []
    return fetch


class HandlerFlowTest(RadarCase):

    def setUp(self):
        clean_db()
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        bot.send = fake_send
        bot.send_long = fake_send
        self._patches = [
            mock.patch.object(
                bot, "_codemine_sourcegraph",
                _sg_dispatcher(BASE_TABLE)),
            mock.patch.object(
                bot, "_codemine_github_token",
                lambda: None)]
        for p in self._patches:
            p.start()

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
                "message": {"chat":
                            {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_ghradar_one_shot(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "خط الأساس: 2 إدخالاً" in t
            for t in self.texts()))
        self.assertIsNotNone(
            bot.ghradar_get_org(USER, ORG))

    def test_ghradar_two_step(self):
        bot.handle_message(self.msg("/ghradar"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "ghradar_await_org")
        bot.handle_message(self.msg("acme"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "سُجّلت منظمة" in t
            for t in self.texts()))

    def test_ghradar_callback(self):
        self.cb("ghradar_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "ghradar_await_org")
        self.assertTrue(any(
            "رادار أسرار GitHub" in t
            for t in self.texts()))

    def test_ghcheck_and_ghlist_handlers(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/ghcheck acme"))
        self.assertTrue(any(
            "لا جديد" in t
            for t in self.texts()))
        self.sent.clear()
        bot.handle_message(self.msg("/ghlist"))
        self.assertTrue(any(
            "منظمة «acme»" in t
            for t in self.texts()))

    def test_ghcheck_two_step(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        bot.handle_message(self.msg("/ghcheck"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "ghcheck_await_org")
        bot.handle_message(self.msg("acme"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "فحص رادار أسرار" in t
            for t in self.texts()))

    def test_ghremove_handler(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/ghremove acme"))
        self.assertTrue(any(
            "أُزيلت منظمة" in t
            for t in self.texts()))
        self.assertIsNone(
            bot.ghradar_get_org(USER, ORG))

    def test_ghremove_two_step(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        bot.handle_message(
            self.msg("/ghremove"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "ghremove_await_org")
        bot.handle_message(self.msg("acme"))
        self.assertIsNone(
            bot.ghradar_get_org(USER, ORG))

    def test_handler_non_leak(self):
        bot.handle_message(
            self.msg("/ghradar acme"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/ghcheck acme", uid=OTHER))
        self.assertTrue(any(
            "ليست من منظماتك" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.103")

    def test_catalog_item(self):
        self.assertIn("(82) رادار أسرار "
                      "منظمة GitHub",
                      bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("ghradar_card", callbacks)


if __name__ == "__main__":
    unittest.main()
