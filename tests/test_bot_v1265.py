"""Tests for bot v12.65 — «رادار تغيير التكنولوجيا»
(/techwatch).

The tech-change radar as a composition over the
/tech fingerprint leg and the /cve KEV machinery,
with every fetcher stubbed: stack normalization
(versions kept only where the fingerprint itself
discloses them; the Server header split into its
product tokens); the hand-computed diff fixture
(1 added + 1 removed + 1 version move + an
unversioned-signal change counted as added/removed,
never as a version move); registration in both
modes (manual host list; program mode from the
caller's own dossier, incl. the asset cap with
skipped roots named, and twin-fed baselines with
the twin source named and the live fetcher
poisoned); baseline honesty (a failed asset is
«بلا خط أساس» and its first later success builds
the baseline — never a change, in the manual card
and in the lazy runner alike); KEV correlation
with the feed stubbed (exact count line, absent →
no line, failure → declared, no fabricated
number); the lazy due/run cycle alerting ONLY on
real change; management cards; the own-data-only
discipline (non-leak); and the handler flows
(/techwatch*, the states, the techwatch_card
callback, and the /tech prefix regression).
"""
import datetime
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 651001
OTHER = 651002
CHAT = 777651

UTC = datetime.timezone.utc
NOW = datetime.datetime(
    2026, 12, 7, 12, 0, tzinfo=UTC).timestamp()
NOW2 = NOW + 25 * 3600
NOW3 = NOW + 50 * 3600

PROG = "برنامج مثال"
WATCH = "مراقبتي"


def fetched(headers, body="", cookies=""):
    return {"final_url": "https://example.com/",
            "status": 200, "headers": headers,
            "cookies": cookies, "body": body,
            "truncated": False}


FETCH_MIN = fetched({"server": "nginx/1.24.0"})

COM_V1 = fetched(
    {"server": "nginx/1.24.0",
     "x-powered-by": "PHP/8.1.2"},
    '<link href="/wp-content/themes/x/style.css">'
    '<script src="/js/jquery-3.6.0.min.js">'
    "</script>")
COM_V2 = fetched(
    {"server": "nginx/1.26.1",
     "x-powered-by": "PHP/8.1.2"},
    '<link href="/sites/default/files/x.css">'
    '<script src="/js/jquery-3.6.0.min.js">'
    "</script>")
ORG_V1 = fetched(
    {"server": "Apache"},
    '<script src="/js/jquery.min.js"></script>')
ORG_V2 = fetched(
    {"server": "Apache"},
    '<script src="/js/jquery-3.7.1.min.js">'
    "</script>")

BOOM = RuntimeError("network down")


def fetch_of(table, default=None):
    def _fetch(url):
        host = urllib.parse.urlparse(url).hostname
        val = table.get(host, default)
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise RuntimeError(f"no stub for {host}")
        return val
    return _fetch


FETCH_V1 = fetch_of({"example.com": COM_V1,
                     "example.org": ORG_V1})
FETCH_V2 = fetch_of({"example.com": COM_V2,
                     "example.org": ORG_V2})

KEV_ENTRIES = [
    {"cveID": "CVE-2025-0001",
     "vendorProject": "Nginx", "product": "nginx"},
    {"cveID": "CVE-2025-0002",
     "vendorProject": "F5", "product": "NGINX Plus"},
    {"cveID": "CVE-2025-0003",
     "vendorProject": "WordPress",
     "product": "WordPress"},
    {"cveID": "CVE-2025-0004",
     "vendorProject": "Acme", "product": "Widget"}]


def kev_of(entries):
    def _kev():
        if isinstance(entries, Exception):
            raise entries
        return entries
    return _kev


def stack_map(stack):
    return {r["key"]: (r["label"], r["version"])
            for r in stack}


def make_dossier(uid=USER, name=PROG,
                 in_assets=("example.com",
                            "example.org")):
    extracted = {"in": list(in_assets), "out": [],
                 "prohibitions": [], "headers": [],
                 "bounty": []}
    bot._prog_save_dossier(
        uid, name, extracted, "نص سياسة محفوظ",
        {"built_ts": NOW, "roots": {},
         "skipped": []}, NOW)


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM tech_watches")
        c.execute("DELETE FROM tech_watch_assets")
        c.execute("DELETE FROM program_twins")
        c.execute("DELETE FROM program_dossiers")


class StackTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_stack_normalization_v1(self):
        stack = bot.techwatch_stack(
            bot.tech_detect(COM_V1))
        m = stack_map(stack)
        self.assertEqual(m["server:nginx"],
                         ("nginx", "1.24.0"))
        self.assertEqual(m["منصة التشغيل:php"],
                         ("PHP", "8.1.2"))
        self.assertEqual(
            m["نظام إدارة المحتوى:wordpress"],
            ("WordPress", None))
        self.assertEqual(
            m["مكتبة javascript:jquery"],
            ("jQuery", "3.6.0"))
        self.assertEqual(len(stack), 5)

    def test_stack_server_composite_split(self):
        f = fetched(
            {"server": "Apache/2.4.57 (Unix) "
                       "OpenSSL/3.0.9"})
        m = stack_map(bot.techwatch_stack(
            bot.tech_detect(f)))
        self.assertEqual(m["server:apache"],
                         ("Apache", "2.4.57"))
        self.assertEqual(m["server:openssl"],
                         ("OpenSSL", "3.0.9"))
        self.assertEqual(len(m), 2)

    def test_diff_hand_computed(self):
        old = [
            {"key": "a", "label": "A",
             "version": "1.0"},
            {"key": "b", "label": "B",
             "version": None},
            {"key": "c", "label": "C",
             "version": "2.0"},
            {"key": "d", "label": "D",
             "version": None}]
        new = [
            {"key": "a", "label": "A",
             "version": "1.1"},
            {"key": "c", "label": "C",
             "version": "2.0"},
            {"key": "d", "label": "D",
             "version": "3.0"},
            {"key": "e", "label": "E",
             "version": None}]
        d = bot.techwatch_diff(old, new)
        self.assertEqual(
            d["version"],
            [{"label": "A", "old": "1.0",
              "new": "1.1"}])
        self.assertEqual(
            [r["label"] for r in d["removed"]],
            ["B", "D"])
        self.assertEqual(
            [r["label"] for r in d["added"]],
            ["D", "E"])
        # the presence flip (d) is added+removed,
        # NEVER a version move
        self.assertNotIn(
            "D", [v["label"] for v in d["version"]])
        self.assertEqual(d["total"], 5)

    def test_diff_no_change(self):
        stack = bot.techwatch_stack(
            bot.tech_detect(COM_V1))
        d = bot.techwatch_diff(stack, stack)
        self.assertEqual(d["total"], 0)

    def test_diff_real_stacks(self):
        old = bot.techwatch_stack(
            bot.tech_detect(COM_V1))
        new = bot.techwatch_stack(
            bot.tech_detect(COM_V2))
        d = bot.techwatch_diff(old, new)
        self.assertEqual(
            d["version"],
            [{"label": "nginx", "old": "1.24.0",
              "new": "1.26.1"}])
        self.assertEqual(
            [r["label"] for r in d["added"]],
            ["Drupal"])
        self.assertEqual(
            [r["label"] for r in d["removed"]],
            ["WordPress"])
        self.assertEqual(d["total"], 3)


class KevTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_kev_counts_exact(self):
        detected = bot.tech_detect(COM_V2)
        counts = bot.techwatch_kev_counts(
            detected, kev_fetch=kev_of(KEV_ENTRIES))
        # nginx matches entries 1+2; WordPress is
        # not in the NEW stack; php/drupal/jquery
        # match nothing in the stubbed feed.
        self.assertEqual(counts, {"nginx": 2})

    def test_kev_absent_no_counts(self):
        detected = bot.tech_detect(COM_V2)
        counts = bot.techwatch_kev_counts(
            detected,
            kev_fetch=kev_of([KEV_ENTRIES[3]]))
        self.assertEqual(counts, {})

    def test_kev_failure_is_none(self):
        detected = bot.tech_detect(COM_V2)
        counts = bot.techwatch_kev_counts(
            detected, kev_fetch=kev_of(BOOM))
        self.assertIsNone(counts)

    def test_kev_no_mapped_product_short_circuits(self):
        f = fetched({}, '<script src="https://'
                        'www.googletagmanager.com/'
                        'gtm.js"></script>')
        detected = bot.tech_detect(f)
        self.assertTrue(detected)
        # a raising feed proves it is never read
        counts = bot.techwatch_kev_counts(
            detected, kev_fetch=kev_of(BOOM))
        self.assertEqual(counts, {})


class RegistrationTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_register_manual(self):
        card = bot.techwatch_register_card(
            USER, WATCH + "\nexample.com\nexample.org",
            tech_fetch=FETCH_V1, now=NOW)
        self.assertIn("سُجّلت مراقبة", card)
        self.assertIn("المصدر: قائمة يدوية", card)
        self.assertIn("nginx 1.24.0", card)
        self.assertIn("WordPress", card)
        watches = bot.techwatch_watches_for(USER)
        self.assertEqual(len(watches), 1)
        self.assertEqual(watches[0]["source"],
                         "manual")
        assets = bot.techwatch_assets_for(
            USER, WATCH)
        self.assertEqual(
            [a["asset"] for a in assets],
            ["example.com", "example.org"])
        self.assertTrue(
            all(a["baseline_ok"] for a in assets))
        com = next(a for a in assets
                   if a["asset"] == "example.com")
        self.assertEqual(
            stack_map(com["stack"])["server:nginx"],
            ("nginx", "1.24.0"))

    def test_register_failed_asset_no_baseline(self):
        fetch = fetch_of({"example.com": COM_V1,
                          "example.org": BOOM})
        card = bot.techwatch_register_card(
            USER, WATCH + "\nexample.com\nexample.org",
            tech_fetch=fetch, now=NOW)
        self.assertIn("بلا خط أساس", card)
        self.assertIn("example.org", card)
        assets = {a["asset"]: a for a in
                  bot.techwatch_assets_for(USER, WATCH)}
        self.assertEqual(
            assets["example.org"]["baseline_ok"], 0)
        self.assertIsNone(
            assets["example.org"]["stack"])
        self.assertEqual(
            assets["example.com"]["baseline_ok"], 1)

    def test_register_parse_errors(self):
        card = bot.techwatch_register_card(
            USER, WATCH + "\nnot a host!!",
            tech_fetch=FETCH_V1, now=NOW)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(
            bot.techwatch_watches_for(USER), [])
        hosts = "\n".join(
            f"h{i}.example.com" for i in range(16))
        card = bot.techwatch_register_card(
            USER, WATCH + "\n" + hosts,
            tech_fetch=FETCH_V1, now=NOW)
        self.assertIn("يتجاوز الحدّ", card)
        card = bot.techwatch_register_card(
            USER, "x\nexample.com",
            tech_fetch=FETCH_V1, now=NOW)
        self.assertTrue(card.startswith("❌"))

    def test_register_dedupe_and_url_tokens(self):
        name, hosts = bot.techwatch_parse_registration(
            "قائمتي\nhttps://example.com/path\n"
            "example.com, example.org")
        self.assertEqual(name, "قائمتي")
        self.assertEqual(hosts, ["example.com",
                                 "example.org"])

    def test_register_duplicate_and_watch_cap(self):
        text = WATCH + "\nexample.com"
        bot.techwatch_register_card(
            USER, text, tech_fetch=FETCH_V1, now=NOW)
        card = bot.techwatch_register_card(
            USER, text, tech_fetch=FETCH_V1, now=NOW)
        self.assertIn("مسجّلة في رادار تقنيتك "
                      "أصلاً", card)
        for i in range(4):
            bot.techwatch_register_card(
                USER, f"مراقبة {i}\nexample.com",
                tech_fetch=fetch_of(
                    {}, default=FETCH_MIN), now=NOW)
        card = bot.techwatch_register_card(
            USER, "سادسة\nexample.com",
            tech_fetch=fetch_of({}, default=FETCH_MIN),
            now=NOW)
        self.assertIn("بلغت حدّ الرادار", card)
        self.assertEqual(
            len(bot.techwatch_watches_for(USER)), 5)

    def test_register_from_dossier(self):
        make_dossier()
        card = bot.techwatch_register_card(
            USER, PROG, tech_fetch=FETCH_V1, now=NOW)
        self.assertIn("المصدر: ملف البرنامج", card)
        assets = bot.techwatch_assets_for(
            USER, PROG)
        self.assertEqual(
            [a["asset"] for a in assets],
            ["example.com", "example.org"])
        self.assertTrue(
            all(a["baseline_ok"] for a in assets))

    def test_register_name_without_dossier(self):
        card = bot.techwatch_register_card(
            USER, "برنامج مجهول", tech_fetch=FETCH_V1,
            now=NOW)
        self.assertTrue(card.startswith("❌"))
        self.assertIn("/program", card)
        self.assertEqual(
            bot.techwatch_watches_for(USER), [])

    def test_register_dossier_asset_cap(self):
        many = tuple(f"*.h{i}.example.com"
                     for i in range(17))
        make_dossier(in_assets=many)
        card = bot.techwatch_register_card(
            USER, PROG,
            tech_fetch=fetch_of({}, default=FETCH_MIN),
            now=NOW)
        assets = bot.techwatch_assets_for(USER, PROG)
        self.assertEqual(len(assets), 15)
        self.assertIn("لم تُسجَّل", card)
        self.assertIn("h16.example.com", card)

    def test_register_twin_fed_baseline(self):
        make_dossier(in_assets=("example.com",))
        snapshot = {
            "program": PROG, "built_ts": NOW,
            "roots": {"example.com": {
                "tech": {"ok": True, "items": [
                    {"name": "الخادم",
                     "detail": "nginx/1.24.0"},
                    {"name": "نظام إدارة المحتوى",
                     "detail": "WordPress"}]}}},
            "skipped": []}
        bot._twin_save(USER, PROG, snapshot)
        poison = fetch_of({}, default=BOOM)
        card = bot.techwatch_register_card(
            USER, PROG, tech_fetch=poison, now=NOW)
        self.assertIn("المصدر: توأم الهدف", card)
        self.assertIn("خط الأساس من توأم الهدف",
                      card)
        assets = bot.techwatch_assets_for(USER, PROG)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["baseline_ok"], 1)
        self.assertEqual(
            stack_map(assets[0]["stack"])[
                "server:nginx"],
            ("nginx", "1.24.0"))


class CheckFlowTests(unittest.TestCase):

    def setUp(self):
        clean()
        bot.techwatch_register_card(
            USER, WATCH + "\nexample.com\nexample.org",
            tech_fetch=FETCH_V1, now=NOW)

    def test_check_diff_exact_kev_and_storage(self):
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2)
        self.assertIn("فحص رادار تغيير "
                      "التكنولوجيا", card)
        self.assertIn("إصدار nginx: كان 1.24.0 "
                      "فصار 1.26.1", card)
        self.assertIn("➕ ظهرت", card)
        self.assertIn("Drupal", card)
        self.assertIn("➖ اختفت", card)
        self.assertIn("WordPress", card)
        # the org presence flip is added+removed,
        # and its section carries no version line
        self.assertIn("jQuery 3.7.1", card)
        self.assertNotIn("إصدار jQuery", card)
        self.assertIn(
            "⚠️ nginx — له إدخالات مُستغَلة "
            "فعلياً في كتالوج KEV (2)", card)
        assets = {a["asset"]: a for a in
                  bot.techwatch_assets_for(USER, WATCH)}
        self.assertEqual(
            stack_map(assets["example.com"]["stack"])[
                "server:nginx"],
            ("nginx", "1.26.1"))

    def test_check_no_change_second_time(self):
        bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2)
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW3)
        self.assertIn("لا تغيير في حزم الأصول",
                      card)
        self.assertNotIn("⚠️", card)

    def test_check_kev_absent_and_failure(self):
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V2,
            kev_fetch=kev_of([KEV_ENTRIES[3]]),
            now=NOW2)
        self.assertIn("تغيّرات في", card)
        self.assertNotIn("ارتباط KEV", card)
        clean()
        bot.techwatch_register_card(
            USER, WATCH + "\nexample.com",
            tech_fetch=FETCH_V1, now=NOW)
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V2,
            kev_fetch=kev_of(BOOM), now=NOW2)
        self.assertIn("تعذّرت قراءة كتالوج "
                      "CISA KEV", card)

    def test_check_baseline_built_not_change(self):
        clean()
        fetch = fetch_of({"example.com": COM_V1,
                          "example.org": BOOM})
        bot.techwatch_register_card(
            USER, WATCH + "\nexample.com\nexample.org",
            tech_fetch=fetch, now=NOW)
        watch = bot.techwatch_get_watch(USER, WATCH)
        res = bot.techwatch_run_check(
            USER, watch, tech_fetch=FETCH_V1,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2)
        self.assertEqual(res["baseline_built"],
                         ["example.org"])
        self.assertEqual(res["changes"], {})
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=FETCH_V1,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW3)
        self.assertIn("لا تغيير في حزم الأصول",
                      card)

    def test_check_failed_asset_named_stack_kept(self):
        fetch = fetch_of({"example.com": BOOM,
                          "example.org": ORG_V2})
        card = bot.techwatch_check_card(
            USER, WATCH, tech_fetch=fetch,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2)
        self.assertIn("تعذّرت بصمة أصول", card)
        self.assertIn("example.com", card)
        assets = {a["asset"]: a for a in
                  bot.techwatch_assets_for(USER, WATCH)}
        self.assertEqual(
            stack_map(assets["example.com"]["stack"])[
                "server:nginx"],
            ("nginx", "1.24.0"))


class LazyTests(unittest.TestCase):

    def setUp(self):
        clean()
        bot.techwatch_register_card(
            USER, WATCH + "\nexample.com",
            tech_fetch=FETCH_V1, now=NOW)

    def test_due_window(self):
        self.assertEqual(bot.techwatch_due(NOW + 3600),
                         [])
        self.assertEqual(
            bot.techwatch_due(NOW2), [(USER, WATCH)])

    def test_run_due_alerts_only_on_change(self):
        notes = []
        due = bot.techwatch_due(NOW2)
        bot.techwatch_run_due(
            due, tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][0], USER)
        self.assertIn("تنبيه رادار تغيير "
                      "التكنولوجيا", notes[0][1])
        self.assertIn("KEV (2)", notes[0][1])
        # same stacks again -> silence
        notes.clear()
        bot.techwatch_run_due(
            [(USER, WATCH)], tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW3,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(notes, [])

    def test_lazy_tick_no_due_is_false(self):
        clean()
        self.assertFalse(bot.techwatch_lazy_tick(NOW))


class ManagementTests(unittest.TestCase):

    def setUp(self):
        clean()
        bot.techwatch_register_card(
            USER, WATCH + "\nexample.com\nexample.org",
            tech_fetch=FETCH_V1, now=NOW)

    def test_list_card(self):
        card = bot.techwatch_list_card(USER, now=NOW)
        self.assertIn(WATCH, card)
        self.assertIn("قائمة يدوية", card)
        self.assertIn("أصول: 2 (بخط أساس: 2)", card)
        self.assertIn("nginx 1.24.0", card)
        other = bot.techwatch_list_card(OTHER,
                                        now=NOW)
        self.assertIn("لا مراقبات مسجّلة", other)
        self.assertNotIn("example.com", other)

    def test_remove_and_nonleak(self):
        bot.techwatch_register_card(
            OTHER, WATCH + "\nexample.com",
            tech_fetch=FETCH_V1, now=NOW)
        # the other user cannot check or remove
        # what is not his
        card = bot.techwatch_check_card(
            OTHER, "مراقبة-غير-موجودة",
            tech_fetch=FETCH_V2,
            kev_fetch=kev_of(KEV_ENTRIES), now=NOW2)
        self.assertIn("ليست من مراقبات", card)
        self.assertFalse(
            bot.techwatch_remove(OTHER, "لا-شيء"))
        self.assertTrue(
            bot.techwatch_remove(USER, WATCH))
        self.assertIsNone(
            bot.techwatch_get_watch(USER, WATCH))
        self.assertEqual(
            bot.techwatch_assets_for(USER, WATCH), [])
        # the other user's same-name watch survives
        self.assertIsNotNone(
            bot.techwatch_get_watch(OTHER, WATCH))


class HandlerTests(unittest.TestCase):

    def setUp(self):
        clean()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def test_command_and_state_flows(self):
        with mock.patch.object(bot, "_tech_fetch",
                               FETCH_V1), \
                mock.patch.object(
                    bot, "_kev_feed",
                    kev_of(KEV_ENTRIES)):
            bot.handle_message(
                self.msg("/techwatch"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "techwatch_await_registration")
            self.assertIn("رادار تغيير التكنولوجيا",
                          self.texts()[-1])
            bot.handle_message(self.msg(
                WATCH + "\nexample.com"))
            self.assertIn("سُجّلت مراقبة",
                          self.texts()[-1])
            self.assertNotIn(CHAT, bot.STATE)
            bot.handle_message(
                self.msg("/techwatchlist"))
            self.assertIn(WATCH, self.texts()[-1])
            bot.handle_message(
                self.msg("/techwatchcheck"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "techwatchcheck_await_name")
            bot.handle_message(self.msg(WATCH))
            self.assertIn("لا تغيير", self.texts()[-1])
            bot.handle_message(self.msg(
                "/techwatchremove " + WATCH))
            self.assertIn("أُزيلت مراقبة",
                          self.texts()[-1])
            self.assertIsNone(
                bot.techwatch_get_watch(USER, WATCH))

    def test_one_shot_registration(self):
        with mock.patch.object(bot, "_tech_fetch",
                               FETCH_V1):
            bot.handle_message(self.msg(
                "/techwatch " + WATCH
                + "\nexample.com"))
            self.assertIn("سُجّلت مراقبة",
                          self.texts()[-1])

    def test_tech_prefix_regression(self):
        # /tech keeps its own route; /techwatch
        # must not be swallowed by it, nor swallow
        # it.
        bot.handle_message(self.msg("/tech"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "tech_await_target")
        bot.STATE.pop(CHAT, None)
        bot.handle_message(self.msg("/techwatch"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "techwatch_await_registration")

    def test_callback_and_catalog(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "techwatch_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "techwatch_await_registration")
        self.assertEqual(bot.BOT_VERSION, "v12.101")
        self.assertIn("(59) رادار تغيير التكنولوجيا",
                      bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("techwatch_card", flat)


if __name__ == "__main__":
    unittest.main()
