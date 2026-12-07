"""Tests for bot v12.86 — «📈 محلل
اتجاهات الاستغلال» (/trend), expert-list
stage E6: an exploitation-trend analyst
over TWO public feeds — the CISA KEV
catalog (read through the /cve section's
own _kev_feed) and FIRST's EPSS scores.

Pinned here: the latest-additions
listing (the feed's own dateAdded
order, CVE-id tie-break, cap 10, ages
against an injected clock, ransomware
flags exact — and an old feed still
listing by recency, no invented
days-window); the correlation over the
caller's OWN stored fingerprints
(techwatch baselines adapted back from
their normalized stacks, twin atlases'
raw tech items) through the ONE matcher
(_cve_products + the shared
_kev_haystack — the same rule
techwatch_kev_counts performs, itself
regression-checked after the factor);
a non-matching product's honest empty;
another user's data invisible; the CVE
dossier (EPSS score + percentile with
their meaning lines, KEV presence with
dates and description); the KEV-absent
doctrine line verbatim («ليست في
كتالوج المستغَلّ المعروف — لا يعني
أنها آمنة»); EPSS-missing declarations;
malformed-id refusals; feed-failure
declarations per section; zero writes
on every card path; and the handler
flows (one-shot overview, one-shot
dossier, one-shot refusal, the menu
button's two-step with «عام» and with
a CVE id).
"""
import datetime
import json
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

USER = 861001
OTHER = 861002
CHAT = 867861

NOW = datetime.datetime(
    2026, 12, 7, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()

# ------------------------- stub feeds

KEV_ENTRIES = [
    {"cveID": "CVE-2025-1001",
     "vendorProject": "Microsoft",
     "product": "Windows",
     "dateAdded": "2026-12-05",
     "dueDate": "2026-12-26",
     "knownRansomwareCampaignUse": "Known",
     "shortDescription":
         "Microsoft Windows elevation of "
         "privilege vulnerability."},
    {"cveID": "CVE-2025-1002",
     "vendorProject": "WordPress",
     "product": "WordPress",
     "dateAdded": "2026-12-05",
     "dueDate": "2026-12-26",
     "knownRansomwareCampaignUse": "Unknown",
     "shortDescription":
         "WordPress core vulnerability."},
    {"cveID": "CVE-2025-1003",
     "vendorProject": "Nginx",
     "product": "nginx",
     "dateAdded": "2026-12-01",
     "dueDate": "2026-12-22",
     "knownRansomwareCampaignUse": "Unknown",
     "shortDescription":
         "nginx buffer issue."},
    {"cveID": "CVE-2024-0001",
     "vendorProject": "F5",
     "product": "NGINX Plus",
     "dateAdded": "2024-05-01",
     "dueDate": "2024-05-22",
     "knownRansomwareCampaignUse": "Unknown",
     "shortDescription":
         "F5 NGINX Plus issue."},
    {"cveID": "CVE-2023-7777",
     "vendorProject": "WordPress",
     "product": "WordPress Core",
     "dateAdded": "2023-06-15",
     "dueDate": "2023-07-06",
     "knownRansomwareCampaignUse": "Unknown",
     "shortDescription":
         "Older WordPress issue."},
    {"cveID": "CVE-2021-44228",
     "vendorProject": "Apache",
     "product": "Log4j2",
     "dateAdded": "2021-12-10",
     "dueDate": "2021-12-24",
     "knownRansomwareCampaignUse": "Known",
     "shortDescription":
         "Apache Log4j2 JNDI remote code "
         "execution vulnerability."},
]

EPSS_OK = {
    "status": "OK", "status-code": 200,
    "total": 1,
    "data": [{"cve": "CVE-2021-44228",
              "epss": "0.94358",
              "percentile": "0.99913",
              "date": "2026-12-05"}]}
EPSS_EMPTY = {"status": "OK", "total": 0,
              "data": []}


def kev_of(entries):
    def _kev():
        if isinstance(entries, Exception):
            raise entries
        return entries
    return _kev


def epss_of(payload):
    def _epss(cve):
        if isinstance(payload, Exception):
            raise payload
        return payload
    return _epss


# ------------------------- stored data

STACK = [
    {"key": "server:nginx",
     "label": "nginx", "version": "1.24.0"},
    {"key": "نظام إدارة المحتوى:wordpress",
     "label": "WordPress", "version": None},
    {"key": "مكتبة javascript:jquery",
     "label": "jQuery", "version": "3.6.0"},
    {"key": "منصة التشغيل:php",
     "label": "PHP", "version": "8.1.2"},
]

JQUERY_STACK = [
    {"key": "مكتبة javascript:jquery",
     "label": "jQuery", "version": "3.6.0"},
]

TWIN_SNAP = {
    "program": "prog-b", "built_ts": NOW,
    "roots": {
        "b.example": {
            "tech": {"ok": True, "items": [
                {"name": "الخادم",
                 "detail": "Apache/2.4.49 (Unix)"},
                {"name": "نظام إدارة المحتوى",
                 "detail": "Drupal 9.2"}]},
            "ct": {"ok": True},
            "dns": {"ok": True},
            "tls": {"ok": True},
            "exposed": {"ok": True},
            "headers": {"ok": True}}},
    "skipped": []}


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM tech_watches")
        c.execute(
            "DELETE FROM tech_watch_assets")
        c.execute("DELETE FROM program_twins")


def seed_watch(uid=USER, name="prog-a",
               stack=STACK):
    with bot.db() as c:
        c.execute(
            "INSERT INTO tech_watches"
            " (user_id, name, source,"
            " created_ts, last_check_ts)"
            " VALUES (?,?,?,?,?)",
            (uid, name, "يدوي", NOW, NOW))
        c.execute(
            "INSERT INTO tech_watch_assets"
            " (user_id, watch, asset,"
            " baseline_ok, stack_json,"
            " stack_ts) VALUES (?,?,?,?,?,?)",
            (uid, name, "a.example", 1,
             json.dumps(stack,
                        ensure_ascii=False),
             NOW))


def seed_twin(uid=USER, program="prog-b",
              snap=TWIN_SNAP):
    with bot.db() as c:
        c.execute(
            "INSERT INTO program_twins"
            " (user_id, program,"
            " current_json, current_ts,"
            " previous_json, previous_ts)"
            " VALUES (?,?,?,?,?,?)",
            (uid, program,
             json.dumps(snap,
                        ensure_ascii=False),
             NOW, None, None))


# ------------------------- matcher core

class MatcherTest(unittest.TestCase):

    def test_haystack_shape(self):
        self.assertEqual(
            bot._kev_haystack(
                {"vendorProject": "WordPress",
                 "product": "WordPress Core"}),
            "wordpress wordpress core")
        self.assertEqual(
            bot._kev_haystack({}), " ")

    def test_kev_counts_regression(self):
        # the factored haystack keeps the
        # v12.65 counts identical
        detected = [
            {"name": "الخادم",
             "detail": "nginx/1.24.0"},
            {"name": "نظام إدارة المحتوى",
             "detail": "WordPress 6.0"}]
        counts = bot.techwatch_kev_counts(
            detected, kev_fetch=kev_of(
                KEV_ENTRIES))
        self.assertEqual(
            counts, {"nginx": 2,
                     "WordPress": 2})

    def test_stack_adapter_products(self):
        items = bot._trend_detected_from_stack(
            STACK)
        self.assertIn(
            {"name": "الخادم",
             "detail": "nginx/1.24.0"}, items)
        self.assertIn(
            {"name": "مكتبة JavaScript",
             "detail": "jQuery 3.6.0"}, items)
        products = {
            p["product"]: p
            for p in bot._cve_products(items)}
        self.assertEqual(
            products["nginx"]["kev"],
            ["nginx"])
        self.assertEqual(
            products["WordPress"]["kev"],
            ["wordpress"])
        self.assertEqual(
            products["jQuery"]["kev"],
            ["jquery"])
        self.assertEqual(
            products["PHP"]["kev"], ["php"])


# ------------------------- latest list

class LatestTest(unittest.TestCase):

    def test_order_ties_and_flags(self):
        card = bot.trend_overview_card(
            OTHER, kev_fetch=kev_of(
                KEV_ENTRIES), now=NOW)
        lines = card.split("\n")
        idx = {cve: next(
            i for i, ln in enumerate(lines)
            if cve in ln)
            for cve in ("CVE-2025-1001",
                        "CVE-2025-1002",
                        "CVE-2025-1003",
                        "CVE-2024-0001",
                        "CVE-2023-7777",
                        "CVE-2021-44228")}
        # dateAdded desc; the 2026-12-05
        # tie breaks by cveID desc
        self.assertLess(idx["CVE-2025-1002"],
                        idx["CVE-2025-1001"])
        self.assertLess(idx["CVE-2025-1001"],
                        idx["CVE-2025-1003"])
        self.assertLess(idx["CVE-2025-1003"],
                        idx["CVE-2024-0001"])
        self.assertLess(idx["CVE-2024-0001"],
                        idx["CVE-2023-7777"])
        self.assertLess(idx["CVE-2023-7777"],
                        idx["CVE-2021-44228"])
        # ages against the injected clock
        self.assertIn(
            "أُضيف 2026-12-05، قبل يومين",
            card)
        self.assertIn(
            "أُضيف 2026-12-01، قبل 6 أيام",
            card)
        # ransomware flags: exactly the
        # two Known entries (1001 and
        # 44228) carry one in this section
        latest_part = card.split(
            "🎯 يمسّ راداراتك")[0]
        self.assertEqual(
            latest_part.count("🧨"), 2)
        self.assertIn(
            "Microsoft Windows", card)

    def test_old_feed_still_by_recency(self):
        old = [dict(e, dateAdded="2019-01-0"
                    + str(i + 1))
               for i, e in enumerate(
                   KEV_ENTRIES[:3])]
        card = bot.trend_overview_card(
            OTHER, kev_fetch=kev_of(old),
            now=NOW)
        first = card.split(
            "🔥 الأحدث إضافتاً")[1]
        self.assertLess(
            first.index("CVE-2025-1003"),
            first.index("CVE-2025-1002"))
        self.assertLess(
            first.index("CVE-2025-1002"),
            first.index("CVE-2025-1001"))

    def test_latest_cap(self):
        many = []
        for i in range(12):
            many.append({
                "cveID": f"CVE-2026-{1000 + i}",
                "vendorProject": "Acme",
                "product": "Widget",
                "dateAdded":
                    f"2026-11-{10 + i:02d}",
                "knownRansomwareCampaignUse":
                    "Unknown"})
        card = bot.trend_overview_card(
            OTHER, kev_fetch=kev_of(many),
            now=NOW)
        latest_part = card.split(
            "🎯 يمسّ راداراتك")[0]
        self.assertEqual(
            latest_part.count("• CVE-2026-"),
            10)
        self.assertIn(
            "الكتالوج كله 12 إدخالاً", card)
        self.assertNotIn(
            "CVE-2026-1000", latest_part)
        self.assertNotIn(
            "CVE-2026-1001", latest_part)

    def test_feed_failure_declared(self):
        card = bot.trend_overview_card(
            OTHER, kev_fetch=kev_of(
                RuntimeError("down")), now=NOW)
        self.assertIn(
            "تعذّر قراءة كتالوج CISA KEV "
            "الآن — لا اتجاه يُعرض", card)
        self.assertIn(
            "فلا نتيجة ارتباط تُعرض", card)
        self.assertNotIn("CVE-2025", card)


# ------------------------- correlation

class CorrelationTest(unittest.TestCase):

    def setUp(self):
        clean()

    def tearDown(self):
        clean()

    def test_groups_hand_computed(self):
        seed_watch()
        seed_twin()
        corr = bot.trend_correlation(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES))
        self.assertTrue(corr["feed_ok"])
        self.assertTrue(corr["has_stored"])
        self.assertTrue(corr["has_products"])
        groups = {(g["program"],
                   g["product"]): g
                  for g in corr["groups"]}
        self.assertEqual(
            set(groups),
            {("prog-a", "WordPress"),
             ("prog-a", "nginx"),
             ("prog-b",
              "Apache HTTP Server")})
        wp = groups[("prog-a", "WordPress")]
        self.assertEqual(wp["total"], 2)
        self.assertEqual(
            [e["cveID"] for e in wp["recent"]],
            ["CVE-2025-1002",
             "CVE-2023-7777"])
        ng = groups[("prog-a", "nginx")]
        self.assertEqual(ng["total"], 2)
        self.assertEqual(
            [e["cveID"] for e in ng["recent"]],
            ["CVE-2025-1003",
             "CVE-2024-0001"])
        ap = groups[("prog-b",
                     "Apache HTTP Server")]
        self.assertEqual(ap["total"], 1)
        self.assertEqual(
            ap["origin"], "twin")
        # ordering: totals desc, then
        # program, then product
        self.assertEqual(
            [(g["program"], g["product"])
             for g in corr["groups"]],
            [("prog-a", "WordPress"),
             ("prog-a", "nginx"),
             ("prog-b",
              "Apache HTTP Server")])

    def test_card_renders_groups(self):
        seed_watch()
        seed_twin()
        card = bot.trend_overview_card(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES), now=NOW)
        self.assertIn(
            "مراقبة «prog-a» — منتج "
            "WordPress: إدخالان مطابقان",
            card)
        self.assertIn(
            "برنامج «prog-b» — منتج "
            "Apache HTTP Server: إدخال "
            "واحد مطابق", card)
        self.assertIn("- CVE-2021-44228",
                      card)
        self.assertIn(
            "مطابقة اسم منتج", card)

    def test_non_matching_product_empty(self):
        seed_watch(stack=JQUERY_STACK)
        corr = bot.trend_correlation(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES))
        self.assertTrue(corr["has_stored"])
        self.assertTrue(corr["has_products"])
        self.assertEqual(corr["groups"], [])
        card = bot.trend_overview_card(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES), now=NOW)
        self.assertIn(
            "لا إدخالات KEV تطابق منتجات "
            "بصماتك المحفوظة حالياً", card)
        self.assertIn("ليس شهادة أمان", card)

    def test_no_stored_data(self):
        corr = bot.trend_correlation(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES))
        self.assertFalse(corr["has_stored"])
        card = bot.trend_overview_card(
            USER, kev_fetch=kev_of(
                KEV_ENTRIES), now=NOW)
        self.assertIn(
            "لا بصمات منتجات محفوظة لديك "
            "بعد", card)

    def test_other_user_invisible(self):
        seed_watch(uid=USER)
        seed_twin(uid=USER)
        corr = bot.trend_correlation(
            OTHER, kev_fetch=kev_of(
                KEV_ENTRIES))
        self.assertFalse(corr["has_stored"])
        self.assertEqual(corr["groups"], [])

    def test_correlation_feed_failure(self):
        seed_watch()
        corr = bot.trend_correlation(
            USER, kev_fetch=kev_of(
                RuntimeError("down")))
        self.assertFalse(corr["feed_ok"])
        self.assertEqual(corr["groups"], [])


# ------------------------- CVE dossier

class CveCardTest(unittest.TestCase):

    def test_full_dossier(self):
        card = bot.trend_cve_card(
            "CVE-2021-44228",
            kev_fetch=kev_of(KEV_ENTRIES),
            epss_fetch=epss_of(EPSS_OK))
        self.assertIn(
            "📈 ملف الثغرة CVE-2021-44228",
            card)
        self.assertIn(
            "🎲 درجة EPSS: 0.9436 — أي "
            "94.4%", card)
        self.assertIn(
            "احتمال أن تُستغَلّ هذه "
            "الثغرة فعلياً خلال الثلاثين "
            "يوماً القادمة", card)
        self.assertIn(
            "المرتبة المئوية (Percentile): "
            "99.91%", card)
        self.assertIn(
            "أعلى من 99.91% من كل الثغرات "
            "المُقيَّمة", card)
        self.assertIn(
            "درجة محسوبة بتاريخ 2026-12-05",
            card)
        self.assertIn(
            "موجودة — استغلالها مؤكّد "
            "فعلياً", card)
        self.assertIn(
            "أُضيفت إلى الكتالوج: "
            "2021-12-10", card)
        self.assertIn(
            "موعد المعالجة المفروض على "
            "الوكالات الفيدرالية: "
            "2021-12-24", card)
        self.assertIn("🧨 مرتبطة بحملات "
                      "فدية معروفة", card)
        self.assertIn(
            "Apache Log4j2 JNDI remote "
            "code execution", card)

    def test_lowercase_id_normalized(self):
        card = bot.trend_cve_card(
            "cve-2021-44228",
            kev_fetch=kev_of(KEV_ENTRIES),
            epss_fetch=epss_of(EPSS_OK))
        self.assertIn(
            "📈 ملف الثغرة CVE-2021-44228",
            card)

    def test_kev_absent_doctrine_line(self):
        card = bot.trend_cve_card(
            "CVE-2025-55555",
            kev_fetch=kev_of(KEV_ENTRIES),
            epss_fetch=epss_of(EPSS_OK))
        self.assertIn(
            "ليست في كتالوج المستغَلّ "
            "المعروف — لا يعني أنها آمنة",
            card)
        self.assertIn(
            "قد تكون قابلة للاستغلال ولم "
            "تُرصد", card)

    def test_epss_missing_declared(self):
        for payload in (EPSS_EMPTY,
                        RuntimeError("down"),
                        {"data": [{"cve":
                                   "CVE-2025-55555",
                                   "epss": "x",
                                   "percentile":
                                   "y"}]}):
            card = bot.trend_cve_card(
                "CVE-2025-55555",
                kev_fetch=kev_of(KEV_ENTRIES),
                epss_fetch=epss_of(payload))
            self.assertIn(
                "لا درجة EPSS منشورة لهذا "
                "المعرّف", card)

    def test_kev_failure_still_renders_epss(
            self):
        card = bot.trend_cve_card(
            "CVE-2021-44228",
            kev_fetch=kev_of(
                RuntimeError("down")),
            epss_fetch=epss_of(EPSS_OK))
        self.assertIn("0.9436", card)
        self.assertIn(
            "حضور الثغرة فيه غير محسوب",
            card)

    def test_malformed_refused(self):
        for bad in ("hello", "CVE-2021-123",
                    "CVE-21-44228", "2021-44228",
                    "CVE202144228"):
            card = bot.trend_cve_card(
                bad, kev_fetch=kev_of(
                    KEV_ENTRIES),
                epss_fetch=epss_of(EPSS_OK))
            self.assertIn(
                "ليس معرّف CVE صالحاً", card)
            self.assertNotIn("درجة EPSS:",
                             card)


# ------------------------- zero writes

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


class PrivacyTest(unittest.TestCase):

    def setUp(self):
        clean()
        seed_watch()
        seed_twin()

    def tearDown(self):
        clean()

    def test_no_writes_on_card_paths(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            bot.trend_overview_card(
                USER, kev_fetch=kev_of(
                    KEV_ENTRIES), now=NOW)
            bot.trend_cve_card(
                "CVE-2021-44228",
                kev_fetch=kev_of(KEV_ENTRIES),
                epss_fetch=epss_of(EPSS_OK))
        writes = [s for s in log
                  if s.strip().split(
                      " ", 1)[0].upper()
                  in ("INSERT", "UPDATE",
                      "DELETE", "REPLACE")]
        self.assertEqual(writes, [])


# ------------------------- handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        clean()
        seed_watch()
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

        def get_json(url, timeout=15):
            if "first.org" in url:
                return EPSS_OK
            raise RuntimeError(
                "unexpected url " + url)

        self._patches = [
            mock.patch.object(
                bot, "_kev_feed",
                kev_of(KEV_ENTRIES)),
            mock.patch.object(
                bot, "_bot_get_json", get_json)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()
        clean()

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
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_one_shot_overview(self):
        bot.handle_message(self.msg("/trend"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "الأحدث إضافتاً إلى كتالوج KEV"
            in t for t in self.texts()))
        self.assertTrue(any(
            "مراقبة «prog-a»" in t
            for t in self.texts()))

    def test_one_shot_dossier(self):
        bot.handle_message(
            self.msg("/trend CVE-2021-44228"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "ملف الثغرة CVE-2021-44228" in t
            for t in self.texts()))
        self.assertTrue(any(
            "0.9436" in t
            for t in self.texts()))

    def test_one_shot_refusal(self):
        bot.handle_message(
            self.msg("/trend banana"))
        self.assertTrue(any(
            "ليس معرّف CVE صالحاً" in t
            for t in self.texts()))

    def test_button_then_overview_word(self):
        self.cb("trend_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "trend_await_query")
        self.assertTrue(any(
            "محلل اتجاهات الاستغلال" in t
            for t in self.texts()))
        bot.handle_message(self.msg("عام"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "الأحدث إضافتاً إلى كتالوج KEV"
            in t for t in self.texts()))

    def test_button_then_cve(self):
        self.cb("trend_card")
        bot.handle_message(
            self.msg("CVE-2021-44228"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "ملف الثغرة CVE-2021-44228" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")

    def test_catalog_item(self):
        self.assertIn(
            "(85) محلل اتجاهات الاستغلال",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("trend_card", callbacks)
        texts = {item["text"] for item in flat}
        self.assertIn(
            "📈 محلل اتجاهات الاستغلال",
            texts)


if __name__ == "__main__":
    unittest.main()
