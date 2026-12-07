"""Tests for bot v12.66 — «خريطة المقابر والحقول
البكر» (/satmap).

The map is computed ONLY from the student's own
stored data (his /patterns corpus, his /program
dossier, his /twin). The fixtures carry
INDEPENDENTLY hand-computed expectations:

corpus (18 titles pasted):
  access x7  -> graveyard (>= 5)
  ssrf   x5  -> graveyard (exactly at threshold)
  auth   x4  -> partly dug (boundary: 4 < 5)
  xss    x2  -> partly dug
  logic/api/mobile/info/config/other x0 -> virgin

twin (hand-stored snapshot over the F1 dossier):
  root example.com: CT names include
    checkout.example.com (host-name signal ->
    logic); tech items WordPress CMS (-> config
    + access) and GraphQL (-> api).
  root api.example.net: CT count 1, Laravel.
  Twin CT name total = 3 + 1 = 4.
  Dossier roots (F1) = example.com,
  app.example.com, api.example.net = 3.
  Virgin cross-reference therefore pairs:
    api    <- example.com (GraphQL)
    config <- example.com (CMS)
    logic  <- checkout.example.com (host name)
    mobile/info/other <- no stored signal
  access is NOT virgin, so its CMS pairing must
  not appear in the virgin section.

Also covered: the missing-input cards (no
dossier / no corpus), threshold boundaries
(4 vs 5), the no-twin declaration, the mobile
app-store dossier signal, zero writes (adapter
spy) + zero network (poisoned urlopen),
non-leak, and the handler flows.
"""
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 666001
OTHER = 666002
CHAT = 777666

NOW = datetime.datetime(
    2026, 12, 7, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()

F1 = """# Example Program Policy

## In Scope

| Asset | Type |
| --- | --- |
| *.example.com | Wildcard |
| example.com | Domain |
| https://app.example.com/login | URL |
| api.example.net | Domain |

## Out of Scope

| Asset | Type |
| --- | --- |
| blog.example.com | Domain |

## Rules

- Do not use automated scanners.
"""

F_MOBILE = """# Mobile Program Policy

## In Scope

| Asset | Type |
| --- | --- |
| https://play.google.com/store/apps/details?id=com.acme.app | URL |
| acme.example.org | Domain |

## Rules

- Test only the listed app.
"""


def entry(names, **kw):
    e = {"name_value": names}
    e.update(kw)
    return e


FETCH = {"example.com": [
            entry("example.com\nwww.example.com",
                  not_before="2025-01-10T00:00:00")],
         "app.example.com": [entry("app.example.com")],
         "api.example.net": [entry("api.example.net")],
         "acme.example.org": [
             entry("acme.example.org")]}


def fetch_of(table):
    def _fetch(root):
        return table.get(root)
    return _fetch


ACCESS_TITLES = [
    "IDOR vulnerability in profile page",
    "BOLA in the orders resource",
    "Broken access control on admin panel",
    "Privilege escalation from user to admin",
    "Unauthorized access to private projects",
    "Insecure direct object reference in invoices",
    "Access control missing on team settings",
]
AUTH_TITLES = [
    "Password reset token not expiring",
    "Session fixation on login",
    "Account takeover via OTP reuse",
    "MFA issue on the login flow",
]
SSRF_TITLES = [
    "SSRF in webhook fetcher",
    "Server-side request forgery in image proxy",
    "SSRF via URL import",
    "SSRF in PDF generator",
    "SSRF to cloud metadata",
]
XSS_TITLES = [
    "Stored XSS in comment field",
    "Reflected cross-site scripting in search",
]
CORPUS_TITLES = (ACCESS_TITLES + AUTH_TITLES
                 + SSRF_TITLES + XSS_TITLES)

TWIN_SNAP = {
    "program": "برنامج مثال",
    "built_ts": NOW,
    "roots": {
        "example.com": {
            "ct": {"ok": True, "count": 3,
                   "names": ["checkout.example.com",
                             "example.com",
                             "www.example.com"],
                   "source": "crt.sh مباشرة",
                   "truncated": False,
                   "earliest": None},
            "dns": {"ok": False},
            "tech": {"ok": True, "items": [
                {"name": "نظام إدارة المحتوى",
                 "detail": "WordPress"},
                {"name": "واجهة برمجة",
                 "detail": "GraphQL"}]},
            "tls": {"ok": False},
            "exposed": {"ok": False},
            "headers": {"ok": False}},
        "api.example.net": {
            "ct": {"ok": True, "count": 1,
                   "names": ["api.example.net"],
                   "source": "crt.sh مباشرة",
                   "truncated": False,
                   "earliest": None},
            "dns": {"ok": False},
            "tech": {"ok": True, "items": [
                {"name": "إطار عمل",
                 "detail": "Laravel"}]},
            "tls": {"ok": False},
            "exposed": {"ok": False},
            "headers": {"ok": False}}},
    "skipped": []}


def clean_all():
    with bot.db() as c:
        c.execute("DELETE FROM program_dossiers")
        c.execute("DELETE FROM pattern_corpus")
        c.execute("DELETE FROM program_twins")


def make_dossier(uid=USER, name="برنامج مثال",
                 policy=F1):
    return bot.program_create_card(
        uid, name, policy,
        crtsh_entries=fetch_of(FETCH), now=NOW)


def make_corpus(uid=USER, name="برنامج مثال",
                titles=CORPUS_TITLES):
    return bot.patterns_add(
        uid, name, "\n".join(titles), now=NOW)


def make_twin(uid=USER):
    bot._twin_save(uid, "برنامج مثال", TWIN_SNAP)


def virgin_section(card):
    return card.split("🌱 الحقول البكر", 1)[1]


class TestSaturationMap(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        res = make_corpus()
        assert res["total"] == 18, res
        make_twin()

    def test_corpus_size_and_thresholds_printed(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("المدوّنة: 18 عنواناً", card)
        self.assertIn("الخريطة تعكسها وحدها", card)
        self.assertIn("5 عناوين فأكثر", card)
        self.assertIn("مقبرة مزدحمة", card)

    def test_class_bands_exact(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn(
            "تجاوز ضوابط الوصول والصلاحيات: 7 — "
            "🪦 مقبرة مزدحمة", card)
        self.assertIn(
            "تزوير طلبات الخادم (SSRF): 5 — "
            "🪦 مقبرة مزدحمة", card)
        self.assertIn(
            "المصادقة والجلسات: 4 — "
            "🪏 محفورة جزئياً", card)
        self.assertIn(
            "حقن السكربت عبر المواقع (XSS): 2 — "
            "🪏 محفورة جزئياً", card)
        self.assertIn(
            "منطق الأعمال: 0 — "
            "🌱 حقل بكر في مدوّنتك", card)
        self.assertIn(
            "واجهات API: 0 — "
            "🌱 حقل بكر في مدوّنتك", card)
        self.assertIn(
            "التهيئة والترويسات: 0 — "
            "🌱 حقل بكر في مدوّنتك", card)

    def test_surface_summary(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("3 جذراً داخل النطاق", card)
        self.assertIn("توأم محفوظ: 4 اسماً", card)

    def test_virgin_pairings_from_twin_signals(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        sec = virgin_section(card)
        # GraphQL signal -> api, on example.com
        self.assertIn("واجهات API:", sec)
        self.assertIn(
            "- example.com (إشارة تقنية مخزّنة — "
            "ليست نتيجة)", sec)
        # CMS signal -> config, on example.com
        self.assertIn("التهيئة والترويسات:", sec)
        # host-name signal -> logic
        self.assertIn("منطق الأعمال:", sec)
        self.assertIn(
            "- checkout.example.com (إشارة تقنية "
            "مخزّنة — ليست نتيجة)", sec)
        # mobile / info / other: no stored signal
        self.assertIn(
            "تطبيقات الجوال: لا إشارة مخزّنة", sec)
        self.assertIn(
            "كشف المعلومات: لا إشارة مخزّنة", sec)
        # a twin exists -> no build-a-twin line
        self.assertNotIn("ابنِ توأم الهدف أولاً", sec)

    def test_graveyard_class_not_in_virgin_section(self):
        # access also receives the CMS signal, but
        # it is a graveyard class — the virgin
        # cross-reference must not list it.
        card = bot.satmap_card(USER, "برنامج مثال")
        sec = virgin_section(card)
        self.assertNotIn(
            "تجاوز ضوابط الوصول والصلاحيات:", sec)
        self.assertNotIn("المصادقة والجلسات:", sec)

    def test_honesty_block_always(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn(
            "هذه الخريطة مرآة لمدوّنتك وأطلسك "
            "المخزّنين فقط", card)
        self.assertIn(
            "لا يعني أن أحداً لم يبحث هناك فعلاً",
            card)
        self.assertIn("هاكتيفيتي البرنامج نفسه",
                      card)
        self.assertIn("بلا اتصال شبكي وبلا أي "
                      "كتابة", card)


class TestNoTwin(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_corpus()

    def test_declared_section_and_surface(self):
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("لا توأم محفوظ لهذا البرنامج",
                      card)
        sec = virgin_section(card)
        self.assertIn(
            "ابنِ توأم الهدف أولاً (/twin) "
            "لتظهر الإشارات", sec)
        # dossier assets carry no signal here
        self.assertIn(
            "واجهات API: لا إشارة مخزّنة", sec)


class TestMobileDossierSignal(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier(name="برنامج جوال",
                     policy=F_MOBILE)
        bot.patterns_add(
            USER, "برنامج جوال",
            "Stored XSS in comment field", now=NOW)

    def test_appstore_asset_pairs_mobile(self):
        card = bot.satmap_card(USER, "برنامج جوال")
        sec = virgin_section(card)
        self.assertIn("تطبيقات الجوال:", sec)
        self.assertIn("play.google.com", sec)
        self.assertIn("ليست نتيجة", sec)
        # and the no-twin declaration still shows
        self.assertIn("ابنِ توأم الهدف أولاً", sec)


class TestMissingInputs(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_missing_dossier(self):
        make_dossier()
        card = bot.satmap_card(USER, "برنامج وهمي")
        self.assertIn("لا ملفّ برنامج باسم", card)
        self.assertIn("/program", card)
        self.assertIn("«برنامج مثال»", card)
        self.assertNotIn("المدوّنة:", card)

    def test_missing_corpus(self):
        make_dossier()
        card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("لا مدوّنة أنماط محفوظة",
                      card)
        self.assertIn("/patterns", card)
        self.assertNotIn("تشبّع الأصناف", card)

    def test_empty_name(self):
        card = bot.satmap_card(USER, "   ")
        self.assertIn("لا ملفّ برنامج باسم", card)


class TestThresholdBoundaries(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()

    def _card_with(self, titles):
        clean_all()
        make_dossier()
        bot.patterns_add(USER, "برنامج مثال",
                         "\n".join(titles), now=NOW)
        return bot.satmap_card(USER, "برنامج مثال")

    def test_four_is_partial_five_is_graveyard(self):
        card4 = self._card_with(AUTH_TITLES)
        self.assertIn(
            "المصادقة والجلسات: 4 — "
            "🪏 محفورة جزئياً", card4)
        card5 = self._card_with(SSRF_TITLES)
        self.assertIn(
            "تزوير طلبات الخادم (SSRF): 5 — "
            "🪦 مقبرة مزدحمة", card5)

    def test_no_virgin_fields_line(self):
        # one title in every class -> no virgins
        titles = [
            "IDOR in profile", "Password reset flaw",
            "SSRF in fetcher", "Stored XSS in field",
            "Business logic flaw in coupon flow",
            "GraphQL introspection enabled",
            "Android deeplink exported",
            "Information disclosure of stack trace",
            "Missing security header on response",
            "Weird bug in the thing",
        ]
        card = self._card_with(titles)
        self.assertIn("لا حقل بكر في مدوّنتك", card)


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


class TestReadOnlyOffline(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_corpus()
        make_twin()

    def test_map_writes_nothing(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("مقبرة مزدحمة", card)
        self.assertTrue(log)  # reads did happen
        writes = [s for s in log
                  if s.lstrip().upper().startswith(
                      ("INSERT", "UPDATE", "DELETE",
                       "REPLACE"))]
        self.assertEqual(writes, [])

    def test_map_zero_network(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError(
                    "network!")):
            card = bot.satmap_card(USER, "برنامج مثال")
        self.assertIn("مقبرة مزدحمة", card)


class TestNonLeak(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_corpus()
        make_twin()

    def test_other_user_sees_no_map(self):
        card = bot.satmap_card(OTHER, "برنامج مثال")
        self.assertIn("لا ملفّ برنامج باسم", card)
        self.assertNotIn("المدوّنة: 18", card)
        self.assertNotIn("مقبرة مزدحمة", card)

    def test_other_users_own_dossier_no_corpus(self):
        make_dossier(uid=OTHER)
        card = bot.satmap_card(OTHER, "برنامج مثال")
        self.assertIn("لا مدوّنة أنماط محفوظة",
                      card)
        self.assertNotIn("18", card)


class TestHandlers(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_corpus()
        make_twin()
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

    def test_one_shot_with_spaced_name(self):
        bot.handle_message(self.msg(
            "/satmap برنامج مثال"))
        self.assertTrue(any(
            "مقبرة مزدحمة" in t for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_two_step_flow(self):
        bot.handle_message(self.msg("/satmap"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "satmap_await_name")
        self.sent.clear()
        bot.handle_message(self.msg("برنامج مثال"))
        self.assertTrue(any(
            "خريطة المقابر والحقول البكر" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_callback_button(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "satmap_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "satmap_await_name")

    def test_graveyard_command_untouched(self):
        # /graveyard stays the v12.42 digital
        # graveyard (domain flow) — no shadowing.
        bot.handle_message(self.msg("/graveyard"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "graveyard_await_domain")

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")
        self.assertIn("(60) خريطة المقابر والحقول "
                      "البكر", bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("satmap_card", flat)


if __name__ == "__main__":
    unittest.main()
