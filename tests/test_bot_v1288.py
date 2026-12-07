"""Tests for bot v12.88 — «🧾 بانية
سلسلة الإثبات» (/proofchain), expert-list
stage E8: a proof-chain builder. The
student picks one of HIS OWN stored
programs (a /program dossier) and a
finding family, and the bot assembles
an evidence worksheet from his stored
measurements alone (the dossier's scope
facts + his twin's stored legs + the
parameter names and paths carried by
his stored URLs).

The families are read from the /plib
seed data itself (the classes of the
twelve seed cards, labelled by
_QA_CLASS_LABELS) — pinned here against
_PLIB_SEEDS so no second list can grow.

Fixtures carry INDEPENDENTLY
hand-computed expectations:

dossier (policy F1, extracted):
  in = [*.example.com, example.com,
        https://app.example.com/login,
        https://app.example.com/orders/123
            ?invoice_id=9&next=/home,
        api.example.net]
  headers = [X-HackerOne-Research:
             tester1]

twin (hand-stored snapshot):
  example.com: CT names checkout /
    example.com / www (count 3); tech
    WordPress CMS + GraphQL; TLS Let's
    Encrypt, ends 2027-03-01, 84 days,
    grade A; headers grade B; exposed
    confirmed /.env.
  api.example.net: CT count 1; Laravel.

surface therefore:
  hosts  = example.com, app.example.com,
           api.example.net,
           checkout.example.com,
           www.example.com
  paths  = /login, /orders/123, /.env
  params = invoice_id, next

worksheets therefore:
  access: scope ✅, reqheaders ✅,
    id_endpoint ✅ (/orders/123 numeric
    segment + invoice_id classifies
    objectid), 3 gaps, repro ✍️,
    impact ✍️ -> 3 of 8.
  config: scope ✅, reqheaders ✅,
    headers_grade ✅ (B), tech ✅,
    tls ✅, canary gap, 2 writes
    -> 5 of 8.
  info: scope ✅, reqheaders ✅,
    exposed ✅ (/.env), tls ✅,
    masking gap, chain write, repro,
    impact -> 4 of 8, 3 writes.
  ssrf NEGATIVE: the surface is rich
    (params invoice_id/next, paths
    /login, /orders/123, /.env) yet NO
    remotefetch parameter and NO
    webhook/import/fetch/proxy/
    callback path exists, so the
    fetch_param element stays a gap
    -> 2 of 7.
  mobile NEGATIVE: no app-store asset
    in the dossier -> app_asset gap.

no-twin fixture (policy F0, a bare
domain, no headers, no twin): the
access worksheet has scope ✅ alone
(the dossier's own fact) and every
twin/measurement element a gap, with
the /twin pointer line.

Also covered: the family list read
from the plib seeds, unknown family /
missing dossier cards, zero writes
(adapter spy) + zero network
(poisoned urlopen), non-leak (another
user's dossier/twin invisible), and
the handler flows (bare picker,
one-shot name, program button,
family button, typed program, typed
family).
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

USER = 881001
OTHER = 881002
CHAT = 877888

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
| https://app.example.com/orders/123?invoice_id=9&next=/home | URL |
| api.example.net | Domain |

## Out of Scope

| Asset | Type |
| --- | --- |
| blog.example.com | Domain |

## Rules

- Do not use automated scanners.
- All requests must include the header X-HackerOne-Research: tester1
"""

F0 = """# Plain Program Policy

## In Scope

| Asset | Type |
| --- | --- |
| plain.example.org | Domain |

## Rules

- Test nicely.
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
         "plain.example.org": [
             entry("plain.example.org")]}


def fetch_of(table):
    def _fetch(root):
        return table.get(root)
    return _fetch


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
            "dns": {"ok": True,
                    "records": {
                        "A": ["93.184.216.34"]}},
            "tech": {"ok": True, "items": [
                {"name": "نظام إدارة المحتوى",
                 "detail": "WordPress"},
                {"name": "واجهة برمجة",
                 "detail": "GraphQL"}]},
            "tls": {"ok": True,
                    "issuer": "Let's Encrypt",
                    "not_after": "2027-03-01",
                    "days_left": 84,
                    "grade": "A"},
            "exposed": {"ok": True,
                        "confirmed": [{
                            "path": "/.env",
                            "label": "ملف بيئة مكشوف",
                            "severity": "عالية"}],
                        "suspected": [],
                        "failed_probes": 0,
                        "paths_checked": 12},
            "headers": {"ok": True,
                        "grade": "B",
                        "counts": {"عالية": 1},
                        "status": 200}},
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
        c.execute("DELETE FROM program_twins")


def make_dossier(uid=USER, name="برنامج مثال",
                 policy=F1):
    return bot.program_create_card(
        uid, name, policy,
        crtsh_entries=fetch_of(FETCH), now=NOW)


def make_twin(uid=USER):
    bot._twin_save(uid, "برنامج مثال", TWIN_SNAP)


def states(family, uid=USER, name="برنامج مثال"):
    d = bot.program_get_dossier(uid, name)
    twin = bot.twin_get(uid, d["name"])
    surf = bot._proof_surface(d, twin)
    return [(e["state"], e["title"])
            for e in bot.proofchain_elements(
                family, surf)]


# ------------------------- families

class FamiliesTest(unittest.TestCase):

    def test_families_read_from_plib_seeds(self):
        fams = bot.proofchain_families()
        seed_classes = []
        for card in bot._PLIB_SEEDS:
            if card["class"] not in seed_classes:
                seed_classes.append(card["class"])
        self.assertEqual(
            [k for k, _l in fams], seed_classes)
        self.assertEqual(len(fams), 9)
        for key, label in fams:
            self.assertEqual(
                label, bot._QA_CLASS_LABELS[key])

    def test_every_family_has_a_template(self):
        for key, _label in bot.proofchain_families():
            self.assertIn(
                key, bot._PROOF_FAMILY_ELEMENTS)
            self.assertIn(
                key, bot._PROOF_IMPACT_PROMPTS)

    def test_family_of_typed_answers(self):
        self.assertEqual(
            bot.proofchain_family_of("access"),
            "access")
        label = dict(bot.proofchain_families())[
            "ssrf"]
        self.assertEqual(
            bot.proofchain_family_of(label),
            "ssrf")
        self.assertIsNone(
            bot.proofchain_family_of("كلام فارغ"))
        self.assertIsNone(
            bot.proofchain_family_of(""))


# ------------------------- surface

class SurfaceTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()

    def test_surface_exact(self):
        d = bot.program_get_dossier(
            USER, "برنامج مثال")
        surf = bot._proof_surface(
            d, bot.twin_get(USER, "برنامج مثال"))
        self.assertTrue(surf["has_twin"])
        self.assertEqual(
            surf["hosts"],
            ["example.com", "app.example.com",
             "api.example.net",
             "checkout.example.com",
             "www.example.com"])
        self.assertEqual(
            surf["paths"],
            ["/login", "/orders/123", "/.env"])
        self.assertEqual(
            surf["params"],
            ["invoice_id", "next"])
        self.assertEqual(
            surf["req_headers"],
            ["X-HackerOne-Research: tester1"])
        self.assertEqual(len(surf["in_assets"]), 5)
        self.assertEqual(len(surf["tech_items"]), 3)
        self.assertEqual(len(surf["tls_facts"]), 1)
        self.assertEqual(
            surf["tls_facts"][0]["grade"], "A")
        self.assertEqual(
            len(surf["headers_facts"]), 1)
        self.assertEqual(
            surf["headers_facts"][0]["grade"],
            "B")
        self.assertEqual(len(surf["exposed"]), 1)
        self.assertEqual(
            surf["exposed"][0]["path"], "/.env")


# ------------------------- worksheets

class WorksheetTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()

    def test_access_elements_exact(self):
        self.assertEqual(
            states("access"),
            [("have",
              "الأصل المستهدف داخل نطاق البرنامج"),
             ("have",
              "متطلّبات البحث المعلنة في ملفّك "
              "(ترويسة/قيد)"),
             ("have",
              "نقطة نهاية تحمل معرّف كائن "
              "في سطحك المحفوظ"),
             ("gap",
              "حساباك الاختباريان ودور كل "
              "منهما"),
             ("gap",
              "زوج الطلب والردّ من حساب "
              "الغريب"),
             ("gap",
              "المقارنة: ردّ المالك على "
              "كائنه نفسه"),
             ("write",
              "خطوات إعادة الإنتاج مرقّمة"),
             ("write", "بيان الأثر بلسانك")])

    def test_access_card_summary(self):
        card = bot.proofchain_card(
            USER, "برنامج مثال", "access")
        self.assertIn(
            "🧾 بانية سلسلة الإثبات — "
            "«برنامج مثال»", card)
        self.assertIn(
            "الصنف: تجاوز ضوابط الوصول "
            "والصلاحيات", card)
        self.assertIn(
            "✅ لديك: نقطة نهاية تحمل "
            "معرّف كائن", card)
        self.assertIn("/orders/123", card)
        self.assertIn("invoice_id", card)
        self.assertIn(
            "الخلاصة: لديك 3 من 8 عناصر "
            "موثّقة من قياساتك المحفوظة • "
            "ينقصك توثيق 3 • وخانات كتابة "
            "بلسانك: 2.", card)
        self.assertIn(
            "عند اكتمال السلسلة راجعها بـ "
            "/reportqa قبل الإرسال.", card)
        self.assertNotIn("لا توأم محفوظ", card)

    def test_config_elements_exact(self):
        got = states("config")
        self.assertEqual(
            [s for s, _t in got],
            ["have", "have", "have", "have",
             "have", "gap", "write", "write"])
        card = bot.proofchain_card(
            USER, "برنامج مثال", "config")
        self.assertIn(
            "الخلاصة: لديك 5 من 8", card)
        self.assertIn(
            "example.com: الدرجة B", card)

    def test_info_elements_exact(self):
        got = states("info")
        self.assertEqual(
            [s for s, _t in got],
            ["have", "have", "have", "have",
             "gap", "write", "write",
             "write"])
        card = bot.proofchain_card(
            USER, "برنامج مثال", "info")
        self.assertIn(
            "الخلاصة: لديك 4 من 8", card)
        self.assertIn(
            "وخانات كتابة بلسانك: 3.", card)
        self.assertIn(
            "/.env — ملف بيئة مكشوف "
            "(مؤكّد)", card)
        self.assertIn("حلقة السلسلة المغلقة",
                      card)

    def test_api_graphql_and_paths(self):
        got = dict((t, s) for s, t
                   in states("api"))
        self.assertEqual(
            got["نقاط نهاية موثّقة في "
                "سطحك المحفوظ"], "have")
        self.assertEqual(
            got["إشارة GraphQL في بصمة "
                "تقنية توأمك"], "have")

    def test_logic_pay_asset_from_ct_name(self):
        got = dict((t, s) for s, t
                   in states("logic"))
        self.assertEqual(
            got["أصل دفع/طلب/سلّة في سطحك "
                "المحفوظ"], "have")

    def test_auth_path_from_login_url(self):
        got = dict((t, s) for s, t
                   in states("auth"))
        self.assertEqual(
            got["مسار مصادقة/استعادة في "
                "سطحك المحفوظ"], "have")

    def test_xss_input_params(self):
        got = dict((t, s) for s, t
                   in states("xss"))
        self.assertEqual(
            got["معاملات إدخال موثّقة في "
                "روابطك المحفوظة"], "have")
        self.assertEqual(
            got["درجة ترويسات الهدف في "
                "توأمك (سياق CSP)"], "have")


# ------------------------- negatives

class NegativeTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()

    def test_ssrf_fetch_param_stays_gap(self):
        got = states("ssrf")
        self.assertEqual(
            [s for s, _t in got],
            ["have", "have", "gap", "gap",
             "gap", "write", "write"])
        card = bot.proofchain_card(
            USER, "برنامج مثال", "ssrf")
        self.assertIn(
            "الخلاصة: لديك 2 من 7", card)
        self.assertIn(
            "❌ ينقصك: معامل/مسار جلب "
            "بعيد", card)

    def test_mobile_app_asset_stays_gap(self):
        got = dict((t, s) for s, t
                   in states("mobile"))
        self.assertEqual(
            got["أصل تطبيق/متجر داخل "
                "نطاق ملفّك"], "gap")


# ------------------------- no twin

class NoTwinTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier(name="برنامج بسيط",
                     policy=F0)

    def test_all_measurement_elements_gap(self):
        got = states("access", name="برنامج بسيط")
        self.assertEqual(
            [s for s, _t in got],
            ["have", "gap", "gap", "gap",
             "gap", "gap", "write", "write"])
        card = bot.proofchain_card(
            USER, "برنامج بسيط", "access")
        self.assertIn(
            "الخلاصة: لديك 1 من 8", card)
        self.assertIn(
            "💡 لا توأم محفوظ لهذا "
            "البرنامج", card)
        self.assertIn("/twin", card)


# ------------------------- refusal cards

class RefusalTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()

    def test_missing_dossier(self):
        card = bot.proofchain_card(
            USER, "برنامج وهمي", "access")
        self.assertIn(
            "لا ملفّ برنامج باسم "
            "«برنامج وهمي»", card)
        self.assertIn("«برنامج مثال»", card)

    def test_unknown_family(self):
        card = bot.proofchain_card(
            USER, "برنامج مثال", "rce")
        self.assertIn("غير معروف", card)
        self.assertIn("access", card)

    def test_programs_card_no_dossiers(self):
        clean_all()
        txt, mkb = bot.proofchain_programs_card(
            USER)
        self.assertIsNone(mkb)
        self.assertIn(
            "لا ملفّات برامج عندك بعد", txt)

    def test_programs_card_picker(self):
        txt, mkb = bot.proofchain_programs_card(
            USER)
        self.assertIsNotNone(mkb)
        flat = [i for row in
                mkb["inline_keyboard"]
                for i in row]
        self.assertEqual(
            [i["callback_data"] for i in flat],
            ["proof_p:0"])
        self.assertIn("برنامج مثال",
                      flat[0]["text"])

    def test_families_keyboard(self):
        mkb = bot.proofchain_families_kb()
        flat = [i for row in
                mkb["inline_keyboard"]
                for i in row]
        self.assertEqual(
            {i["callback_data"] for i in flat},
            {f"proof_f:{k}" for k, _l
             in bot.proofchain_families()})


# ------------------------- privacy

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
        clean_all()
        make_dossier()
        make_twin()

    def test_card_writes_nothing(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            for fam, _l in \
                    bot.proofchain_families():
                card = bot.proofchain_card(
                    USER, "برنامج مثال", fam)
                self.assertIn("الخلاصة:", card)
            bot.proofchain_programs_card(USER)
            bot.proofchain_family_card(
                USER, "برنامج مثال")
        self.assertTrue(log)  # reads happened
        writes = [s for s in log
                  if s.lstrip().upper().startswith(
                      ("INSERT", "UPDATE",
                       "DELETE", "REPLACE"))]
        self.assertEqual(writes, [])

    def test_card_zero_network(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError(
                    "network!")):
            card = bot.proofchain_card(
                USER, "برنامج مثال", "access")
        self.assertIn("لديك 3 من 8", card)


# ------------------------- non-leak

class NonLeakTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()

    def test_other_user_sees_no_worksheet(self):
        card = bot.proofchain_card(
            OTHER, "برنامج مثال", "access")
        self.assertIn(
            "لا ملفّ برنامج باسم", card)
        self.assertNotIn("/orders/123", card)
        self.assertNotIn("invoice_id", card)

    def test_other_users_own_dossier_no_twin(self):
        make_dossier(uid=OTHER, name="برنامج مثال",
                     policy=F0)
        card = bot.proofchain_card(
            OTHER, "برنامج مثال", "access")
        self.assertIn(
            "الخلاصة: لديك 1 من 8", card)
        self.assertNotIn("/orders/123", card)
        self.assertNotIn("invoice_id", card)
        self.assertIn("لا توأم محفوظ", card)


# ------------------------- handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        make_twin()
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

    def tearDown(self):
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
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def callbacks_sent(self):
        out = []
        for _c, _t, m in self.sent:
            if not m:
                continue
            for row in m.get(
                    "inline_keyboard", []):
                for item in row:
                    out.append(
                        item["callback_data"])
        return out

    def test_bare_command_opens_picker(self):
        bot.handle_message(
            self.msg("/proofchain"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "proofchain_await_program")
        self.assertIn("proof_p:0",
                      self.callbacks_sent())

    def test_button_opens_picker(self):
        self.cb("proofchain_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "proofchain_await_program")
        self.assertIn("proof_p:0",
                      self.callbacks_sent())

    def test_program_button_then_family_button(self):
        self.cb("proofchain_card")
        self.cb("proof_p:0")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "proofchain_await_family")
        self.assertEqual(
            bot.STATE[CHAT]["program"],
            "برنامج مثال")
        self.assertIn("proof_f:access",
                      self.callbacks_sent())
        self.cb("proof_f:access")
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "لديك 3 من 8" in t
            for t in self.texts()))

    def test_one_shot_name_opens_families(self):
        bot.handle_message(self.msg(
            "/proofchain برنامج مثال"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "proofchain_await_family")
        self.assertIn("proof_f:config",
                      self.callbacks_sent())

    def test_typed_program_then_typed_family(self):
        bot.handle_message(
            self.msg("/proofchain"))
        bot.handle_message(
            self.msg("برنامج مثال"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "proofchain_await_family")
        label = dict(
            bot.proofchain_families())["config"]
        bot.handle_message(self.msg(label))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "لديك 5 من 8" in t
            for t in self.texts()))

    def test_one_shot_unknown_program(self):
        bot.handle_message(self.msg(
            "/proofchain برنامج وهمي"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "لا ملفّ برنامج باسم" in t
            for t in self.texts()))

    def test_family_button_without_program(self):
        self.cb("proof_f:access")
        self.assertTrue(any(
            "اختر البرنامج أولاً" in t
            for t in self.texts()))

    def test_button_no_dossiers(self):
        clean_all()
        self.cb("proofchain_card", uid=OTHER)
        self.assertTrue(any(
            "لا ملفّات برامج عندك بعد" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_item(self):
        self.assertIn(
            "(87) بانية سلسلة الإثبات",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("proofchain_card",
                      callbacks)
        texts = {item["text"] for item in flat}
        self.assertIn(
            "🧾 بانية سلسلة الإثبات",
            texts)


if __name__ == "__main__":
    unittest.main()
