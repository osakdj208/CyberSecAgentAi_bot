"""Tests for bot v12.68 — «مكتبة الأنماط
العربية» (/plib, /plibadd, /plibpending).

The ninth and last stage of the student
program: a browsable Arabic library of
GENERIC vulnerability pattern cards distilled
from public disclosed reports — class (the
v12.62 ten-family taxonomy), title, «الآلية»,
«ما أقنع المحكّم», «الإصلاح», and the fixed
source note. Twelve seeded system cards;
student contributions land PENDING and enter
the library only by the admin's decision (the
/report -> /shield pattern), credited
anonymized («طالب #» + leaderboard hash tag).

Covered: seed count/distribution/substance,
the academy content guard re-applied to every
seed and every rendered library text, the
submission-side guard (a forbidden string
rejects the proposal, nothing stored),
validation caps, browse/search/card-counter
flows, the full contribution lifecycle
(pending -> admin approve -> public; reject
path), anonymized contributor credit,
«مقترحاتي» statuses, non-admin blocks on the
queue/decisions/reviews, non-leak of pending
proposals, the /library non-shadowing
regression, and handler flows.
"""
import os
import re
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

STUDENT = 668001
OTHER = 668002
ADMIN = 668099
CHAT = 777668

# The academy's content guard (test_bot_v127.py),
# re-applied verbatim to every library text.
FORBIDDEN = [
    "hydra ", "hashcat", "john --", "msfconsole",
    "use exploit", "mimikatz", "sekurlsa",
    "sqlmap", "setoolkit", "evilginx",
    "responder -I", "crackmapexec",
]
FORBIDDEN_BARE = [
    "hydra", "hashcat", "mimikatz", "sekurlsa",
    "sqlmap", "setoolkit", "evilginx",
    "crackmapexec", "msfconsole",
]
FORBIDDEN_PAYLOADS = [
    "' or '1'='1", "' or 1=1", "<script>",
    "bash -i", "nc -l", "/bin/sh",
    "powershell -e", "../../etc/passwd",
]

GOOD = {
    "cls": "logic",
    "title": "نمط اختبار: خصم يُحتسب مرتين عند "
             "تعديل الطلب",
    "mechanism": (
        "آلية وصفية عامة: عند تعديل طلب قائم "
        "يعيد الخادم تطبيق خصم الحملة على "
        "الإجمالي الجديد دون خصم أثر التطبيق "
        "السابق، فيتراكم الخصم مع كل تعديل. "
        "الوصف على مستوى الفهم فقط: آلة حالة "
        "تسعير لا تتذكر ما طبّقته من قبل، "
        "وحدودها مرسومة في نص القاعدة المعلنة "
        "للعملاء أنفسهم."),
    "evidence": (
        "حساب اختبار يملكه الطالب: طلب رمزي "
        "واحد عُدّل مرتين، ولقطات للإجمالي بعد "
        "كل خطوة تُظهر تراكم الخصم، مع التوقف "
        "عند الإظهار دون إتمام أي شراء فعلي."),
    "fix": (
        "حساب الخصم من حالة الطلب الأصلية في "
        "كل مرة بدل التراكم على النتيجة "
        "السابقة، وجعل تطبيق الخصم عملية "
        "ذات أثر واحد موثّق في سجل الطلب."),
}


def clean_all():
    with bot.db() as c:
        c.execute("DELETE FROM pattern_cards")


def submit_good(uid=STUDENT, now=1000.0, **over):
    args = dict(GOOD)
    args.update(over)
    return bot.plib_submit(
        uid, args["cls"], args["title"],
        args["mechanism"], args["evidence"],
        args["fix"], now=now)


class SeedTests(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_twelve_seeds_exact_distribution(self):
        rows = bot.plib_approved_rows()
        self.assertEqual(len(rows), 12)
        dist = {}
        for r in rows:
            dist[r["class"]] = \
                dist.get(r["class"], 0) + 1
        self.assertEqual(dist, {
            "access": 2, "auth": 2, "ssrf": 1,
            "xss": 1, "logic": 2, "api": 1,
            "mobile": 1, "info": 1, "config": 1})

    def test_seeds_are_system_approved_sourced(self):
        for r in bot.plib_approved_rows():
            self.assertEqual(r["status"], "approved")
            self.assertEqual(r["contributor"], 0)
            self.assertEqual(r["source"],
                             bot._PLIB_SOURCE_NOTE)
            self.assertTrue(r["id"].startswith("seed-"))

    def test_seeds_substantive_no_filler(self):
        for s in bot._PLIB_SEEDS:
            self.assertGreaterEqual(
                len(s["mechanism"]), 300, s["id"])
            self.assertGreaterEqual(
                len(s["evidence"]), 200, s["id"])
            self.assertGreaterEqual(
                len(s["fix"]), 200, s["id"])
            self.assertGreaterEqual(
                len(s["title"]), 20, s["id"])

    def test_ensure_seeds_idempotent(self):
        bot.plib_ensure_seeds(now=5.0)
        bot.plib_ensure_seeds(now=9.0)
        self.assertEqual(
            len(bot.plib_approved_rows()), 12)


class ContentGuardTests(unittest.TestCase):

    def setUp(self):
        clean_all()

    def _all_library_text(self):
        parts = [bot.plib_home_text(),
                 bot.PLIBADD_PROMPT]
        for cls in bot._QA_CLASS_LABELS:
            parts.append(bot.plib_class_text(cls))
            for r in bot.plib_approved_rows(cls):
                text, _kb = bot.plib_card_view(
                    r["id"], STUDENT)
                parts.append(text)
        for s in bot._PLIB_SEEDS:
            parts.extend([s["title"], s["mechanism"],
                          s["evidence"], s["fix"]])
        return "\n".join(parts)

    def test_no_forbidden_attack_syntax(self):
        low = self._all_library_text().lower()
        for needle in FORBIDDEN:
            self.assertNotIn(
                needle.lower(), low,
                f"forbidden attack syntax: {needle!r}")

    def test_no_bare_attack_tool_names(self):
        low = self._all_library_text().lower()
        for needle in FORBIDDEN_BARE:
            self.assertNotIn(
                needle, low,
                f"attack tool named: {needle!r}")

    def test_no_payloads(self):
        low = self._all_library_text().lower()
        for needle in FORBIDDEN_PAYLOADS:
            self.assertNotIn(
                needle, low,
                f"payload-shaped string: {needle!r}")

    def test_no_ready_to_run_lines(self):
        for line in self._all_library_text().splitlines():
            s = line.strip()
            self.assertFalse(
                s.startswith("$ "),
                f"shell-prompt line: {s[:60]!r}")
            self.assertIsNone(
                re.match(
                    r"(?i)^(sudo\s+)?(nmap|masscan|"
                    r"nikto|gobuster|dirsearch|ffuf|"
                    r"feroxbuster|wapiti|skipfish)\s+-",
                    s),
                f"scanner command line: {s[:60]!r}")

    def test_guard_categories(self):
        self.assertIsNone(
            bot.plib_guard_hit("شرح آلية عام نظيف"))
        self.assertIsNotNone(
            bot.plib_guard_hit("جرّب sqlmap على الهدف"))
        self.assertIsNotNone(
            bot.plib_guard_hit("ضع <script> في الحقل"))
        self.assertIsNotNone(
            bot.plib_guard_hit("السطر التالي", "$ ls"))
        self.assertIsNotNone(
            bot.plib_guard_hit("nmap -sV example.com"))


class SubmissionGuardTests(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_forbidden_in_any_field_rejects_all(self):
        for field in ("title", "mechanism",
                      "evidence", "fix"):
            res = submit_good(**{
                field: "نص فيه sqlmap مخفي"})
            self.assertIn("error", res, field)
            self.assertIn("حارس محتوى", res["error"])
            self.assertIn("رُفض", res["error"])
        # nothing reached storage at all:
        self.assertEqual(bot.plib_pending_rows(), [])
        self.assertEqual(bot.plib_my_rows(STUDENT), [])
        self.assertEqual(
            len(bot.plib_approved_rows()), 12)

    def test_payload_string_rejected(self):
        res = submit_good(
            mechanism="الحمولة هي <script> هنا")
        self.assertIn("error", res)
        self.assertEqual(bot.plib_pending_rows(), [])

    def test_validation_errors(self):
        self.assertIn("error", bot.plib_submit(
            STUDENT, "nope", "t", "m", "e", "f"))
        self.assertIn("error", bot.plib_submit(
            STUDENT, "logic", "  ", "m", "e", "f"))
        self.assertIn("error", submit_good(
            title="ط" * (bot._PLIB_TITLE_CAP + 1)))
        self.assertIn("error", submit_good(
            fix="ط" * (bot._PLIB_FIELD_CAP + 1)))
        self.assertEqual(bot.plib_pending_rows(), [])


class BrowseTests(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_home_counts(self):
        text = bot.plib_home_text()
        self.assertIn("12 بطاقة", text)
        self.assertIn("مكتبة الأنماط", text)
        kb = bot.plib_home_kb()
        datas = [b["callback_data"] for row in
                 kb["inline_keyboard"] for b in row]
        self.assertIn("plib_cls:access", datas)
        self.assertIn("plib_new", datas)
        self.assertIn("plib_mine", datas)

    def test_class_text_and_counter(self):
        text = bot.plib_class_text("access")
        self.assertIn("2 بطاقة", text)
        rows = bot.plib_approved_rows("access")
        view, kb = bot.plib_card_view(
            rows[0]["id"], STUDENT)
        self.assertIn("بطاقة 1 من 2", view)
        self.assertIn("النظام", view)
        self.assertIn(bot._PLIB_SOURCE_NOTE, view)
        self.assertIn("/reportqa", view)
        view2, _ = bot.plib_card_view(
            rows[1]["id"], STUDENT)
        self.assertIn("بطاقة 2 من 2", view2)
        datas = [b["callback_data"] for row in
                 kb["inline_keyboard"] for b in row]
        self.assertIn("plib_cls:access", datas)
        self.assertIn("plib_card", datas)

    def test_empty_class_and_bad_class(self):
        self.assertIn("لا بطاقات معتمدة",
                      bot.plib_class_text("other"))
        self.assertIn("صنف غير معروف",
                      bot.plib_class_text("nope"))
        text, _kb = bot.plib_card_view(
            "missing-id", STUDENT)
        self.assertIn("غير موجودة", text)

    def test_search_title_mechanism_miss(self):
        text, kb = bot.plib_search_card("قسيمة")
        self.assertIn("بطاقة", text)
        datas = [b["callback_data"] for row in
                 kb["inline_keyboard"] for b in row]
        self.assertTrue(any(
            d.startswith("plib_view:seed-logic")
            for d in datas))
        text2, _ = bot.plib_search_card("Webhook")
        self.assertIn("1 بطاقة", text2)
        text3, _ = bot.plib_search_card(
            "كلمة-غير-موجودة-أبداً")
        self.assertIn("لا بطاقات", text3)


class LifecycleTests(unittest.TestCase):

    def setUp(self):
        clean_all()
        self._admin = bot.ADMIN_ID
        bot.ADMIN_ID = ADMIN

    def tearDown(self):
        bot.ADMIN_ID = self._admin

    def test_submit_lands_pending_not_public(self):
        res = submit_good()
        self.assertTrue(res["ok"])
        card = bot.plib_get_card(res["id"])
        self.assertEqual(card["status"], "pending")
        self.assertEqual(card["contributor"], STUDENT)
        self.assertEqual(
            len(bot.plib_approved_rows()), 12)
        self.assertNotIn(
            GOOD["title"],
            bot.plib_class_text("logic"))
        self.assertEqual(
            len(bot.plib_pending_rows()), 1)

    def test_submit_card_notifies_admin(self):
        sent = []
        receipt = bot.plib_submit_card(
            STUDENT, GOOD["cls"], GOOD["title"],
            GOOD["mechanism"], GOOD["evidence"],
            GOOD["fix"], now=1000.0,
            notify=lambda cid, t, m=None:
                sent.append((cid, t, m)))
        self.assertIn("بانتظار مراجعة الأدمن", receipt)
        self.assertEqual(len(sent), 1)
        chat, text, markup = sent[0]
        self.assertEqual(chat, ADMIN)
        self.assertIn(GOOD["title"], text)
        self.assertIn("بانتظار قرارك", text)
        datas = [b["callback_data"] for row in
                 markup["inline_keyboard"]
                 for b in row]
        cid = bot.plib_pending_rows()[0]["id"]
        self.assertIn(f"plib_ok:{cid}", datas)
        self.assertIn(f"plib_no:{cid}", datas)

    def test_approve_publishes_with_anon_credit(self):
        res = submit_good()
        cid = res["id"]
        notes = []
        out = bot.plib_decision_callback(
            CHAT, f"plib_ok:{cid}", ADMIN,
            notify=lambda u, t, m=None:
                notes.append((u, t)))
        self.assertIn("اعتُمدت", out)
        self.assertIn("دخلت المكتبة", out)
        card = bot.plib_get_card(cid)
        self.assertEqual(card["status"], "approved")
        self.assertIn(GOOD["title"],
                      bot.plib_class_text("logic"))
        view, _kb = bot.plib_card_view(cid, OTHER)
        tag = bot._leaderboard_tag(STUDENT)
        self.assertIn(tag, view)
        self.assertNotIn(str(STUDENT), view)
        # the contributor was told, privately:
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][0], STUDENT)
        self.assertIn("اعتمد الأدمن", notes[0][1])

    def test_reject_is_silent_and_visible_in_mine(self):
        res = submit_good()
        cid = res["id"]
        notes = []
        out = bot.plib_decision_callback(
            CHAT, f"plib_no:{cid}", ADMIN,
            notify=lambda u, t, m=None:
                notes.append((u, t)))
        self.assertIn("رُفضت البطاقة", out)
        self.assertEqual(notes, [])
        card = bot.plib_get_card(cid)
        self.assertEqual(card["status"], "rejected")
        self.assertNotIn(
            GOOD["title"],
            bot.plib_class_text("logic"))
        mine = bot.plib_mine_card(STUDENT)
        self.assertIn("لم تُعتمد", mine)
        self.assertIn(GOOD["title"], mine)

    def test_double_decision_refused(self):
        res = submit_good()
        cid = res["id"]
        bot.plib_decide(cid, True)
        self.assertIsNone(bot.plib_decide(cid, False))
        out = bot.plib_decision_callback(
            CHAT, f"plib_no:{cid}", ADMIN)
        self.assertIn("لم تعد معلّقة", out)
        self.assertEqual(
            bot.plib_get_card(cid)["status"],
            "approved")


class PrivacyTests(unittest.TestCase):

    def setUp(self):
        clean_all()
        self._admin = bot.ADMIN_ID
        bot.ADMIN_ID = ADMIN
        self.cid = submit_good()["id"]

    def tearDown(self):
        bot.ADMIN_ID = self._admin

    def test_non_admin_cannot_see_queue(self):
        text = bot.plib_pending_list_card(OTHER)
        self.assertIn("للأدمن فقط", text)
        self.assertNotIn(GOOD["title"], text)
        kb = bot.plib_pending_list_kb(OTHER)
        datas = [b["callback_data"] for row in
                 kb["inline_keyboard"] for b in row]
        self.assertFalse(any(
            d.startswith("plib_pview") for d in datas))
        admin_text = bot.plib_pending_list_card(ADMIN)
        self.assertIn(GOOD["title"], admin_text)

    def test_non_admin_cannot_decide_or_review(self):
        out = bot.plib_decision_callback(
            CHAT, f"plib_ok:{self.cid}", OTHER)
        self.assertIn("للأدمن فقط", out)
        self.assertEqual(
            bot.plib_get_card(self.cid)["status"],
            "pending")
        text, _kb = bot.plib_admin_review(
            self.cid, OTHER)
        self.assertIn("للأدمن فقط", text)
        self.assertNotIn(GOOD["mechanism"], text)
        text2, kb2 = bot.plib_admin_review(
            self.cid, ADMIN)
        self.assertIn(GOOD["mechanism"], text2)
        datas = [b["callback_data"] for row in
                 kb2["inline_keyboard"] for b in row]
        self.assertIn(f"plib_ok:{self.cid}", datas)

    def test_pending_card_hidden_from_other_students(self):
        text, _kb = bot.plib_card_view(self.cid, OTHER)
        self.assertIn("غير متاحة", text)
        self.assertNotIn(GOOD["mechanism"], text)
        # ...but visible to its contributor:
        text2, _kb2 = bot.plib_card_view(
            self.cid, STUDENT)
        self.assertIn(GOOD["mechanism"], text2)
        self.assertIn("بانتظار الأدمن", text2)

    def test_mine_shows_only_own_rows(self):
        mine_other = bot.plib_mine_card(OTHER)
        self.assertIn("لم تقدّم أي بطاقة", mine_other)
        self.assertNotIn(GOOD["title"], mine_other)
        mine = bot.plib_mine_card(STUDENT)
        self.assertIn("بانتظار الأدمن", mine)
        self.assertIn(GOOD["title"], mine)


class HandlerFlowTests(unittest.TestCase):

    def setUp(self):
        clean_all()
        bot.STATE.clear()
        self._admin = bot.ADMIN_ID
        bot.ADMIN_ID = ADMIN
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
        bot.ADMIN_ID = self._admin
        bot.STATE.clear()

    def msg(self, text, uid=STUDENT):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def cb(self, data, uid=STUDENT):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_plib_command_home_and_search(self):
        bot.handle_message(self.msg("/plib"))
        self.assertTrue(any(
            "مكتبة الأنماط" in t and "12 بطاقة" in t
            for t in self.texts()))
        markup = self.sent[-1][2]
        datas = [b["callback_data"] for row in
                 markup["inline_keyboard"]
                 for b in row]
        self.assertIn("plib_cls:access", datas)
        self.sent.clear()
        bot.handle_message(self.msg("/plib قسيمة"))
        self.assertTrue(any(
            "نتائج" in t for t in self.texts()))

    def test_main_menu_button_and_class_browse(self):
        self.cb("plib_card")
        self.assertTrue(any(
            "مكتبة الأنماط" in t for t in self.texts()))
        self.cb("plib_cls:access")
        self.assertTrue(any(
            "2 بطاقة" in t for t in self.texts()))
        rows = bot.plib_approved_rows("access")
        self.cb(f"plib_view:{rows[0]['id']}")
        self.assertTrue(any(
            "بطاقة 1 من 2" in t for t in self.texts()))

    def test_full_contribution_flow_to_approval(self):
        bot.handle_message(self.msg("/plibadd"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_class")
        self.cb("plib_new_cls:logic")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_title")
        bot.handle_message(self.msg(GOOD["title"]))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_mechanism")
        bot.handle_message(self.msg(GOOD["mechanism"]))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_evidence")
        bot.handle_message(self.msg(GOOD["evidence"]))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_fix")
        self.sent.clear()
        bot.handle_message(self.msg(GOOD["fix"]))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "بانتظار مراجعة الأدمن" in t
            for t in self.texts()))
        # the admin received the review card:
        admin_msgs = [t for c, t, _m in self.sent
                      if c == ADMIN]
        self.assertTrue(any(
            GOOD["title"] in t for t in admin_msgs))
        pend = bot.plib_pending_rows()
        self.assertEqual(len(pend), 1)
        # admin queue + open + approve:
        self.sent.clear()
        bot.handle_message(
            self.msg("/plibpending", uid=ADMIN))
        self.assertTrue(any(
            GOOD["title"] in t for t in self.texts()))
        self.cb(f"plib_pview:{pend[0]['id']}", uid=ADMIN)
        self.assertTrue(any(
            GOOD["mechanism"] in t
            for t in self.texts()))
        self.cb(f"plib_ok:{pend[0]['id']}", uid=ADMIN)
        self.assertTrue(any(
            "دخلت المكتبة" in t for t in self.texts()))
        self.assertIn(GOOD["title"],
                      bot.plib_class_text("logic"))

    def test_flow_guard_aborts_and_stores_nothing(self):
        bot.handle_message(self.msg("/plibadd"))
        self.cb("plib_new_cls:api")
        bot.handle_message(self.msg("عنوان نظيف"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "plibadd_await_mechanism")
        self.sent.clear()
        bot.handle_message(self.msg(
            "الآلية: شغّل sqlmap على الهدف"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "رُفض النص تلقائياً" in t
            for t in self.texts()))
        self.assertEqual(bot.plib_pending_rows(), [])
        self.assertEqual(bot.plib_my_rows(STUDENT), [])

    def test_plibpending_non_admin_refused(self):
        submit_good()
        bot.handle_message(
            self.msg("/plibpending", uid=OTHER))
        last = self.texts()[-1]
        self.assertIn("للأدمن فقط", last)
        self.assertNotIn(GOOD["title"], last)

    def test_library_command_not_shadowed(self):
        bot.handle_message(self.msg("/library"))
        self.assertEqual(self.sent[-1][1],
                         bot.library_home_text())
        bot.handle_message(self.msg("/plib"))
        self.assertNotEqual(self.sent[-1][1],
                            bot.library_home_text())
        self.assertIn("مكتبة الأنماط",
                      self.sent[-1][1])

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")
        self.assertIn("(62) مكتبة الأنماط العربية",
                      bot.CATALOG_NOTE)
        flat = [b["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn("plib_card", flat)


if __name__ == "__main__":
    unittest.main()
