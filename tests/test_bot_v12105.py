"""Tests for bot v12.105 — «🏰 قلعة حماية البيانات» (/castle2).

Second castle, data-protection only: ⚪ white ghost 1-25 +
🔴 red ghost 26-50. Two-input rule: account link/registration
+ one Meta archive upload; afterwards every tool works from
buttons (no screenshots, no stray files, no passwords). The
archive is reduced to a masked summary in castle2_summaries;
raw e-mail / comment text / search text must never persist.
No test touches a real platform (social_identity is mocked).
"""
import ast
import copy
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)

import bot  # noqa: E402
import castle2  # noqa: E402
import castle_archive  # noqa: E402

CHAT = 777105
USER = 555205
OTHER = 555206
ROOT = os.path.join(os.path.dirname(__file__), "..")
RAW_EMAIL = "haris.secret@example.com"
COMMENT_SENTINEL = "تعليق-سري-جدا-97531"
SEARCH_SENTINEL = "بحث-سري-جدا-86420"
NOW = 1735689600


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _archive_zip(username="haris.test"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "personal_information/personal_information.json",
            json.dumps({"profile_user": [{
                "string_map_data": {
                    "Username": {"value": username},
                    "Name": {"value": "Haris Test"},
                    "Email": {"value": RAW_EMAIL},
                    "Phone Number": {"value": "+967777123456"},
                }}]}))
        z.writestr(
            "followers_and_following/followers_1.json",
            json.dumps([{"string_list_data": [
                {"value": "alice", "timestamp": 1700000000},
                {"value": "bob", "timestamp": 1700000100}]}]))
        z.writestr(
            "followers_and_following/following.json",
            json.dumps({"relationships_following": [
                {"string_list_data": [
                    {"value": "alice", "timestamp": 1700000200},
                    {"value": "carol", "timestamp": 1700000300}]}]}))
        z.writestr(
            "security_and_login_information/login_activity.json",
            json.dumps({"account_history_login_history": [
                {"title": "Login",
                 "string_map_data": {
                     "IP Address": {"value": "185.10.20.30"},
                     "Device": {"value": "Android SM-A525F"},
                     "Location": {"value": "Sanaa, Yemen"},
                     "Time": {"timestamp": 1700001000}}},
                {"title": "Login",
                 "string_map_data": {
                     "IP Address": {"value": "45.90.1.2"},
                     "Device": {"value": "Windows Chrome"},
                     "Location": {"value": "Berlin, Germany"},
                     "Time": {"timestamp": 1700004600}}},
            ]}))
        z.writestr(
            "comments/comments.json",
            json.dumps({"comments_media_comments": [
                {"string_map_data": {
                    "Comment": {"value": COMMENT_SENTINEL},
                    "Time": {"timestamp": 1700002000}}}]}))
        z.writestr(
            "searches/recent_searches.json",
            json.dumps({"searches_keyword": [
                {"string_map_data": {
                    "Search": {"value": SEARCH_SENTINEL},
                    "Time": {"timestamp": 1700003000}}}]}))
        z.writestr(
            "apps_and_websites/apps_and_websites.json",
            json.dumps({"apps_and_websites": [
                {"string_map_data": {
                    "Name": {"value": "QuizApp"},
                    "Time": {"timestamp": 1690000000}}}]}))
    return buf.getvalue()


def _full_facts():
    facts = castle_archive.load_archive(_archive_zip(), "x.zip")
    # Inject raw values the summarizer must mask/drop even if the
    # upstream facts ever carried them verbatim.
    facts["email"] = RAW_EMAIL
    facts.setdefault("comments", []).append(
        {"ts": 1700002000, "text": COMMENT_SENTINEL + " " + RAW_EMAIL,
         "owner": "alice"})
    facts.setdefault("searches", []).append(
        {"ts": 1700003000, "query": SEARCH_SENTINEL})
    facts.setdefault("profile_changes", []).append(
        {"ts": 1700004000, "field": "Email",
         "old": "old.secret@example.com", "new": RAW_EMAIL})
    return facts


def _answers_for(tool_no):
    out = {}
    for key, _q, options in castle2.QUESTIONS.get(tool_no, []):
        if options:
            out[key] = options[0][1]
    return out


def _all_answers():
    out = {}
    for no in castle2.QUESTIONS:
        out.update(_answers_for(no))
    return out


def _ctx(summary, tool_no=1):
    return {
        "account": {"id": 1, "platform": "instagram",
                    "username": "haris.test"},
        "summary": summary,
        "prev": copy.deepcopy(summary),
        "answers": _all_answers(),
        "public": {"platform": "instagram",
                   "username": "haris.test", "is_private": False,
                   "followers": 120, "following": 80, "posts": 30,
                   "bio": "مدرب أمن سيبراني", "has_profile_pic": True,
                   "external_url": "", "verified": False},
        "now": NOW,
    }


class Castle2Unit(unittest.TestCase):
    def test_tools_contract(self):
        # (no, name, wing, source) per tool, tuple or dict form.
        tools = []
        for t in castle2.TOOLS:
            if isinstance(t, dict):
                tools.append((t["no"], t["name"], t["wing"],
                              t["source"]))
            else:
                tools.append(tuple(t))
        self.assertEqual(len(tools), 50)
        self.assertEqual([t[0] for t in tools], list(range(1, 51)))
        for no, name, wing, source in tools:
            self.assertTrue(str(name).strip(), no)
            self.assertTrue(str(wing).strip(), no)
            self.assertTrue(str(source).strip(), no)
        self.assertEqual({t[2] for t in tools[:25]}, {"white"})
        self.assertEqual({t[2] for t in tools[25:]}, {"red"})

    def test_questions_contract(self):
        self.assertIsInstance(castle2.QUESTIONS, dict)
        self.assertGreaterEqual(len(castle2.QUESTIONS), 3)
        for no, questions in castle2.QUESTIONS.items():
            self.assertIn(no, range(1, 51))
            keys = [q[0] for q in questions]
            self.assertEqual(len(keys), len(set(keys)), no)
            for key, question, options in questions:
                self.assertTrue(str(key).strip())
                self.assertTrue(str(question).strip())
                self.assertGreaterEqual(len(options), 2)
                for label, _value in options:
                    self.assertTrue(str(label).strip())

    def test_summarize_masks_and_drops_raw(self):
        summary = castle2.summarize_facts(_full_facts(), now=NOW)
        self.assertIsInstance(summary, dict)
        blob = json.dumps(summary, ensure_ascii=False)
        self.assertNotIn(RAW_EMAIL, blob)
        self.assertNotIn("old.secret@example.com", blob)
        self.assertNotIn(COMMENT_SENTINEL, blob)
        self.assertNotIn(SEARCH_SENTINEL, blob)
        self.assertNotIn("+967777123456", blob)
        self.assertNotIn("777123456", blob)

    def test_summarize_empty(self):
        for facts in ({}, {"username": None}):
            summary = castle2.summarize_facts(facts, now=NOW)
            self.assertIsInstance(summary, dict)
            json.dumps(summary, ensure_ascii=False)

    def test_all_tools_full_and_empty_summary(self):
        full = castle2.summarize_facts(_full_facts(), now=NOW)
        empty = castle2.summarize_facts({}, now=NOW)
        for no in range(1, 51):
            # glue passes summary/prev/public=None when absent
            bare = {"account": {}, "summary": None, "prev": None,
                    "answers": {}, "public": None, "now": NOW}
            result = castle2.tool_result(no, bare)
            self.assertTrue(str(result.get("card") or "").strip(), no)
            for summary in (full, empty):
                result = castle2.tool_result(no, _ctx(summary, no))
                self.assertIsInstance(result, dict, no)
                self.assertTrue(str(result.get("card") or "").strip(),
                                (no, summary is empty))
                self.assertNotIn(RAW_EMAIL, result["card"], no)
                self.assertNotIn(COMMENT_SENTINEL, result["card"], no)
                self.assertNotIn(SEARCH_SENTINEL, result["card"], no)
                doc = result.get("document")
                if doc is not None:
                    name, data, caption = doc
                    self.assertTrue(str(name).strip(), no)
                    self.assertIsInstance(data, (bytes, bytearray), no)
                    self.assertTrue(len(data) > 0, no)
                    self.assertNotIn(RAW_EMAIL.encode(), bytes(data), no)

    def test_exposure_score_range(self):
        full = castle2.summarize_facts(_full_facts(), now=NOW)
        for summary, answers, public in (
                (full, _all_answers(), _ctx(full)["public"]),
                (castle2.summarize_facts({}, now=NOW), {}, {}),
                ({}, {}, None)):
            score = castle2.exposure_score(summary, answers, public)
            if isinstance(score, dict):
                nums = [v for v in score.values()
                        if isinstance(v, (int, float))]
            elif isinstance(score, (tuple, list)):
                nums = [v for v in score
                        if isinstance(v, (int, float))]
            else:
                nums = [score]
            self.assertTrue(nums, score)
            self.assertTrue(any(0 <= n <= 100 for n in nums), score)

    def test_encrypt_report(self):
        data, note = castle2.encrypt_report("تقرير سري " + RAW_EMAIL)
        self.assertTrue(str(note).strip())
        if data is not None:
            self.assertIsInstance(data, (bytes, bytearray))
            self.assertNotIn(RAW_EMAIL.encode(), bytes(data))
            self.assertNotIn("تقرير سري".encode(), bytes(data))


class Castle2Glue(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self.documents = []
        for name in ("send", "send_long"):
            patcher = mock.patch.object(
                bot, name,
                lambda chat_id, text, markup=None:
                    self.sent.append((chat_id, text, markup)))
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(
            bot, "send_document",
            lambda chat_id, filename, data, caption=None:
                self.documents.append((chat_id, filename, data,
                                       caption)))
        patcher.start()
        self.addCleanup(patcher.stop)
        if hasattr(bot, "social_identity"):
            patcher = mock.patch.object(
                bot, "social_identity",
                return_value={"state": "unknown", "name": None,
                              "texts": [], "profile": {}})
            patcher.start()
            self.addCleanup(patcher.stop)
        with bot.db() as conn:
            for table in ("castle_accounts", "castle_pending",
                          "castle2_summaries", "castle2_answers"):
                try:
                    conn.execute(f"DELETE FROM {table}")
                except Exception:
                    pass
        self._env = mock.patch.dict(
            os.environ, {"CASTLE2_ENABLED": "1"})
        self._env.start()
        self.addCleanup(self._env.stop)

    # ── helpers: discover callbacks from the menus themselves ──
    def _buttons(self, markup):
        return [(b.get("text", ""), b.get("callback_data", ""))
                for row in (markup or {}).get("inline_keyboard", [])
                for b in row]

    def _flat(self, markup):
        return [data for _t, data in self._buttons(markup)]

    def _last_text(self):
        return self.sent[-1][1] if self.sent else ""

    def _all_text(self):
        return "\n".join(t for _c, t, _m in self.sent)

    @staticmethod
    def _tool_no(data):
        for pattern in (r"^castle2:tool:(\d+)$", r"^castle2:t:(\d+)$",
                        r"^castle2:tool(\d+)$", r"^castle2:t(\d+)$",
                        r"^castle2:(\d+)$"):
            m = re.match(pattern, data or "")
            if m:
                return int(m.group(1))
        return None

    def _collect_tool_callbacks(self):
        """BFS the castle2 menus; return {tool_no: callback}."""
        found = {}
        seen_callbacks = set()
        queue = [None]  # None = home
        while queue:
            data = queue.pop(0)
            if data is None:
                bot.castle2_home(CHAT, USER)
            else:
                if data in seen_callbacks:
                    continue
                seen_callbacks.add(data)
                bot.castle2_callback(CHAT, USER, data)
            for _text, cb in self._buttons(self.sent[-1][2]):
                if not cb.startswith("castle2:"):
                    continue
                no = self._tool_no(cb)
                if no is not None:
                    found.setdefault(no, cb)
                elif cb not in seen_callbacks and not any(
                        k in cb for k in ("archive", "upload",
                                          "register", "delete",
                                          "answer", "ans:", "approve",
                                          "verify", "bio")):
                    queue.append(cb)
        return found

    def _click_tool(self, no):
        found = self._collect_tool_callbacks()
        self.assertIn(no, found, f"tool {no} not reachable")
        bot.castle2_callback(CHAT, USER, found[no])

    def _answer_questions(self, max_steps=12):
        """Tap the first answer button until questions run out."""
        for _ in range(max_steps):
            options = [cb for _t, cb in
                       self._buttons(self.sent[-1][2])
                       if cb.startswith("castle2:")
                       and self._tool_no(cb) is None
                       and not any(k in cb for k in
                                   ("home", "back", "menu", "wing",
                                    "group", "archive", "register",
                                    "delete"))]
            if not options:
                break
            bot.castle2_callback(CHAT, USER, options[0])

    def _upload_archive(self, username="haris.test"):
        """One archive upload through the castle2 entry point."""
        data = _archive_zip(username)
        msg = {"chat": {"id": CHAT}, "from": {"id": USER},
               "document": {"file_id": "F105",
                            "file_name": "instagram.zip",
                            "file_size": len(data)}}
        # Find the archive button from home (two-input entry #2).
        bot.castle2_home(CHAT, USER)
        archive_cb = None
        for text, cb in self._buttons(self.sent[-1][2]):
            if cb.startswith("castle2:") and (
                    "archive" in cb or "upload" in cb
                    or "أرشيف" in text):
                archive_cb = cb
                break
        if archive_cb:
            bot.castle2_callback(CHAT, USER, archive_cb)
        with mock.patch.object(bot, "download_app_bytes",
                               return_value=data):
            bot.handle_message(msg)

    def _castle2_rows(self, table):
        with bot.db() as conn:
            return [dict(r) for r in conn.execute(
                f"SELECT * FROM {table}").fetchall()]

    # ── pins ────────────────────────────────────────────────────
    def test_version_catalog_menu_docker(self):
        self.assertEqual(bot.BOT_VERSION, "v12.107")
        self.assertIn("(106)", bot.CATALOG_NOTE)
        self.assertIn("قلعة حماية البيانات", bot.CATALOG_NOTE)
        buttons = self._buttons(bot.MAIN_KB)
        self.assertIn(("🏰 قلعة حماية البيانات", "castle2_card"),
                      buttons)
        dockerfile = _read(os.path.join(ROOT, "Dockerfile"))
        self.assertIn("castle2.py", dockerfile)

    def test_tables_sqlite_and_postgres_ddl(self):
        with bot.db() as conn:
            names = {dict(r)["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master"
                " WHERE type='table'").fetchall()}
        self.assertIn("castle2_summaries", names)
        self.assertIn("castle2_answers", names)
        source = _read(os.path.join(ROOT, "bot.py"))
        for table in ("castle2_summaries", "castle2_answers"):
            # sqlite CREATE + postgres CREATE (+ queries)
            self.assertGreaterEqual(source.count(table), 3, table)
        self.assertIn("CASTLE2_ENABLED", source)

    def test_home_and_command(self):
        bot.handle_message({"chat": {"id": CHAT},
                            "from": {"id": USER},
                            "text": "/castle2"})
        self.assertIn("قلعة حماية البيانات", self._last_text())
        bot.castle2_home(CHAT, USER)
        self.assertTrue(self._last_text().strip())
        cbs = self._flat(self.sent[-1][2])
        self.assertTrue(any(cb.startswith("castle2:") for cb in cbs))

    def test_kill_switch(self):
        with mock.patch.dict(os.environ, {"CASTLE2_ENABLED": "0"}):
            bot.castle2_home(CHAT, USER)
        text = self._last_text()
        self.assertTrue(any(w in text for w in
                            ("موقوف", "متوقف", "غير متاح", "معطّل",
                             "معطل")), text)

    def test_all_50_reachable_from_menus(self):
        found = self._collect_tool_callbacks()
        self.assertEqual(set(found), set(range(1, 51)))

    # ── gates ───────────────────────────────────────────────────
    def test_red_tool_refused_without_registered_account(self):
        self._click_tool(26)
        text = self._all_text()
        self.assertTrue(any(w in text for w in
                            ("سجّل", "تسجيل", "حسابك", "أرشيف",
                             "للمالك", "مالك")), text)
        # No result card and no question flow was started.
        self.assertEqual(self._castle2_rows("castle2_answers"), [])

    def test_white_public_tool_works_without_account(self):
        # v12.106: link registration is the sole mandatory input
        self._click_tool(1)
        self.assertIn("بالرابط فقط", self._all_text())
        bot.castle_register_account(USER, "instagram",
                                    "haris.test",
                                    "self_declared_link")
        self.sent.clear()
        self._click_tool(1)
        self._answer_questions()
        self.assertTrue(self._last_text().strip())

    # ── archive once, then buttons only ─────────────────────────
    def test_archive_once_then_red_tool_without_reupload(self):
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "bio_code")
        self._upload_archive()
        summaries = self._castle2_rows("castle2_summaries")
        self.assertEqual(len(summaries), 1)
        self.sent.clear()
        self._click_tool(36)  # exposure score, red wing
        self._answer_questions()
        self.assertTrue(self._last_text().strip())
        # Working from the stored summary: no new upload requested,
        # and still exactly one stored summary.
        self.assertNotIn("أرسل أرشيف", self._all_text())
        self.assertNotIn("ارفع الأرشيف", self._all_text())
        self.assertEqual(len(self._castle2_rows("castle2_summaries")),
                         1)
        self.assertNotIn(RAW_EMAIL, self._all_text())

    def test_other_persons_archive_refused(self):
        bot.castle_register_account(USER, "instagram",
                                    "my.own", "bio_code")
        self._upload_archive("someone.else")
        text = self._all_text()
        self.assertTrue(any(w in text for w in
                            ("غير حسابك", "ليس حسابك", "حساب آخر",
                             "لا يطابق", "مرفوض")), text)
        self.assertEqual(self._castle2_rows("castle2_summaries"), [])

    def test_question_buttons_flow_and_save_answer(self):
        question_tools = [no for no, qs in castle2.QUESTIONS.items()
                          if qs]
        self.assertTrue(question_tools)
        no = min(question_tools)
        # v12.106 link-only: registration by link is the sole input
        bot.castle_register_account(USER, "instagram",
                                    "haris.test",
                                    "self_declared_link")
        self.sent.clear()
        self._click_tool(no)
        # v12.107: no mandatory questions — instant result,
        # unanswered checklist items declared unknown.
        self.assertTrue(self._last_text().strip())
        for _cid, _text, kb in self.sent:
            for row in (kb or {}).get("inline_keyboard", []) \
                    if isinstance(kb, dict) else []:
                for b in row:
                    self.assertNotIn(
                        ":ans:", b.get("callback_data", ""))

    def test_no_raw_data_stored_in_castle2_tables(self):
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "bio_code")
        self._upload_archive()
        self._click_tool(36)
        self._answer_questions()
        for table in ("castle2_summaries", "castle2_answers"):
            blob = json.dumps(self._castle2_rows(table),
                              ensure_ascii=False, default=str)
            self.assertNotIn(RAW_EMAIL, blob, table)
            self.assertNotIn(COMMENT_SENTINEL, blob, table)
            self.assertNotIn(SEARCH_SENTINEL, blob, table)
            self.assertNotIn("777123456", blob, table)

    def test_mine_button_registers_and_white_works_no_bio(self):
        # Mohammed 2026-12-16: link/@name + «✅ هذا حسابي» only;
        # bio code is never required in either castle.
        bot.castle2_callback(CHAT, USER, "castle2:reg:instagram")
        bot.castle2_message_step(
            {"chat": {"id": CHAT}}, CHAT, USER,
            bot.STATE[CHAT], "@haris.test")
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "castle2_confirm_mine")
        self.assertIn("هذا حسابي", self.sent[-1][1])
        self.assertNotIn("وضعت الرمز", self.sent[-1][1])
        bot.castle2_callback(CHAT, USER, "castle2:mine")
        accounts = bot.castle_accounts(USER)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["proof_method"],
                         "self_declared_link")
        bot.castle2_run_tool(CHAT, USER, 1)  # white, immediate
        self.assertTrue(self.sent[-1][1].strip())

    def test_red_before_archive_asks_archive_not_bio(self):
        # v12.106: red works link-only, no archive state is entered
        bot.castle_register_account(
            USER, "instagram", "haris.test", "self_declared_link")
        bot.castle2_run_tool(CHAT, USER, 36)
        self.assertNotIn("رمز مؤقت", self.sent[-1][1])
        self.assertNotIn("ضع الرمز", self.sent[-1][1])
        self.assertNotEqual(
            (bot.STATE.get(CHAT) or {}).get("step"),
            "castle2_await_archive")

    def test_no_bio_code_required_anywhere_main_path(self):
        bot.castle2_home(CHAT, USER)
        self.assertNotIn("رمز", self.sent[-1][1])
        bot.castle_home(CHAT, USER)
        self.assertNotIn("رمز مؤقت", self.sent[-1][1])
        for no in range(1, 51):
            card = castle2.tool_result(
                no, {"account": None, "summary": None,
                     "prev": None, "answers": {},
                     "public": None, "now": None})["card"]
            self.assertNotIn("رمز بايو", card, no)
            self.assertNotIn("وضعت الرمز", card, no)

    # ── two-input rule, textual ─────────────────────────────────
    def test_two_input_rule_no_screenshot_or_stray_file_requests(self):
        segments = [_read(os.path.join(ROOT, "castle2.py"))]
        bot_source = _read(os.path.join(ROOT, "bot.py"))
        tree = ast.parse(bot_source)
        lines = bot_source.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef)) and \
                    "castle2" in node.name:
                segments.append("\n".join(
                    lines[node.lineno - 1:node.end_lineno]))
        self.assertGreater(len(segments), 1,
                           "no castle2 glue functions in bot.py")
        request = re.compile(
            r"(أرسل|ارسل|أرسلي|ارفع|ارفعي|حمّل|حمل)\s+"
            r"(لقطة|صورة|ملف|كلمة المرور|كود التحقق|رمز الجلسة)")
        negation = ("لا ", "لن ", "بدون", "ممنوع", "لا يطلب",
                    "لا نطلب", "never", "no screenshot")
        offenders = []
        for segment in segments:
            for line in segment.splitlines():
                for m in request.finditer(line):
                    tail = line[m.start():m.start() + 60]
                    if "أرشيف" in tail:
                        continue  # the one allowed archive upload
                    if any(n in line[:m.start() + 2]
                           for n in negation):
                        continue
                    offenders.append(line.strip())
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
