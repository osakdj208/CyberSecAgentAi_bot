# -*- coding: utf-8 -*-
"""v12.102 — «🖤 الشبح الأسود» (Soc4): the
owner-only Black Ghost tier over Red-session
masked facts + persistent masked registries
(traps, undying, re-audit baseline): gate,
merge/view/snapshot math, traps, undying,
re-audit diff + due math, black book PDF."""
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

os.environ.setdefault(
    "BOT_DB_PATH",
    os.path.join(tempfile.mkdtemp(), "v12102.db"))
sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), ".."))

import bot  # noqa: E402

ADMIN = 555001
OWNER_CHAT = ADMIN
OTHER = 555002
OTHER_CHAT = OTHER

OWNER_EMAIL = "red.owner.test@gmail.com"
OWNER_PHONE = "+967 777 123 456"
SECRET_PW = "synth-hunter2-value"
SECRET_KEY = "synth-api-key-value-1234"
TRAP_EMAIL = "trap+gh@synthmail.example"
TRAP_MASKED = "tr…@synthmail.example"

RESULT_JSON = {
    "personal_information": {
        "user_id": 111, "first_name": "Red Owner"},
    "chats": {"list": [
        {"name": "Chat A", "type": "personal_chat",
         "id": 1, "messages": [
             {"id": 1, "type": "message",
              "date": "2021-05-01T10:00:00",
              "text": "hello " + OWNER_EMAIL},
             {"id": 2, "type": "message",
              "date": "2021-05-02T10:00:00",
              "text": "call me " + OWNER_PHONE},
             {"id": 3, "type": "message",
              "date": "2022-01-15T10:00:00",
              "text": "password: " + SECRET_PW}]},
        {"name": "Chat B", "type": "personal_chat",
         "id": 2, "messages": [
             {"id": 1, "type": "message",
              "date": "2023-03-03T10:00:00",
              "text": "again " + OWNER_EMAIL
                      + " and @redowner"},
             {"id": 2, "type": "message",
              "date": "2023-03-04T10:00:00",
              "text": "site https://sub.example-"
                      "corp.com/path and "
                      "@redowner"}]}]},
    "contacts": {"list": [{"first_name": "A"},
                          {"first_name": "B"}]},
}
SESSIONS_JSON = [
    {"ip_address": "185.22.10.9",
     "user_agent": "Android Telegram",
     "created_at": "2023-01-01T08:00:00",
     "location": "Sanaa"},
    {"ip_address": "91.5.100.20",
     "user_agent": "Windows Desktop",
     "created_at": "2024-06-01T09:30:00",
     "location": "Aden"},
]
RECOVERY_JSON = {
    "recovery_email": OWNER_EMAIL,
    "recovery_phone": OWNER_PHONE,
    "note": "mine",
}
NOTES_TXT = (
    "api_key: " + SECRET_KEY + "\n"
    "reach me via second@example.org or "
    "@redowner\n")
SECOND_TXT = (
    "contact alt@example.net or @otherhandle\n"
    "password: second-synth-value\n")


def fixture_zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        def add(name, data):
            info = zipfile.ZipInfo(
                name, date_time=(2022, 6, 15,
                                 12, 0, 0))
            zf.writestr(info, data)
        add("result.json",
            json.dumps(RESULT_JSON, indent=1))
        add("sessions.json",
            json.dumps(SESSIONS_JSON, indent=1))
        add("recovery.json",
            json.dumps(RECOVERY_JSON, indent=1))
        add("notes.txt", NOTES_TXT)
        add("photos/photo_1.jpg",
            b"\xff\xd8\xff" + b"\x00" * 32)
        add("video.mp4", b"\x00" * 64)
    return buf.getvalue()


def xon_stub(url, limit=None):
    if "red.owner.test" in url:
        return (200, json.dumps(
            {"breaches": [["SynthBreachDB",
                           "OtherLeak"]]}))
    if "trap%2Bgh" in url or "trap+gh" in url:
        return (200, json.dumps(
            {"breaches": [["TrapLeakDB"]]}))
    return (200, json.dumps(
        {"Error": "Not found"}))


def facts_one():
    return bot.redghost_analyze_bytes(
        fixture_zip_bytes(), "export.zip",
        xon_fetch=xon_stub)


def facts_two():
    return bot.redghost_analyze_bytes(
        SECOND_TXT.encode(), "notes2.txt",
        xon_fetch=xon_stub)


def identity_stub(state):
    def _stub(parsed, fetch=None):
        return {"state": state}
    return _stub


def wipe_black_rows(user_id):
    with bot.db() as c:
        c.execute(
            "DELETE FROM black_traps WHERE"
            " user_id=?", (user_id,))
        c.execute(
            "DELETE FROM black_deleted WHERE"
            " user_id=?", (user_id,))
        c.execute(
            "DELETE FROM black_reaudit WHERE"
            " user_id=?", (user_id,))


class TestGateUnit(unittest.TestCase):
    def test_black_gate_is_red_gate(self):
        sent = []
        with mock.patch.object(bot, "ADMIN_ID",
                               ADMIN), \
                mock.patch.object(
                    bot, "send",
                    lambda cid, t, reply_markup=None:
                    sent.append((cid, t))):
            self.assertTrue(
                bot._black_gate(OWNER_CHAT, ADMIN))
            self.assertEqual(sent, [])
            self.assertFalse(
                bot._black_gate(OTHER_CHAT, OTHER))
            self.assertEqual(len(sent), 1)
            self.assertIn("لمالك البوت فقط",
                          sent[0][1])

    def test_id_hash_keys_on_masked(self):
        h = bot._black_id_hash("Re…@Gmail.com")
        self.assertEqual(
            h, bot._black_id_hash("re…@gmail.com"))
        self.assertEqual(len(h), 16)
        self.assertNotEqual(
            h, bot._black_id_hash("ot…@gmail.com"))


class TestViewMerge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f1 = facts_one()
        cls.f2 = facts_two()

    def test_single_view_exact(self):
        v = bot.black_view([self.f1])
        self.assertEqual(v["n_archives"], 1)
        self.assertEqual(v["counts"]["files"], 6)
        self.assertEqual(v["counts"]["emails"], 2)
        self.assertEqual(v["counts"]["phones"], 1)
        self.assertEqual(v["counts"]["handles"], 1)
        self.assertEqual(v["counts"]["messages"], 5)
        self.assertEqual(v["sessions_total"], 2)
        self.assertEqual(
            v["cred"],
            {"password": 1, "api_key": 1,
             "token": 0})
        self.assertEqual(v["hub"],
                         "re…@gmail.com")
        self.assertEqual(v["span"],
                         ["2021-05-01", "2024-06-01"])
        emails = {e["m"]: e
                  for e in v["ids"]["email"]}
        self.assertEqual(
            emails["re…@gmail.com"]["n"], 3)
        self.assertEqual(
            emails["re…@gmail.com"]["in"], 1)
        self.assertEqual(v["recovery_emails"],
                         ["re…@gmail.com"])
        self.assertEqual(v["devices"],
                         ["Android Telegram",
                          "Windows Desktop"])
        self.assertEqual(v["places"],
                         ["Aden", "Sanaa"])
        self.assertEqual(
            v["breaches"]["re…@gmail.com"]
            ["state"], "breached")

    def test_merge_two_archives_exact(self):
        v = bot.black_view([self.f1, self.f2])
        self.assertEqual(v["n_archives"], 2)
        self.assertEqual(v["counts"]["files"], 7)
        self.assertEqual(v["counts"]["emails"], 3)
        self.assertEqual(v["counts"]["handles"], 2)
        self.assertEqual(v["counts"]["messages"], 5)
        self.assertEqual(v["cred"]["password"], 2)
        self.assertEqual(v["cred"]["api_key"], 1)
        self.assertEqual(v["hub"],
                         "re…@gmail.com")
        emails = {e["m"]: e
                  for e in v["ids"]["email"]}
        self.assertEqual(
            emails["al…@example.net"]["n"], 1)
        handles = {e["m"] for e in
                   v["ids"]["handle"]}
        self.assertEqual(
            handles, {"@redowner", "@otherhandle"})

    def test_merge_same_archive_twice(self):
        v = bot.black_view([self.f1, self.f1])
        self.assertEqual(v["counts"]["files"], 12)
        emails = {e["m"]: e
                  for e in v["ids"]["email"]}
        self.assertEqual(
            emails["re…@gmail.com"]["n"], 6)
        self.assertEqual(
            emails["re…@gmail.com"]["in"], 2)

    def test_view_carries_no_raw_values(self):
        blob = json.dumps(
            bot.black_view([self.f1, self.f2]),
            ensure_ascii=False)
        for raw in (OWNER_EMAIL, "second@example",
                    "alt@example", "777 123",
                    SECRET_PW, SECRET_KEY,
                    "second-synth-value",
                    "185.22"):
            self.assertNotIn(raw, blob)

    def test_merge_card(self):
        card = bot.black_merge_card(
            bot.black_view([self.f1, self.f2]))
        self.assertIn("دمج الأرواح", card)
        self.assertIn("re…@gmail.com", card)
        self.assertNotIn(OWNER_EMAIL, card)
        self.assertNotIn(SECRET_PW, card)


class TestSnapshotDiff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snap1 = bot.black_snapshot(
            bot.black_view([facts_one()]),
            taken_ts=1000.0)
        cls.snap2 = bot.black_snapshot(
            bot.black_view([facts_one(),
                            facts_two()]),
            taken_ts=2000.0)

    def test_snapshot_shape_no_raw(self):
        blob = json.dumps(self.snap2,
                          ensure_ascii=False)
        for raw in (OWNER_EMAIL, SECRET_PW,
                    SECRET_KEY, "alt@example"):
            self.assertNotIn(raw, blob)
        entry = self.snap1["ids"]["email"][
            bot._black_id_hash("re…@gmail.com")]
        self.assertEqual(
            entry, {"m": "re…@gmail.com", "n": 3})

    def test_diff_exact(self):
        d = bot.black_diff_snapshots(
            self.snap1, self.snap2)
        self.assertFalse(d["unchanged"])
        self.assertEqual(
            d["new_ids"]["email"],
            ["al…@example.net"])
        self.assertEqual(
            d["new_ids"]["handle"],
            ["@otherhandle"])
        self.assertEqual(d["gone_ids"]["email"],
                         [])
        self.assertIn(("الملفات", 6, 7),
                      d["count_deltas"])
        self.assertIn(("عناوين البريد الفريدة",
                       2, 3), d["count_deltas"])
        self.assertIn(
            ("أسطر «كلمة مرور» بصيغة مفتاح:قيمة",
             1, 2), d["cred_deltas"])
        self.assertFalse(d["span_changed"])

    def test_diff_unchanged_is_silence(self):
        d = bot.black_diff_snapshots(
            self.snap1, self.snap1)
        self.assertTrue(d["unchanged"])
        card = bot.black_diff_card(
            d, self.snap1, self.snap1)
        self.assertIn("لا فروق", card)

    def test_diff_card_lines(self):
        d = bot.black_diff_snapshots(
            self.snap1, self.snap2)
        card = bot.black_diff_card(
            d, self.snap1, self.snap2)
        self.assertIn("al…@example.net", card)
        self.assertIn("@otherhandle", card)
        self.assertIn("غائب عن الأرشيف الجديد",
                      card)
        self.assertNotIn(OWNER_EMAIL, card)


class TestCardsFromView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view = bot.black_view([facts_one()])

    def test_box_card_aimed_by_hub(self):
        card = bot.black_box_card(self.view)
        self.assertIn("الصندوق الأسود", card)
        self.assertIn("re…@gmail.com", card)
        self.assertIn("Gmail", card)
        self.assertNotIn(OWNER_EMAIL, card)

    def test_box_card_generic_without_view(self):
        card = bot.black_box_card(None)
        self.assertIn("القائمة العامة", card)

    def test_purge_card_inventory(self):
        card = bot.black_purge_card(self.view)
        self.assertIn("تطهير المفاتيح", card)
        self.assertIn("لا يدير مفتاحاً", card)
        self.assertNotIn(SECRET_PW, card)
        self.assertNotIn(SECRET_KEY, card)

    def test_emergency_card(self):
        card = bot.black_emergency_card(self.view)
        self.assertIn("الطوارئ", card)
        self.assertIn("re…@gmail.com", card)
        self.assertNotIn(OWNER_EMAIL, card)


class TestTraps(unittest.TestCase):
    def setUp(self):
        wipe_black_rows(ADMIN)
        self.addCleanup(wipe_black_rows, ADMIN)

    def test_email_trap_stores_masked_only(self):
        res = bot.black_trap_add_email(
            ADMIN, "github", TRAP_EMAIL,
            fetch=xon_stub, now=1000.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["masked"],
                         TRAP_MASKED)
        self.assertEqual(res["state"], "breached")
        self.assertEqual(res["count"], 1)
        rows = bot.black_traps_for(ADMIN)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["kind"], "email")
        self.assertEqual(row["masked"],
                         TRAP_MASKED)
        self.assertEqual(
            row["idhash"],
            bot._black_id_hash(TRAP_MASKED))
        with bot.db() as c:
            tables = [r[0] for r in c.execute(
                "SELECT name FROM sqlite_master"
                " WHERE type='table'")]
            blob = ""
            for t in tables:
                for r in c.execute(
                        f"SELECT * FROM {t}"):
                    blob += json.dumps(
                        [str(x) for x in r],
                        ensure_ascii=False)
        self.assertNotIn(TRAP_EMAIL, blob)
        self.assertNotIn("trap+gh", blob)

    def test_email_trap_rejects_bad_input(self):
        res = bot.black_trap_add_email(
            ADMIN, "github", "not-an-email",
            fetch=xon_stub)
        self.assertFalse(res["ok"])
        res = bot.black_trap_add_email(
            ADMIN, "", TRAP_EMAIL, fetch=xon_stub)
        self.assertFalse(res["ok"])
        self.assertEqual(bot.black_traps_for(ADMIN),
                         [])

    def test_handle_trap_baseline_and_trip(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("not_found")):
            res = bot.black_trap_add_handle(
                ADMIN, "github", "qz9harbor77",
                now=1000.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["state"], "not_found")
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("not_found")):
            card = bot.black_trap_check(
                ADMIN, now=2000.0)
        self.assertIn("هادئة", card)
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("found")):
            card = bot.black_trap_check(
                ADMIN, now=3000.0)
        self.assertIn("انطلقت مصائد", card)
        self.assertIn("@qz9harbor77", card)
        rows = bot.black_traps_for(ADMIN)
        self.assertEqual(rows[0]["state"], "found")

    def test_handle_trap_rejects_unknown_platform(self):
        res = bot.black_trap_add_handle(
            ADMIN, "linkedin", "qz9harbor77")
        self.assertFalse(res["ok"])

    def test_trap_delete_by_index(self):
        bot.black_trap_add_email(
            ADMIN, "github", TRAP_EMAIL,
            fetch=xon_stub, now=1000.0)
        row = bot.black_trap_delete(ADMIN, 1)
        self.assertEqual(row["masked"],
                         TRAP_MASKED)
        self.assertEqual(bot.black_traps_for(ADMIN),
                         [])
        self.assertIsNone(
            bot.black_trap_delete(ADMIN, 5))

    def test_traps_card_marks_surfaced_alias(self):
        bot.black_trap_add_email(
            ADMIN, "github", TRAP_EMAIL,
            fetch=xon_stub, now=1000.0)
        plain = bot.black_traps_card(ADMIN)
        self.assertIn(TRAP_MASKED, plain)
        self.assertNotIn("في التداول", plain)
        fake_view = {"ids": {"email": [
            {"m": TRAP_MASKED, "n": 2, "in": 1}],
            "phone": [], "handle": []},
            "counts": {}, "cred": {},
            "sessions_total": 0,
            "span": [None, None],
            "sources": [], "platforms": [],
            "breaches": {}}
        marked = bot.black_traps_card(
            ADMIN, view=fake_view)
        self.assertIn("في التداول", marked)
        self.assertNotIn(TRAP_EMAIL, marked)


class TestUndying(unittest.TestCase):
    def setUp(self):
        wipe_black_rows(ADMIN)
        self.addCleanup(wipe_black_rows, ADMIN)

    def test_still_alive_vs_really_gone(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("found")):
            res = bot.black_deleted_add(
                ADMIN, "github", "oldname77",
                now=1000.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["state"], "found")
        card = bot.black_undying_card(ADMIN)
        self.assertIn("ما زال حياً", card)
        self.assertIn("@oldname77", card)
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("not_found")):
            rows = bot.black_undying_check(
                ADMIN, now=2000.0)
        self.assertEqual(rows[0]["last_state"],
                         "not_found")
        card = bot.black_undying_card(ADMIN)
        self.assertIn("مات فعلاً", card)

    def test_unknown_never_dressed_as_verdict(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("unknown")):
            bot.black_deleted_add(
                ADMIN, "github", "oldname77",
                now=1000.0)
            rows = bot.black_undying_check(
                ADMIN, now=2000.0)
        self.assertEqual(rows[0]["last_state"],
                         "unknown")
        card = bot.black_undying_card(ADMIN)
        self.assertIn("لا حكم", card)

    def test_deleted_delete_by_index(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("not_found")):
            bot.black_deleted_add(
                ADMIN, "github", "oldname77",
                now=1000.0)
        row = bot.black_deleted_delete(ADMIN, 1)
        self.assertEqual(row["handle"],
                         "oldname77")
        self.assertEqual(
            bot.black_deleted_for(ADMIN), [])


class TestReaudit(unittest.TestCase):
    def setUp(self):
        wipe_black_rows(ADMIN)
        self.addCleanup(wipe_black_rows, ADMIN)

    def test_baseline_roundtrip(self):
        view = bot.black_view([facts_one()])
        snap = bot.black_reaudit_set_baseline(
            ADMIN, view, now=1000.0)
        self.assertEqual(snap["counts"]["files"],
                         6)
        back = bot.black_reaudit_baseline_snap(
            ADMIN)
        self.assertEqual(back["counts"]["files"],
                         6)
        self.assertEqual(
            back["ids"]["email"][
                bot._black_id_hash("re…@gmail.com")]
            ["n"], 3)
        blob = json.dumps(back, ensure_ascii=False)
        self.assertNotIn(OWNER_EMAIL, blob)
        self.assertNotIn(SECRET_PW, blob)
        card = bot.black_reaudit_card(
            ADMIN, now=1000.0)
        self.assertIn("خطّ الأساس", card)

    def test_due_math_and_single_reminder(self):
        view = bot.black_view([facts_one()])
        bot.black_reaudit_set_baseline(
            ADMIN, view, now=1000.0)
        row = bot._black_reaudit_row(ADMIN)
        row["enabled"] = 1
        row["period_days"] = 7
        bot._black_reaudit_save(ADMIN, row)
        week = 7 * 86400
        self.assertEqual(
            bot.black_reaudit_due(now=1000.0
                                  + week - 10), [])
        self.assertEqual(
            bot.black_reaudit_due(now=1000.0
                                  + week + 10),
            [ADMIN])
        notes = []
        res = bot.black_run_due(
            now=1000.0 + week + 10,
            notify=lambda uid, t: notes.append(
                (uid, t)))
        self.assertEqual(res["reminded"], [ADMIN])
        self.assertEqual(len(notes), 1)
        res2 = bot.black_run_due(
            now=1000.0 + week + 20,
            notify=lambda uid, t: notes.append(
                (uid, t)))
        self.assertEqual(res2["reminded"], [])
        self.assertEqual(len(notes), 1)

    def test_lazy_trap_trip_notifies(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("not_found")):
            bot.black_trap_add_handle(
                ADMIN, "github", "qz9harbor77",
                now=1000.0)
        notes = []
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("found")):
            res = bot.black_run_due(
                now=1000.0 + 25 * 3600,
                notify=lambda uid, t: notes.append(
                    (uid, t)))
        self.assertEqual(res["traps_checked"], 1)
        self.assertEqual(
            res["tripped"],
            [(ADMIN, "@qz9harbor77")])
        self.assertEqual(len(notes), 1)
        self.assertIn("انطلقت مصيدة", notes[0][1])


class TestBlackBookPdf(unittest.TestCase):
    def setUp(self):
        wipe_black_rows(ADMIN)
        self.addCleanup(wipe_black_rows, ADMIN)

    def test_pdf_valid(self):
        view = bot.black_view([facts_one()])
        snap = bot.black_reaudit_set_baseline(
            ADMIN, view, now=1000.0)
        data = bot._black_pdf_render(
            ADMIN, view, snap, [], [],
            bot.black_reaudit_get(ADMIN))
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data), 2000)
        self.assertNotIn(
            OWNER_EMAIL.encode(), data)


class HandlerBase(unittest.TestCase):
    def setUp(self):
        bot.STATE.clear()
        wipe_black_rows(ADMIN)
        wipe_black_rows(OTHER)
        self.sent = []
        self.docs = []
        patchers = [
            mock.patch.object(bot, "ADMIN_ID",
                              ADMIN),
            mock.patch.object(bot, "send",
                              self._send),
            mock.patch.object(bot, "send_long",
                              self._send),
            mock.patch.object(bot, "tg",
                              lambda *a, **k:
                              {"ok": True}),
            mock.patch.object(
                bot, "send_document",
                lambda chat_id, filename, data,
                caption=None: self.docs.append(
                    (chat_id, filename, data,
                     caption))),
            mock.patch.object(bot, "_social_fetch",
                              xon_stub),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(bot.STATE.clear)
        self.addCleanup(wipe_black_rows, ADMIN)
        self.addCleanup(wipe_black_rows, OTHER)

    def _send(self, chat_id, text,
              reply_markup=None):
        self.sent.append((chat_id, text))

    def msg(self, user_id, text=None, doc=None):
        m = {"chat": {"id": user_id},
             "from": {"id": user_id}}
        if text is not None:
            m["text"] = text
        if doc is not None:
            m["document"] = doc
        return m

    def texts(self):
        return [t for _c, t in self.sent]


class TestGateHandlers(HandlerBase):
    COMMANDS = ["/blackghost", "/blackmerge",
                "/blackmergedone", "/blackbox",
                "/blacktraps", "/blacktrapadd",
                "/blacktrapcheck", "/blacktrapdel 1",
                "/blackpurge", "/blackundying",
                "/blackundyingadd",
                "/blackundyingcheck",
                "/blackundyingdel 1", "/blackbook",
                "/blackemergency", "/blackreaudit",
                "/blackreauditbase",
                "/blackreauditset 30",
                "/blackreauditcheck",
                "/blackreauditoff"]

    def test_non_owner_refused_everywhere(self):
        for cmd in self.COMMANDS:
            self.sent.clear()
            bot.STATE.clear()
            bot.handle_message(
                self.msg(OTHER, text=cmd))
            joined = "\n".join(self.texts())
            self.assertIn("لمالك البوت فقط",
                          joined, cmd)
            self.assertNotIn(OTHER_CHAT, bot.STATE,
                             cmd)
        self.assertEqual(bot.black_traps_for(OTHER),
                         [])
        self.assertEqual(
            bot.black_deleted_for(OTHER), [])
        self.assertIsNone(
            bot.black_reaudit_get(OTHER))

    def test_non_owner_callback_refused(self):
        cb = {"id": "1",
              "data": "blackghost_family",
              "from": {"id": OTHER},
              "message": {"chat": {"id": OTHER}}}
        bot.handle_callback(cb)
        self.assertIn("لمالك البوت فقط",
                      "\n".join(self.texts()))
        self.assertNotIn(OTHER_CHAT, bot.STATE)

    def test_forged_states_never_download(self):
        for step in ("blackmerge_await_archive",
                     "blackreaudit_await_archive"):
            self.sent.clear()
            bot.STATE[OTHER_CHAT] = {"step": step}
            dl = mock.Mock(
                side_effect=AssertionError(
                    "called"))
            with mock.patch.object(
                    bot, "download_app_bytes", dl):
                bot.handle_message(self.msg(
                    OTHER,
                    doc={"file_id": "F1",
                         "file_name": "export.zip",
                         "file_size": 10}))
            self.assertEqual(dl.call_count, 0,
                             step)
            self.assertIn("لمالك البوت فقط",
                          "\n".join(self.texts()),
                          step)
            self.assertNotIn(OTHER_CHAT,
                             bot.STATE, step)

    def test_forged_text_steps_refused(self):
        for step in ("blacktrap_await_input",
                     "blackundying_await_input"):
            self.sent.clear()
            bot.STATE[OTHER_CHAT] = {"step": step}
            bot.handle_message(self.msg(
                OTHER, text="github | x@y.zz"))
            self.assertIn("لمالك البوت فقط",
                          "\n".join(self.texts()),
                          step)
            self.assertNotIn(OTHER_CHAT,
                             bot.STATE, step)
        self.assertEqual(bot.black_traps_for(OTHER),
                         [])
        self.assertEqual(
            bot.black_deleted_for(OTHER), [])


class TestOwnerFlow(HandlerBase):
    def setUp(self):
        super().setUp()
        self.mkstemp_paths = []
        real_mkstemp = tempfile.mkstemp

        def tracking_mkstemp(*a, **k):
            fd, path = real_mkstemp(*a, **k)
            self.mkstemp_paths.append(path)
            return fd, path
        p = mock.patch("tempfile.mkstemp",
                       tracking_mkstemp)
        p.start()
        self.addCleanup(p.stop)

    def _upload(self, data, name="export.zip"):
        with mock.patch.object(
                bot, "download_app_bytes",
                return_value=data):
            bot.handle_message(self.msg(
                ADMIN,
                doc={"file_id": "F1",
                     "file_name": name,
                     "file_size": len(data)}))

    def test_home_and_callback(self):
        bot.handle_message(
            self.msg(ADMIN, text="/blackghost"))
        joined = "\n".join(self.texts())
        self.assertIn("الشبح الأسود", joined)
        self.assertIn("/blackmerge", joined)
        cb = {"id": "2",
              "data": "blackghost_family",
              "from": {"id": ADMIN},
              "message": {"chat": {"id": ADMIN}}}
        bot.handle_callback(cb)
        self.assertIn("/blackbook",
                      "\n".join(self.texts()))

    def test_merge_flow_two_archives(self):
        bot.handle_message(
            self.msg(ADMIN, text="/blackmerge"))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "blackmerge_await_archive")
        self._upload(fixture_zip_bytes())
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "blackmerge_await_archive")
        self._upload(SECOND_TXT.encode(),
                     name="notes2.txt")
        joined = "\n".join(self.texts())
        self.assertIn("دمج الأرواح", joined)
        self.assertIn("al…@example.net", joined)
        self.assertNotIn("alt@example", joined)
        for path in self.mkstemp_paths:
            self.assertFalse(
                os.path.exists(path), path)
        bot.handle_message(
            self.msg(ADMIN,
                     text="/blackmergedone"))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "blackghost_merged")

    def test_view_tools_need_session(self):
        bot.handle_message(
            self.msg(ADMIN, text="/blackpurge"))
        self.assertIn("لا وقائع عمل بعد",
                      "\n".join(self.texts()))
        bot.handle_message(
            self.msg(ADMIN, text="/blackbox"))
        self.assertIn("القائمة العامة",
                      "\n".join(self.texts()))

    def test_trap_add_flow_via_text_step(self):
        bot.handle_message(
            self.msg(ADMIN, text="/blacktrapadd"))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "blacktrap_await_input")
        bot.handle_message(self.msg(
            ADMIN,
            text="github | " + TRAP_EMAIL))
        self.assertNotIn(OWNER_CHAT, bot.STATE)
        rows = bot.black_traps_for(ADMIN)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["masked"],
                         TRAP_MASKED)
        joined = "\n".join(self.texts())
        self.assertIn("سُجّلت مصيدة بريد", joined)
        self.assertNotIn(TRAP_EMAIL, joined)

    def test_undying_add_flow_via_text_step(self):
        with mock.patch.object(
                bot, "social_identity",
                identity_stub("found")):
            bot.handle_message(self.msg(
                ADMIN, text="/blackundyingadd"))
            bot.handle_message(self.msg(
                ADMIN, text="github oldname77"))
        rows = bot.black_deleted_for(ADMIN)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["last_state"],
                         "found")
        self.assertIn("ما زال حياً",
                      "\n".join(self.texts()))

    def test_reaudit_full_flow(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redarchive"))
        self._upload(fixture_zip_bytes())
        bot.handle_message(
            self.msg(ADMIN,
                     text="/blackreauditbase"))
        self.assertIn("حُفظ خطّ أساس",
                      "\n".join(self.texts()))
        bot.handle_message(
            self.msg(ADMIN,
                     text="/blackreauditset 30"))
        self.assertIn("فُعّل تذكير",
                      "\n".join(self.texts()))
        bot.handle_message(
            self.msg(ADMIN,
                     text="/blackreauditcheck"))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "blackreaudit_await_archive")
        self.sent.clear()
        self._upload(SECOND_TXT.encode(),
                     name="notes2.txt")
        joined = "\n".join(self.texts())
        self.assertIn("فروق إعادة التدقيق",
                      joined)
        self.assertIn("al…@example.net", joined)
        self.assertNotIn("alt@example", joined)
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "redghost_session")
        for path in self.mkstemp_paths:
            self.assertFalse(
                os.path.exists(path), path)
        bot.handle_message(
            self.msg(ADMIN,
                     text="/blackreauditoff"))
        self.assertIn("أُوقف تذكير",
                      "\n".join(self.texts()))
        row = bot.black_reaudit_get(ADMIN)
        self.assertEqual(row["enabled"], 0)

    def test_black_book_flow(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redarchive"))
        self._upload(fixture_zip_bytes())
        bot.handle_message(
            self.msg(ADMIN, text="/blackbook"))
        self.assertEqual(len(self.docs), 1)
        _chat, fname, data, _cap = self.docs[0]
        self.assertEqual(fname, "black-book.pdf")
        self.assertTrue(data.startswith(b"%PDF"))


class TestWiring(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")

    def test_catalog_item(self):
        self.assertIn("(103)", bot.CATALOG_NOTE)
        self.assertIn("الشبح الأسود",
                      bot.CATALOG_NOTE)
        self.assertNotIn("(104)", bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        blob = json.dumps(bot.MAIN_KB,
                          ensure_ascii=False,
                          default=str)
        self.assertIn("🖤 الشبح الأسود", blob)
        self.assertIn("blackghost_family", blob)

    def test_black_tables_exist(self):
        with bot.db() as c:
            names = {r[0] for r in c.execute(
                "SELECT name FROM sqlite_master"
                " WHERE type='table'")}
        for t in ("black_reaudit", "black_traps",
                  "black_deleted"):
            self.assertIn(t, names)

    def test_new_region_never_asks_secrets(self):
        src = open(os.path.join(
            os.path.dirname(__file__), "..",
            "bot.py"), encoding="utf-8").read()
        start = src.index(
            "الشبح الأسود» (bot v12.102)")
        end = src.index("v12.60", start)
        region = src[start:end]
        for bad in ("أرسل كلمة المرور",
                    "أدخل كلمة المرور",
                    "شارك كلمة المرور",
                    "رمز الجلسة",
                    "كود التحقق",
                    "رمز التحقق",
                    "كلمة مرور حسابك"):
            self.assertNotIn(bad, region)


if __name__ == "__main__":
    unittest.main()
