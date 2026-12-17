# -*- coding: utf-8 -*-
"""Tests for bot v12.112 — «🌐 مرصد الحساب العام» /observatory.

Separate 60-of-60 section beside the castles (50+50) and the
investigator (10): menu button + command, kill switch, one
link/@name -> summary + sixty sequential cards + generated
files, a link accepted in any observatory state, an enrichment
file always accepted and merged, masked summary storage for the
previous-scan comparison. No network: collect/send are faked.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)
os.environ.pop("OBSERVATORY_ENABLED", None)

import bot  # noqa: E402
import observatory as obs  # noqa: E402
from test_observatory import _deps, RICH_PUBLIC  # noqa: E402

CHAT = 777109
USER = 555309
ROOT = os.path.join(os.path.dirname(__file__), "..")


def _fake_snapshot():
    return obs.collect(
        {"platform": "bluesky", "username": "bsky.app",
         "url": "https://bsky.app/profile/bsky.app"},
        _deps(RICH_PUBLIC))


class ObservatoryWiring(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.docs = []
        bot._OBS_SESSIONS.clear()
        bot._OBS_CACHE.clear()
        bot._OBS_PENDING_FILE.clear()
        bot.STATE.pop(CHAT, None)

    def _capture(self):
        def send(chat_id, text, reply_markup=None):
            self.sent.append(text)
        def send_long(chat_id, text, reply_markup=None):
            self.sent.append(text)
        def send_document(chat_id, filename, data, caption=None):
            self.docs.append((filename, data))
        return (mock.patch.object(bot, "send", send),
                mock.patch.object(bot, "send_long", send_long),
                mock.patch.object(bot, "send_document",
                                  send_document))

    def test_version_catalog_menu_docker(self):
        self.assertEqual(bot.BOT_VERSION, "v12.112")
        self.assertIn("(108) مرصد الحساب العام", bot.CATALOG_NOTE)
        self.assertIn("60 من 60", bot.CATALOG_NOTE)
        self.assertIn("OBSERVATORY_ENABLED", bot.CATALOG_NOTE)
        flat = [b["callback_data"]
                for row in bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn("observatory_card", flat)
        docker = open(os.path.join(ROOT, "Dockerfile"),
                      encoding="utf-8").read()
        self.assertIn("observatory.py", docker)
        tables = [s for s in bot._PG_DDL
                  if s.strip().startswith("CREATE TABLE")]
        self.assertTrue(any("observatory_summaries" in s
                            for s in tables))

    def test_home_announces_sixty_of_sixty(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            bot.observatory_home(CHAT, USER)
        finally:
            for patch in patches:
                patch.stop()
        home = "\n".join(self.sent)
        self.assertIn("60 من 60", home)
        self.assertIn("القلعتين (50+50)", home)
        self.assertIn("محقق المخالفات (10)", home)

    def test_kill_switch(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            with mock.patch.dict(os.environ,
                                 {"OBSERVATORY_ENABLED": "0"}):
                bot.observatory_home(CHAT, USER)
                ok = bot.observatory_run(
                    CHAT, USER, "https://bsky.app/profile/bsky.app")
        finally:
            for patch in patches:
                patch.stop()
        self.assertFalse(ok)
        self.assertIn("OBSERVATORY_ENABLED=0", "\n".join(self.sent))

    def test_one_link_sixty_cards_and_files(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            with mock.patch.object(
                    bot._obs, "collect",
                    return_value=_fake_snapshot()):
                ok = bot.observatory_run(
                    CHAT, USER,
                    "https://bsky.app/profile/bsky.app")
        finally:
            for patch in patches:
                patch.stop()
        self.assertTrue(ok)
        cards = [t for t in self.sent if "/60 ·" in t]
        self.assertEqual(len(cards), 60)
        for i, card in enumerate(cards, 1):
            self.assertIn(f"{i}/60", card)
            self.assertIn("📏 مقاس", card, i)
        self.assertTrue(any("ملخص تنفيذي" in t
                            for t in self.sent))
        self.assertEqual(len(self.docs), 3)
        self.assertTrue(self.docs[0][1].startswith(b"%PDF"))
        # masked summary stored for tool 60
        previous = bot._obs_previous(USER, "bluesky", "bsky.app")
        self.assertIsNotNone(previous)
        self.assertIn("followers", previous)

    def test_link_accepted_in_any_observatory_state(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            bot.STATE[CHAT] = {"step": "obs_await_link",
                               "tool": 3}
            with mock.patch.object(
                    bot._obs, "collect",
                    return_value=_fake_snapshot()):
                bot.handle_message({
                    "chat": {"id": CHAT},
                    "from": {"id": USER},
                    "text": "https://bsky.app/profile/bsky.app"})
        finally:
            for patch in patches:
                patch.stop()
        self.assertTrue(any("3/60" in t for t in self.sent))

    def test_bare_name_resolved_by_measurement(self):
        def identity(parsed):
            return {"state": "found"
                    if parsed["platform"] == "tiktok"
                    else "unknown", "name": "", "texts": [],
                    "profile": {}}
        with mock.patch.object(bot, "social_identity", identity):
            target = bot._obs_resolve_bare("haris")
        self.assertEqual(target["platform"], "tiktok")
        self.assertIn("قيس على 6 منصات", target["resolution"])

    def test_enrichment_file_always_accepted_and_merged(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            bot._OBS_SESSIONS[USER] = {
                "target": {"platform": "bluesky",
                           "username": "bsky.app",
                           "url": "https://bsky.app/profile/bsky.app"},
                "snapshot": _fake_snapshot(), "ts": 0}
            msg = {"chat": {"id": CHAT}, "from": {"id": USER},
                   "document": {"file_id": "f1",
                                "file_name": "caps.txt",
                                "file_size": 50}}
            with mock.patch.object(
                    bot, "download_app_bytes",
                    return_value="كابشن إثراء تجريبي طويل\n"
                                 .encode("utf-8")), \
                    mock.patch.object(
                        bot._obs, "collect",
                        return_value=_fake_snapshot()):
                bot.STATE[CHAT] = {"step": "obs_await_link"}
                bot.handle_message(msg)
        finally:
            for patch in patches:
                patch.stop()
        joined = "\n".join(self.sent)
        self.assertIn("قُبل ملف الإثراء", joined)
        self.assertIn("ملف إثراء مدمج", joined)

    def test_command_routing(self):
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            bot.handle_message({"chat": {"id": CHAT},
                                "from": {"id": USER},
                                "text": "/observatory"})
        finally:
            for patch in patches:
                patch.stop()
        self.assertIn("60 من 60", "\n".join(self.sent))


if __name__ == "__main__":
    unittest.main()
