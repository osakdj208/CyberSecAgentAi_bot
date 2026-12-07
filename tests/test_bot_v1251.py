"""Tests for bot v12.51 — «خدمات الظل» (/shadowservices).

The shared unconfigured setup card (the same text
as the eye's), the configured census over a
recorded Shodan search payload (Shodan's own
total labelled as his, the first-page port
histogram exact, the published watch table firing
on a database and a remote-access service), the
declared plan refusal for credit/plan errors —
never an empty result — the honest zero, the IP
rejection towards /shodan, and key hygiene.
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

import bot  # noqa: E402

CHAT = 777051
KEY = "SENTINELKEY1251"

SEARCH_PAYLOAD = {
    "total": 137,
    "matches": [
        {"ip_str": "203.0.113.10", "port": 443,
         "transport": "tcp", "product": "nginx",
         "version": "1.18.0",
         "timestamp": "2026-11-28T10:11:12.000000",
         "hostnames": ["example.com"]},
        {"ip_str": "203.0.113.10", "port": 80,
         "transport": "tcp", "product": "nginx",
         "version": "1.18.0",
         "timestamp": "2026-11-28T10:11:12.000000",
         "hostnames": ["example.com"]},
        {"ip_str": "203.0.113.11", "port": 443,
         "transport": "tcp", "product": "Apache",
         "version": "2.4.57",
         "timestamp": "2026-11-27T09:00:00.000000",
         "hostnames": ["www.example.com"]},
        {"ip_str": "203.0.113.12", "port": 27017,
         "transport": "tcp", "product": "MongoDB",
         "version": "6.0.5",
         "timestamp": "2026-11-26T08:00:00.000000",
         "hostnames": ["db.example.com"]},
        {"ip_str": "203.0.113.13", "port": 3389,
         "transport": "tcp",
         "product": "Microsoft Terminal Services",
         "version": "",
         "timestamp": "2026-11-25T07:00:00.000000",
         "hostnames": ["rdp.example.com"]},
        {"ip_str": "203.0.113.14", "port": 8080,
         "transport": "tcp", "product": "Jetty",
         "version": "9.4.51",
         "timestamp": "2026-11-24T06:00:00.000000",
         "hostnames": ["admin.example.com"]},
    ],
}


def fetch_route(route, record=None):
    def fetch(path, key):
        if record is not None:
            record.append((path, key))
        return route
    return fetch


class UnconfiguredTest(unittest.TestCase):
    def test_shared_setup_card(self):
        card = bot.shadow_services_card_lookup(
            "example.com", key="")
        self.assertEqual(card, bot.shodan_setup_card())
        self.assertIn("غير مهيّأة بعد", card)
        self.assertIn("SHODAN_API_KEY", card)

    def test_collect_marks_unconfigured(self):
        res = bot.shadow_services_collect(
            "example.com", key="")
        self.assertFalse(res["ok"])
        self.assertTrue(res["unconfigured"])


class CensusTest(unittest.TestCase):
    def card(self, route=(200, SEARCH_PAYLOAD)):
        return bot.shadow_services_card_lookup(
            "example.com", fetch=fetch_route(route),
            key=KEY)

    def test_total_is_shodans_own_number(self):
        card = self.card()
        self.assertIn("إجمالي ما يعرفه شودان عن هذا "
                      "الاسم: 137 نتيجة", card)
        self.assertIn("رقم شودان نفسه", card)
        self.assertIn("أول صفحة فقط: 6 نتيجة", card)

    def test_histogram_exact(self):
        res = bot.shadow_services_collect(
            "example.com",
            fetch=fetch_route((200, SEARCH_PAYLOAD)),
            key=KEY)
        self.assertEqual(res["histogram"],
                         {443: 2, 80: 1, 27017: 1,
                          3389: 1, 8080: 1})
        card = self.card()
        self.assertIn("443 ×2", card)
        self.assertIn("27017 ×1", card)

    def test_watchlist_fires_on_db_and_rdp(self):
        card = self.card()
        self.assertIn("203.0.113.12:27017/tcp — "
                      "MongoDB 6.0.5", card)
        self.assertIn("الفئة: قاعدة بيانات", card)
        self.assertIn("203.0.113.13:3389/tcp — "
                      "Microsoft Terminal Services",
                      card)
        self.assertIn("الفئة: وصول عن بُعد", card)
        self.assertIn("الفئة: واجهة إدارة محتملة",
                      card)
        self.assertIn("آخر مشاهدة 2026-11-26", card)

    def test_watch_composition(self):
        res = bot.shadow_services_collect(
            "example.com",
            fetch=fetch_route((200, SEARCH_PAYLOAD)),
            key=KEY)
        self.assertEqual(
            [(m["ip"], m["port"]) for m in res["watch"]],
            [("203.0.113.13", 3389),
             ("203.0.113.14", 8080),
             ("203.0.113.12", 27017)])

    def test_query_and_key_reach_transport(self):
        record = []
        bot.shadow_services_collect(
            "example.com",
            fetch=fetch_route((200, SEARCH_PAYLOAD),
                              record),
            key=KEY)
        self.assertEqual(len(record), 1)
        path, sent_key = record[0]
        self.assertTrue(path.startswith(
            "/shodan/host/search?query="))
        self.assertIn("hostname%3Aexample.com", path)
        self.assertEqual(sent_key, KEY)

    def test_key_never_in_card(self):
        self.assertNotIn(KEY, self.card())
        self.assertNotIn(KEY, self.card(
            (402, {"error": "Insufficient credits"})))


class PlanAndErrorTest(unittest.TestCase):
    def card(self, route):
        return bot.shadow_services_card_lookup(
            "example.com", fetch=fetch_route(route),
            key=KEY)

    def test_credit_error_body_declares_plan(self):
        card = self.card(
            (401, {"error": "Insufficient query "
                            "credits"}))
        self.assertIn("البحث غير متاح على خطة "
                      "المفتاح الحالية", card)
        self.assertIn("/shodan", card)

    def test_402_declares_plan(self):
        card = self.card(
            (402, {"error": "Payment required"}))
        self.assertIn("البحث غير متاح على خطة "
                      "المفتاح الحالية", card)

    def test_plain_401_is_key_rejected(self):
        card = self.card(
            (401, {"error": "Invalid API key"}))
        self.assertIn("مفتاح شودان مرفوض (401)", card)

    def test_transport_failure_declared(self):
        card = self.card((None, None))
        self.assertIn("تعذّر الوصول إلى "
                      "api.shodan.io", card)

    def test_honest_zero(self):
        card = self.card((200, {"total": 0,
                                "matches": []}))
        self.assertIn("لا يعرف شودان أي خدمة بهذا "
                      "الاسم", card)

    def test_ip_input_points_to_eye(self):
        card = bot.shadow_services_card_lookup(
            "203.0.113.10",
            fetch=fetch_route((200, SEARCH_PAYLOAD)),
            key=KEY)
        self.assertIn("/shodan", card)
        self.assertTrue(card.startswith("❌"))

    def test_bad_domain_rejected(self):
        card = bot.shadow_services_card_lookup(
            "!!bad!!",
            fetch=fetch_route((200, SEARCH_PAYLOAD)),
            key=KEY)
        self.assertTrue(card.startswith("❌"))


class HandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)

    def tearDown(self):
        bot.STATE.pop(CHAT, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_menu_button(self):
        flat = [b for row in bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn(("🕶️ خدمات الظل",
                       "shadowservices_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_and_state_flow(self):
        msg = {"chat": {"id": CHAT}, "from": {"id": CHAT},
               "text": "/shadowservices"}
        with mock.patch.object(bot, "send"):
            bot.handle_message(msg)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "shadowservices_await_domain")
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(
                    bot, "shadow_services_card_lookup",
                    return_value="🕶️ بطاقة") as lk:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": CHAT},
                 "text": "example.com"})
        self.assertEqual(lk.call_args[0][0],
                         "example.com")
        self.assertEqual(sent, ["🕶️ بطاقة"])
        self.assertNotIn(CHAT, bot.STATE)


if __name__ == "__main__":
    unittest.main()
