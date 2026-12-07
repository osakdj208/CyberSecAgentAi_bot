"""Tests for bot v12.50 — «عين شودان» (/shodan).

The unconfigured setup card (the production state
today: no SHODAN_API_KEY in the environment), the
configured rendering over a recorded Shodan host
payload (organization, services with product/
version banners, Shodan's own vulns labelled as
Shodan's), the honest error kinds (401 key
rejected, 429 plan limit, 404 no-information as an
honest zero, transport failure), domain resolution
honesty, and key hygiene: the sentinel key reaches
the transport as a separate argument and never
appears in any card.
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

CHAT = 777050
KEY = "SENTINELKEY1250"

HOST_PAYLOAD = {
    "ip_str": "203.0.113.10",
    "org": "Example ISP",
    "isp": "Example ISP",
    "os": None,
    "location": {"city": "Amsterdam",
                 "country_name": "Netherlands"},
    "hostnames": ["web.example.com"],
    "domains": ["example.com"],
    "last_update": "2026-11-28T10:11:12.000000",
    "ports": [22, 80, 443],
    "data": [
        {"port": 443, "transport": "tcp",
         "product": "nginx", "version": "1.18.0",
         "module": "https"},
        {"port": 80, "transport": "tcp",
         "product": "nginx", "version": "1.18.0",
         "module": "http"},
        {"port": 22, "transport": "tcp",
         "product": "OpenSSH", "version": "8.9p1",
         "module": "ssh"},
    ],
    "vulns": ["CVE-2021-23017", "CVE-2023-44487"],
}


def fetch_fixture(routes, record=None):
    """routes: {ip: (status, obj)}; default 404."""
    def fetch(path, key):
        if record is not None:
            record.append((path, key))
        ip = path.rsplit("/", 1)[-1]
        return routes.get(ip, (404, {"error": "No info"}))
    return fetch


def doh_fixture(mapping):
    """mapping: {host: [ips]}; anything else NXDOMAIN;
    the host 'dead.example' fails the lookup itself."""
    def doh(name, rtype):
        if name == "dead.example":
            return None
        ips = mapping.get(name, [])
        return {"status": 0 if ips else 3,
                "answers": list(ips)}
    return doh


class UnconfiguredTest(unittest.TestCase):
    def test_setup_card_when_env_absent(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SHODAN_API_KEY", None)
            card = bot.shodan_card_lookup("example.com")
        self.assertIn("غير مهيّأة بعد", card)
        self.assertIn("SHODAN_API_KEY", card)
        self.assertIn("shodan.io", card)
        self.assertIn("Render", card)
        self.assertIn("لا يُرسل في هذه المحادثة", card)

    def test_collect_marks_unconfigured(self):
        res = bot.shodan_eye_collect(
            "example.com", key="")
        self.assertFalse(res["ok"])
        self.assertTrue(res["unconfigured"])

    def test_env_key_is_used_when_present(self):
        record = []
        with mock.patch.dict(
                os.environ, {"SHODAN_API_KEY": KEY}):
            card = bot.shodan_card_lookup(
                "203.0.113.10",
                fetch=fetch_fixture(
                    {"203.0.113.10": (200, HOST_PAYLOAD)},
                    record))
        self.assertIn("Example ISP", card)
        self.assertEqual(record[0][1], KEY)


class ConfiguredRenderTest(unittest.TestCase):
    def card(self, target="203.0.113.10", routes=None,
             doh=None):
        return bot.shodan_card_lookup(
            target,
            fetch=fetch_fixture(
                routes or {"203.0.113.10":
                           (200, HOST_PAYLOAD)}),
            doh=doh, key=KEY)

    def test_full_card_from_recorded_payload(self):
        card = self.card()
        self.assertIn("👁️ عين شودان — 203.0.113.10",
                      card)
        self.assertIn("المنظمة: Example ISP", card)
        self.assertIn("الموقع: Amsterdam, Netherlands",
                      card)
        self.assertIn("أسماء مرتبطة: web.example.com",
                      card)
        self.assertIn("آخر تحديث لدى شودان: "
                      "2026-11-28", card)
        self.assertIn("22/tcp — OpenSSH 8.9p1", card)
        self.assertIn("80/tcp — nginx 1.18.0", card)
        self.assertIn("443/tcp — nginx 1.18.0", card)

    def test_services_sorted_by_port(self):
        card = self.card()
        self.assertLess(card.index("22/tcp"),
                        card.index("80/tcp"))
        self.assertLess(card.index("80/tcp"),
                        card.index("443/tcp"))

    def test_vulns_labelled_as_shodans(self):
        card = self.card()
        self.assertIn("ثغرات يربطها شودان بهذا المضيف "
                      "(2) — حسب بيانات شودان", card)
        self.assertIn("CVE-2021-23017", card)
        self.assertIn("CVE-2023-44487", card)
        self.assertIn("/cve", card)

    def test_key_never_in_card(self):
        self.assertNotIn(KEY, self.card())
        self.assertNotIn(
            KEY, bot.shodan_card_lookup(
                "example.com",
                fetch=fetch_fixture({}),
                doh=doh_fixture(
                    {"example.com": ["203.0.113.10"]}),
                key=KEY))

    def test_key_passed_only_to_transport(self):
        record = []
        bot.shodan_eye_collect(
            "203.0.113.10",
            fetch=fetch_fixture(
                {"203.0.113.10": (200, HOST_PAYLOAD)},
                record),
            key=KEY)
        self.assertEqual(record,
                         [("/shodan/host/203.0.113.10",
                           KEY)])


class ErrorKindTest(unittest.TestCase):
    def lookup(self, route):
        return bot.shodan_card_lookup(
            "203.0.113.10",
            fetch=fetch_fixture({"203.0.113.10": route}),
            key=KEY)

    def test_401_key_rejected(self):
        card = self.lookup((401, {"error": "Invalid"}))
        self.assertIn("مفتاح شودان مرفوض (401)", card)
        self.assertIn("SHODAN_API_KEY", card)

    def test_429_plan_limit(self):
        card = self.lookup((429, {"error": "Rate"}))
        self.assertIn("حدّ خطة شودان (429)", card)

    def test_404_is_honest_zero_not_failure(self):
        card = self.lookup((404, {"error": "No info"}))
        self.assertIn("لا بيانات لدى شودان", card)
        self.assertIn("صفر صادق", card)

    def test_transport_failure_declared(self):
        card = self.lookup((None, None))
        self.assertIn("تعذّر الوصول إلى "
                      "api.shodan.io", card)

    def test_unexpected_status_named(self):
        card = self.lookup((500, None))
        self.assertIn("حالة غير متوقعة (500)", card)


class DomainFlowTest(unittest.TestCase):
    def test_domain_resolves_and_renders(self):
        card = bot.shodan_card_lookup(
            "example.com",
            fetch=fetch_fixture(
                {"203.0.113.10": (200, HOST_PAYLOAD)}),
            doh=doh_fixture(
                {"example.com": ["203.0.113.10"]}),
            key=KEY)
        self.assertIn("حُلّ النطاق إلى: 203.0.113.10",
                      card)
        self.assertIn("Example ISP", card)

    def test_resolution_failure_is_honest(self):
        card = bot.shodan_card_lookup(
            "dead.example",
            fetch=fetch_fixture({}),
            doh=doh_fixture({}), key=KEY)
        self.assertIn("تعذّر حلّ النطاق", card)

    def test_no_address_is_honest(self):
        card = bot.shodan_card_lookup(
            "empty.example",
            fetch=fetch_fixture({}),
            doh=doh_fixture({}), key=KEY)
        self.assertIn("لا يُحلّ إلى أي عنوان", card)

    def test_ip_cap_declared(self):
        ips = [f"203.0.113.{n}" for n in (1, 2, 3, 4, 5)]
        res = bot.shodan_eye_collect(
            "many.example",
            fetch=fetch_fixture({}),
            doh=doh_fixture({"many.example": ips}),
            key=KEY)
        self.assertEqual(len(res["results"]), 3)
        self.assertEqual(res["skipped"], 2)
        card = bot.shodan_card_lookup(
            "many.example",
            fetch=fetch_fixture({}),
            doh=doh_fixture({"many.example": ips}),
            key=KEY)
        self.assertIn("لم يُعايَن", card)

    def test_private_ip_never_queried(self):
        record = []
        card = bot.shodan_card_lookup(
            "192.168.1.5",
            fetch=fetch_fixture({}, record), key=KEY)
        self.assertIn("عنوان غير عام", card)
        self.assertEqual(record, [])

    def test_bad_input_rejected(self):
        card = bot.shodan_card_lookup(
            "!!bad!!",
            fetch=fetch_fixture({}), key=KEY)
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
        self.assertIn(("👁️ عين شودان", "shodan_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_and_state_flow(self):
        msg = {"chat": {"id": CHAT}, "from": {"id": CHAT},
               "text": "/shodan"}
        with mock.patch.object(bot, "send"):
            bot.handle_message(msg)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "shodan_await_target")
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(
                    bot, "shodan_card_lookup",
                    return_value="👁️ بطاقة") as lk:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": CHAT},
                 "text": "example.com"})
        self.assertEqual(lk.call_args[0][0],
                         "example.com")
        self.assertEqual(sent, ["👁️ بطاقة"])
        self.assertNotIn(CHAT, bot.STATE)


if __name__ == "__main__":
    unittest.main()
