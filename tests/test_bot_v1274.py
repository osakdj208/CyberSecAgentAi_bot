"""Tests for bot v12.74 — «👁️ عين Censys +
👁️👁️ مطابقة العيون» (stage T6 of the merged
students' queue).

The Censys eye mirrors the v12.50 Shodan eye's
honesty pattern: the unconfigured setup card
(the production state today: no
CENSYS_API_TOKEN in the environment), the
configured rendering over recorded Censys
Platform API v3 host payloads in the
documented shape (result.resource with
services[] carrying port / transport_protocol
/ service_name / software / banner, plus
location and autonomous_system), the honest
error kinds (401 token rejected, 403
forbidden, 429 rate limit, 404 no-data as an
honest zero, transport failure), domain
resolution honesty (all addresses listed, the
ONE lookup on the first), and token hygiene:
the sentinel token reaches the transport as
an argument and never appears in any card.

The eyes triangulation is proven on a
hand-computed fixture: with the published
match key (port, transport), Shodan sees
{22, 80, 443, 8080}, Censys sees
{80, 443, 8443} -> agreed {80, 443},
only-Shodan {22, 8080}, only-Censys {8443};
on 443 the two product labels differ
(«nginx 1.18.0» vs «Apache httpd 2.4.49») so
the card must carry ONE «اختلاف التسمية»
note for 443 and none for 80 (identical
labels). Both-eyes-unconfigured still renders
the CT leg with both declarations; an IP
input declares the CT leg not-applicable.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN",
                      "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

CHAT = 777074
STUDENT = 424242
SKEY = "SENTINELSHODAN1274"
CKEY = "SENTINELCENSYS1274"

CENSYS_PAYLOAD = {
    "result": {
        "resource": {
            "ip": "203.0.113.10",
            "last_updated_at":
                "2026-12-01T08:30:00.000Z",
            "location": {
                "city": "Amsterdam",
                "country": "Netherlands",
                "country_code": "NL"},
            "autonomous_system": {
                "asn": 9009,
                "name": "EXAMPLE-AS",
                "description": "Example ISP"},
            "services": [
                {"port": 443,
                 "transport_protocol": "TCP",
                 "service_name": "HTTPS",
                 "software": [
                     {"product": "nginx",
                      "version": "1.24.0"}],
                 "banner": "HTTP/1.1 200 OK"},
                {"port": 80,
                 "transport_protocol": "TCP",
                 "service_name": "HTTP",
                 "software": [
                     {"product": "nginx",
                      "version": "1.24.0"}]},
                {"port": 53,
                 "transport_protocol": "UDP",
                 "service_name": "DNS"},
            ],
        }
    }
}

EMPTY_SERVICES_PAYLOAD = {
    "result": {
        "resource": {
            "ip": "203.0.113.11",
            "services": [],
        }
    }
}

# Eyes fixture — see the module docstring for
# the hand computation.
SHODAN_EYES_PAYLOAD = {
    "ip_str": "203.0.113.10",
    "org": "Example ISP",
    "location": {"city": "Amsterdam",
                 "country_name": "Netherlands"},
    "ports": [22, 80, 443, 8080],
    "data": [
        {"port": 22, "transport": "tcp",
         "product": "OpenSSH",
         "version": "8.9p1", "module": "ssh"},
        {"port": 80, "transport": "tcp",
         "product": "nginx",
         "version": "1.18.0", "module": "http"},
        {"port": 443, "transport": "tcp",
         "product": "nginx",
         "version": "1.18.0", "module": "https"},
        {"port": 8080, "transport": "tcp",
         "product": "Apache httpd",
         "version": "2.4.49", "module": "http"},
    ],
    "vulns": [],
}

CENSYS_EYES_PAYLOAD = {
    "result": {
        "resource": {
            "ip": "203.0.113.10",
            "services": [
                {"port": 80,
                 "transport_protocol": "TCP",
                 "service_name": "HTTP",
                 "software": [
                     {"product": "nginx",
                      "version": "1.18.0"}]},
                {"port": 443,
                 "transport_protocol": "TCP",
                 "service_name": "HTTPS",
                 "software": [
                     {"product": "Apache httpd",
                      "version": "2.4.49"}]},
                {"port": 8443,
                 "transport_protocol": "TCP",
                 "service_name": "HTTPS",
                 "software": [
                     {"product": "nginx",
                      "version": "1.24.0"}]},
            ],
        }
    }
}

CRTSH_ENTRIES = [
    {"name_value": "example.com\nwww.example.com",
     "common_name": "example.com"},
    {"name_value": "*.api.example.com",
     "common_name": "api.example.com"},
    {"name_value": "mail.example.com",
     "common_name": "mail.example.com"},
    {"name_value": "other.org",
     "common_name": "other.org"},
]


def censys_fetch_fixture(routes, record=None):
    """routes: {ip: (status, obj)}; default 404."""
    def fetch(path, token):
        if record is not None:
            record.append((path, token))
        ip = path.rsplit("/", 1)[-1]
        return routes.get(
            ip, (404, {"error": "not found"}))
    return fetch


def shodan_fetch_fixture(routes, record=None):
    def fetch(path, key):
        if record is not None:
            record.append((path, key))
        ip = path.rsplit("/", 1)[-1]
        return routes.get(
            ip, (404, {"error": "No info"}))
    return fetch


def doh_fixture(mapping):
    """mapping: {host: [ips]}; the host
    'dead.example' fails the lookup itself."""
    def doh(name, rtype):
        if name == "dead.example":
            return None
        ips = mapping.get(name, [])
        return {"status": 0 if ips else 3,
                "answers": list(ips)}
    return doh


def crtsh_fixture(entries=CRTSH_ENTRIES):
    def entries_fn(domain):
        return entries
    return entries_fn


class CensysUnconfiguredTest(unittest.TestCase):
    def test_setup_card_when_env_absent(self):
        with mock.patch.dict(os.environ, {},
                             clear=False):
            os.environ.pop("CENSYS_API_TOKEN",
                           None)
            card = bot.censys_card_lookup(
                "example.com")
        self.assertIn("غير مهيّأة بعد", card)
        self.assertIn("CENSYS_API_TOKEN", card)
        self.assertIn("censys.io", card)
        self.assertIn("Render", card)
        self.assertIn("لا يُرسل في هذه المحادثة",
                      card)

    def test_collect_marks_unconfigured(self):
        res = bot.censys_eye_collect(
            "example.com", token="")
        self.assertFalse(res["ok"])
        self.assertTrue(res["unconfigured"])

    def test_env_token_used_when_present(self):
        record = []
        with mock.patch.dict(
                os.environ,
                {"CENSYS_API_TOKEN": CKEY}):
            card = bot.censys_card_lookup(
                "203.0.113.10",
                fetch=censys_fetch_fixture(
                    {"203.0.113.10":
                     (200, CENSYS_PAYLOAD)},
                    record))
        self.assertIn("Example ISP", card)
        self.assertEqual(record[0][1], CKEY)
        self.assertNotIn(CKEY, card)


class CensysRenderTest(unittest.TestCase):
    def card(self, target="203.0.113.10",
             routes=None, doh=None):
        return bot.censys_card_lookup(
            target,
            fetch=censys_fetch_fixture(
                routes or {"203.0.113.10":
                           (200, CENSYS_PAYLOAD)}),
            doh=doh, token=CKEY)

    def test_full_payload_renders(self):
        card = self.card()
        self.assertIn("👁️ عين Censys", card)
        self.assertIn("Example ISP", card)
        self.assertIn("AS9009", card)
        self.assertIn("Amsterdam, Netherlands",
                      card)
        self.assertIn("آخر تحديث لدى Censys: "
                      "2026-12-01", card)
        self.assertIn("الخدمات المرئية (3)", card)
        # sorted by port: 53/udp, 80/tcp, 443/tcp
        self.assertIn("53/udp — DNS", card)
        self.assertIn("80/tcp — nginx 1.24.0",
                      card)
        self.assertIn("443/tcp — nginx 1.24.0",
                      card)
        self.assertIn("اللافتة: HTTP/1.1 200 OK",
                      card)
        self.assertNotIn(CKEY, card)

    def test_empty_services_is_honest(self):
        card = self.card(
            target="203.0.113.11",
            routes={"203.0.113.11":
                    (200, EMPTY_SERVICES_PAYLOAD)})
        self.assertIn("لا خدمات مرئية في سجلّ "
                      "Censys", card)

    def test_error_kinds(self):
        cases = [
            (401, "رمز Censys مرفوض (401)"),
            (403, "وصول ممنوع (403)"),
            (404, "لا بيانات لدى Censys"),
            (429, "حدّ معدل Censys (429)"),
            (500, "حالة غير متوقعة (500)"),
        ]
        for status, needle in cases:
            card = self.card(routes={
                "203.0.113.10":
                    (status, {"error": "x"})})
            self.assertIn(needle, card,
                          f"status {status}")

    def test_transport_failure(self):
        def fetch(path, token):
            return None, None
        card = bot.censys_card_lookup(
            "203.0.113.10", fetch=fetch,
            token=CKEY)
        self.assertIn("تعذّر الوصول إلى "
                      "api.platform.censys.io", card)

    def test_200_without_resource_is_other(self):
        card = self.card(routes={
            "203.0.113.10": (200, {"weird": 1})})
        self.assertIn("حالة غير متوقعة", card)

    def test_domain_lists_all_ips_looks_up_first(
            self):
        record = []
        doh = doh_fixture(
            {"example.com": ["203.0.113.10",
                             "203.0.113.99"]})
        card = bot.censys_card_lookup(
            "example.com",
            fetch=censys_fetch_fixture(
                {"203.0.113.10":
                 (200, CENSYS_PAYLOAD)}, record),
            doh=doh, token=CKEY)
        self.assertIn("203.0.113.10", card)
        self.assertIn("203.0.113.99", card)
        self.assertIn("المعاينة على العنوان الأول",
                      card)
        self.assertEqual(len(record), 1)
        self.assertTrue(record[0][0].endswith(
            "/203.0.113.10"))

    def test_domain_resolution_failure(self):
        card = self.card(
            target="dead.example",
            doh=doh_fixture({}))
        self.assertIn("تعذّر حلّ النطاق", card)

    def test_domain_without_addresses(self):
        card = self.card(
            target="empty.example",
            doh=doh_fixture({}))
        self.assertIn("لا يُحلّ إلى أي عنوان IP",
                      card)

    def test_private_ip_never_fetched(self):
        record = []
        card = bot.censys_card_lookup(
            "192.168.1.5",
            fetch=censys_fetch_fixture(
                {}, record),
            token=CKEY)
        self.assertIn("عنوان غير عام", card)
        self.assertEqual(record, [])

    def test_bad_input(self):
        card = bot.censys_card_lookup(
            "!!", token=CKEY)
        self.assertIn("❌", card)


class EyesTriangulationTest(unittest.TestCase):
    def card(self, target="203.0.113.10",
             s_routes=None, c_routes=None,
             doh=None, crtsh=None,
             skey=SKEY, ctoken=CKEY):
        return bot.eyes_card_lookup(
            target,
            shodan_fetch=shodan_fetch_fixture(
                s_routes or {"203.0.113.10":
                             (200,
                              SHODAN_EYES_PAYLOAD)}),
            censys_fetch=censys_fetch_fixture(
                c_routes or {"203.0.113.10":
                             (200,
                              CENSYS_EYES_PAYLOAD)}),
            doh=doh,
            crtsh_entries=crtsh or crtsh_fixture(),
            shodan_key=skey, censys_token=ctoken)

    def test_hand_computed_comparison(self):
        card = self.card()
        self.assertIn("اتفقت العينان على 2 خدمة",
                      card)
        self.assertIn("رأى شودان وحده 2", card)
        self.assertIn("رأى Censys وحده 1", card)
        # only-Shodan set
        self.assertIn("22/tcp — OpenSSH 8.9p1",
                      card)
        self.assertIn("8080/tcp", card)
        # only-Censys set
        self.assertIn("8443/tcp — nginx 1.24.0",
                      card)
        # agreed set carries the Shodan label
        self.assertIn("80/tcp — nginx 1.18.0",
                      card)
        self.assertNotIn(SKEY, card)
        self.assertNotIn(CKEY, card)

    def test_naming_difference_note(self):
        card = self.card()
        self.assertEqual(
            card.count("اختلاف التسمية"), 1)
        self.assertIn("اختلاف التسمية على "
                      "443/tcp", card)
        self.assertIn("«nginx 1.18.0»", card)
        self.assertIn("«Apache httpd 2.4.49»",
                      card)

    def test_collect_sets_exact(self):
        res = bot.eyes_collect(
            "203.0.113.10",
            shodan_fetch=shodan_fetch_fixture(
                {"203.0.113.10":
                 (200, SHODAN_EYES_PAYLOAD)}),
            censys_fetch=censys_fetch_fixture(
                {"203.0.113.10":
                 (200, CENSYS_EYES_PAYLOAD)}),
            crtsh_entries=crtsh_fixture(),
            shodan_key=SKEY, censys_token=CKEY)
        self.assertTrue(res["ok"])
        self.assertEqual(
            set(res["shodan"]["services"]),
            {(22, "tcp"), (80, "tcp"),
             (443, "tcp"), (8080, "tcp")})
        self.assertEqual(
            set(res["censys"]["services"]),
            {(80, "tcp"), (443, "tcp"),
             (8443, "tcp")})
        self.assertEqual(res["ct"]["state"], "na")

    def test_ip_input_ct_not_applicable(self):
        card = self.card()
        self.assertIn("ساق شهادات الشفافية: "
                      "لا تنطبق", card)
        self.assertIn("تعداد أسماء لا عناوين",
                      card)

    def test_both_unconfigured_domain_renders(
            self):
        doh = doh_fixture(
            {"example.com": ["203.0.113.10"]})
        card = self.card(
            target="example.com", doh=doh,
            skey="", ctoken="")
        self.assertIn("مطابقة العيون", card)
        # both legs declared unconfigured
        self.assertEqual(
            card.count("غير مهيّأة"), 2)
        # CT leg rendered with its names
        self.assertIn("4 اسماً ظهر في شهادات",
                      card)
        self.assertIn("www.example.com", card)
        self.assertIn("api.example.com", card)
        # comparison honestly impossible
        self.assertIn("المقارنة على مستوى "
                      "المنفذ: غير ممكنة", card)

    def test_ct_failure_declared(self):
        doh = doh_fixture(
            {"example.com": ["203.0.113.10"]})
        card = self.card(
            target="example.com", doh=doh,
            crtsh=lambda d: None)
        self.assertIn("تعذّر جلب سجلّات crt.sh",
                      card)
        self.assertIn("اتفقت العينان على 2 خدمة",
                      card)

    def test_one_eye_nodata_no_comparison(self):
        card = self.card(c_routes={
            "203.0.113.10": (404, {})})
        self.assertIn("لا بيانات لدى Censys",
                      card)
        self.assertIn("المقارنة على مستوى "
                      "المنفذ: غير ممكنة", card)

    def test_domain_resolution_failure(self):
        card = self.card(
            target="dead.example",
            doh=doh_fixture({}))
        self.assertIn("تعذّر حلّ النطاق", card)

    def test_private_ip_legs_declared(self):
        card = self.card(target="10.0.0.8")
        self.assertIn("عنوان غير عام", card)
        self.assertIn("لا تنطبق", card)

    def test_ct_names_exclude_foreign(self):
        names = bot._eyes_ct_names(
            "example.com", CRTSH_ENTRIES)
        self.assertEqual(
            names,
            ["api.example.com", "example.com",
             "mail.example.com",
             "www.example.com"])


class HandlerFlowTest(unittest.TestCase):
    def setUp(self):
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

    def msg(self, text, uid=STUDENT):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=STUDENT):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_censys_two_step_unconfigured(self):
        with mock.patch.dict(os.environ, {},
                             clear=False):
            os.environ.pop("CENSYS_API_TOKEN",
                           None)
            os.environ.pop("SHODAN_API_KEY",
                           None)
            bot.handle_message(self.msg("/censys"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "censys_await_target")
            bot.handle_message(
                self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "غير مهيّأة بعد" in t
            for t in self.texts()))

    def test_censys_one_shot(self):
        with mock.patch.dict(os.environ, {},
                             clear=False):
            os.environ.pop("CENSYS_API_TOKEN",
                           None)
            bot.handle_message(self.msg(
                "/censys 203.0.113.10"))
        self.assertTrue(any(
            "عين Censys — غير مهيّأة" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_eyes_one_shot_ip(self):
        with mock.patch.dict(os.environ, {},
                             clear=False):
            os.environ.pop("CENSYS_API_TOKEN",
                           None)
            os.environ.pop("SHODAN_API_KEY",
                           None)
            bot.handle_message(self.msg(
                "/eyes 203.0.113.10"))
        self.assertTrue(any(
            "مطابقة العيون" in t
            and "لا تنطبق" in t
            for t in self.texts()))

    def test_menu_buttons(self):
        self.cb("censys_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "censys_await_target")
        self.assertTrue(any(
            "عين Censys" in t
            for t in self.texts()))
        self.cb("eyes_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "eyes_await_target")
        self.assertTrue(any(
            "مطابقة العيون" in t
            for t in self.texts()))


class CatalogAndVersionTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_items(self):
        self.assertIn("(67) عين Censys",
                      bot.CATALOG_NOTE)
        self.assertIn("(68) مطابقة العيون",
                      bot.CATALOG_NOTE)
        self.assertIn("CENSYS_API_TOKEN",
                      bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("censys_card", callbacks)
        self.assertIn("eyes_card", callbacks)


if __name__ == "__main__":
    unittest.main()
