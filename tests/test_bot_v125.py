"""Bot v12.5 measurement package:
(1) instant passive domain card (RDAP + DoH DNS + mail summary +
    crt.sh certificate) with honest per-source failure reporting,
(2) standalone email-security audit with engine-consistent verdicts,
(3) extended ports profile chosen by the requester, shown to the
    admin, and bound into the HMAC scan permit.
All network access is mocked; nothing here touches the internet."""
import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

STRONG_DNS = {
    ("example.com", "A"): ["93.184.216.34"],
    ("example.com", "AAAA"): [],
    ("example.com", "NS"): ["a.iana-servers.net.", "b.iana-servers.net."],
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "SOA"): ["a.iana-servers.net. hostmaster.example.com. "
                             "2024010101 7200 3600 1209600 3600"],
    ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
    ("example.com", "TXT"): ['"v=spf1 include:_spf.example.com " "-all"'],
    ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject; '
                                    'rua=mailto:dmarc@example.com"'],
    ("google._domainkey.example.com", "TXT"): ['"v=DKIM1; k=rsa; '
                                               'p=MIIBIjANBgkqhkiG"'],
    ("_mta-sts.example.com", "TXT"): ['"v=STSv1; id=20240101;"'],
    ("_smtp._tls.example.com", "TXT"): ['"v=TLSRPTv1; '
                                        'rua=mailto:tls@example.com"'],
}

WEAK_DNS = {
    ("weakmail.com", "MX"): ["0 weakmail.com."],
    ("weakmail.com", "TXT"): ['"google-site-verification=abc"'],
}

PLUSALL_DNS = {
    ("plusall.com", "MX"): ["10 mx.plusall.com."],
    ("plusall.com", "TXT"): ['"v=spf1 +all"'],
    ("_dmarc.plusall.com", "TXT"): ['"v=DMARC1; p=quarantine; pct=50"'],
}

RDAP_DOC = {
    "ldhName": "example.com",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
    ],
    "entities": [{"roles": ["registrar"], "vcardArray": [
        "vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}],
    "nameservers": [{"ldhName": "a.iana-servers.net"},
                    {"ldhName": "b.iana-servers.net"}],
}

CERT_DOC = [
    {"issuer_name": "C=US, O=Let's Encrypt, CN=R3",
     "not_before": "2025-01-01T00:00:00", "not_after": "2025-04-01T00:00:00",
     "common_name": "example.com"},
    {"issuer_name": "C=US, O=DigiCert Inc, CN=TLS RSA SHA256",
     "not_before": "2025-06-01T00:00:00", "not_after": "2026-06-01T00:00:00",
     "common_name": "example.com"},
]


def make_fake(dns_map, fail_rdap=False, fail_doh=False, fail_cert=False):
    def fake(url, timeout=12):
        if "dns.google" in url:
            if fail_doh:
                raise RuntimeError("doh down")
            params = urllib.parse.parse_qs(
                urllib.parse.urlparse(url).query)
            name, rtype = params["name"][0], params["type"][0]
            answers = dns_map.get((name, rtype), [])
            return {"Status": 0,
                    "Answer": [{"name": name, "type": 16, "data": a}
                               for a in answers]}
        if "rdap.org/domain" in url:
            if fail_rdap:
                raise RuntimeError("rdap down")
            return RDAP_DOC
        if "crt.sh" in url:
            if fail_cert:
                raise RuntimeError("crt down")
            return CERT_DOC
        raise RuntimeError("no route: " + url)
    return fake


class DomainCardTests(unittest.TestCase):
    def test_full_card_assembly(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS)):
            card = bot.domain_card_lookup("example.com")
        self.assertIn("بطاقة نطاق فورية — example.com", card)
        self.assertIn("Example Registrar Inc.", card)
        self.assertIn("1995-08-14", card)
        self.assertIn("2026-08-13", card)
        self.assertIn("93.184.216.34", card)
        self.assertIn("a.iana-servers.net", card)
        self.assertIn("SPF: موجود — صارم (-all)", card)
        self.assertIn("DMARC: موجود — السياسة p=reject", card)
        self.assertIn("google", card)  # DKIM selector found
        self.assertIn("DigiCert", card)  # latest cert wins
        self.assertIn("2026-06-01", card)

    def test_rdap_failure_is_honest_and_card_continues(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS,
                                                     fail_rdap=True)):
            card = bot.domain_card_lookup("example.com")
        self.assertIn("تعذّر جلب بيانات التسجيل", card)
        self.assertIn("93.184.216.34", card)  # DNS section still shown
        self.assertNotIn("Example Registrar", card)

    def test_doh_failure_is_honest(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS,
                                                     fail_doh=True)):
            card = bot.domain_card_lookup("example.com")
        self.assertIn("تعذّرت استعلامات", card)
        self.assertIn("تعذّر الاستعلام الآن", card)  # SPF unknown, not absent
        self.assertNotIn("SPF: ❌ غائب", card)

    def test_cert_failure_is_honest(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS,
                                                     fail_cert=True)):
            card = bot.domain_card_lookup("example.com")
        self.assertIn("تعذّر جلب بيانات الشهادة", card)

    def test_invalid_domain_rejected(self):
        card = bot.domain_card_lookup("not a domain!!")
        self.assertTrue(card.startswith("❌"))

    def test_ip_literal_rejected(self):
        card = bot.domain_card_lookup("8.8.8.8")
        self.assertTrue(card.startswith("❌"))


class EmailAuditTests(unittest.TestCase):
    def test_strong_posture_green_verdict(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS)):
            card = bot.email_audit_lookup("example.com")
        self.assertIn("mail.example.com", card)
        self.assertIn("SPF: موجود — صارم (-all)", card)
        self.assertIn("p=reject", card)
        self.assertIn("MTA-STS: موجود", card)
        self.assertIn("TLS-RPT: موجود", card)
        self.assertIn("🟢 الحكم العام", card)

    def test_missing_spf_and_dmarc_red_verdict(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(WEAK_DNS)):
            card = bot.email_audit_lookup("weakmail.com")
        self.assertIn("SPF: ❌ غائب", card)
        self.assertIn("DMARC: ❌ غائب", card)
        self.assertIn("🔴 الحكم العام", card)

    def test_plus_all_is_dangerous(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(PLUSALL_DNS)):
            card = bot.email_audit_lookup("plusall.com")
        self.assertIn("+all", card)
        self.assertIn("خطير", card)
        self.assertIn("🔴 الحكم العام", card)

    def test_dmarc_pct_reported(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(PLUSALL_DNS)):
            card = bot.email_audit_lookup("plusall.com")
        self.assertIn("p=quarantine", card)
        self.assertIn("50%", card)

    def test_dkim_absence_caveat(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(WEAK_DNS)):
            card = bot.email_audit_lookup("weakmail.com")
        self.assertIn("ليس دليلاً قاطعاً", card)

    def test_no_mx_domain(self):
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake({})):
            card = bot.email_audit_lookup("nomail.example.com")
        self.assertIn("لا سجلات — النطاق لا يستقبل بريداً", card)
        self.assertIn("لا تنطبق عملياً", card)

    def test_audit_uses_no_active_connection(self):
        """The audit may only call _bot_get_json (public-record reads)."""
        with mock.patch.object(bot, "_bot_get_json",
                               side_effect=make_fake(STRONG_DNS)) as gj, \
             mock.patch.object(bot, "engine_call",
                               side_effect=AssertionError("engine used")), \
             mock.patch.object(bot.subprocess, "run",
                               side_effect=AssertionError("subprocess used")):
            bot.email_audit_lookup("example.com")
            bot.domain_card_lookup("example.com")
        self.assertTrue(gj.called)


class PortsProfileTests(unittest.TestCase):
    def _decode(self, permit):
        payload = permit.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(
            payload + "=" * (-len(payload) % 4)))

    def test_permit_binds_extended_profile(self):
        permit = bot.create_scan_permit("8.8.8.8", "req1", 9999999999999,
                                        ports_profile="extended")
        self.assertEqual(self._decode(permit)["ports"], "extended")

    def test_permit_defaults_to_quick(self):
        permit = bot.create_scan_permit("8.8.8.8", "req1", 9999999999999)
        self.assertEqual(self._decode(permit)["ports"], "quick")

    def test_run_approved_scan_passes_profile_and_timeout(self):
        seen = {}

        def fake_engine(method, path, body=None, permit=None, timeout=120):
            seen.update(body=body, timeout=timeout)
            return {"status": "completed"}

        req = {"id": "r1", "ip": "8.8.8.8", "auth_ref": "lab-1",
               "top_ports": 1000, "ports_profile": "extended"}
        with mock.patch.object(bot, "engine_call", side_effect=fake_engine):
            bot.run_approved_scan(req)
        self.assertEqual(seen["body"]["ports_profile"], "extended")
        self.assertEqual(seen["timeout"], 360)

        req["ports_profile"] = "quick"
        req["top_ports"] = 100
        with mock.patch.object(bot, "engine_call", side_effect=fake_engine):
            bot.run_approved_scan(req)
        self.assertEqual(seen["body"]["ports_profile"], "quick")
        self.assertEqual(seen["timeout"], 120)

    def _cb(self, data, chat_id=555, user_id=777):
        return {"id": "cb1", "data": data,
                "from": {"id": user_id, "username": "tester"},
                "message": {"chat": {"id": chat_id}}}

    def test_extended_profile_callback_creates_bound_request(self):
        bot.STATE[555] = {"step": "await_profile", "ip": "8.8.8.8",
                          "auth_ref": "lab-1", "proof_text": "proof"}
        with mock.patch.object(bot, "tg", return_value={}), \
             mock.patch.object(bot, "send"), \
             mock.patch.object(bot, "notify_admin"):
            bot.handle_callback(self._cb("profile:extended"))
        reqs = bot.list_requests(777)
        self.assertTrue(reqs)
        self.assertEqual(reqs[0]["ports_profile"], "extended")
        self.assertEqual(reqs[0]["top_ports"], 1000)

    def test_quick_profile_keeps_classic_port_choice(self):
        bot.STATE[556] = {"step": "await_profile", "ip": "8.8.4.4",
                          "auth_ref": "lab-2", "proof_text": "proof"}
        with mock.patch.object(bot, "tg", return_value={}), \
             mock.patch.object(bot, "send"), \
             mock.patch.object(bot, "notify_admin"):
            bot.handle_callback(self._cb("profile:quick", chat_id=556,
                                         user_id=778))
            self.assertEqual(bot.STATE[556]["step"], "await_ports")
            bot.handle_callback(self._cb("ports:50", chat_id=556,
                                         user_id=778))
        reqs = bot.list_requests(778)
        self.assertTrue(reqs)
        self.assertEqual(reqs[0]["ports_profile"], "quick")
        self.assertEqual(reqs[0]["top_ports"], 50)

    def test_admin_notification_shows_extended_profile(self):
        sent = []
        req = {"id": "abcdef0123456789", "user_id": 777,
               "username": "tester", "ip": "8.8.8.8",
               "auth_ref": "lab-1", "top_ports": 1000,
               "ports_profile": "extended", "kind": "ip",
               "proof_text": "proof"}
        with mock.patch.object(bot, "ADMIN_ID", 999), \
             mock.patch.object(bot, "send",
                               side_effect=lambda c, t, m=None: sent.append(t)):
            bot.notify_admin(req)
        self.assertTrue(any("موسّع" in t and "1000" in t for t in sent))

    def test_format_report_extended_timeout_is_honest(self):
        req = {"ip": "8.8.8.8", "auth_ref": "lab-1",
               "ports_profile": "extended"}
        result = {"target": "8.8.8.8", "ports": [],
                  "summary": {"ports_observed": 0, "open_ports": 0},
                  "ports_timed_out": True}
        text = bot.format_report(req, result)
        self.assertIn("انتهت مهلة الفحص الموسّع", text)
        self.assertIn("ليس دليلاً أن المنافذ مغلقة", text)
        self.assertIn("1000 منفذ", text)


if __name__ == "__main__":
    unittest.main()
