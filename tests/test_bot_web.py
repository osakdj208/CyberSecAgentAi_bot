import base64, hashlib, hmac, json, os, sys, tempfile, time, unittest

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


def engine_verify_web_permit(value, host, ips):
    """Copy of engine v0.5 valid_web_permit() logic."""
    payload, signature = value.split(".", 1)
    expected = hmac.new(os.environ["SCAN_APPROVAL_SECRET"].encode(),
                        payload.encode(), hashlib.sha256).digest()
    supplied = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    if not hmac.compare_digest(expected, supplied):
        return False
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return (data.get("kind") == "web" and data.get("host") == host
            and bool(data.get("id")) and data["exp"] > time.time() * 1000
            and set(data.get("ips") or []) >= set(ips))


class HostValidationTests(unittest.TestCase):
    def test_valid_hosts(self):
        self.assertEqual(bot.validate_host("example.com"), "example.com")
        self.assertEqual(bot.validate_host("https://Example.com/login"), "example.com")
        self.assertEqual(bot.validate_host("sub.domain.co.uk"), "sub.domain.co.uk")

    def test_invalid_hosts(self):
        for bad in ("8.8.8.8", "localhost", "not a domain", "", "http://"):
            with self.assertRaises(ValueError):
                bot.validate_host(bad)


class WebPermitParityTests(unittest.TestCase):
    def test_bot_permit_passes_engine_verification(self):
        exp = int((time.time() + 300) * 1000)
        permit = bot.create_web_permit("example.com", ["1.1.1.1", "2.2.2.2"], "req-9", exp)
        self.assertTrue(engine_verify_web_permit(permit, "example.com", ["1.1.1.1"]))
        self.assertFalse(engine_verify_web_permit(permit, "example.com", ["9.9.9.9"]))
        self.assertFalse(engine_verify_web_permit(permit, "other.com", ["1.1.1.1"]))


class WebRequestStorageTests(unittest.TestCase):
    def test_kind_roundtrip(self):
        req = {"id": "web123", "user_id": 7, "username": "tester",
               "ip": "example.com", "auth_ref": "hosting-invoice-9", "top_ports": 0,
               "status": "pending", "kind": "web", "created_at": time.time(),
               "expires_at": time.time() + 3600}
        bot.save_request(req)
        got = bot.get_request("web123")
        self.assertEqual(got["kind"], "web")
        self.assertEqual(got["ip"], "example.com")


class WebReportTests(unittest.TestCase):
    def test_report_renders_details(self):
        req = {"ip": "example.com", "auth_ref": "hosting-invoice-9"}
        result = {"target": "example.com", "profile": "approved-web-assessment-v1",
                  "resolved_ips": ["93.184.216.34"],
                  "dns": {"status": "ready", "records": {"A": ["93.184.216.34"], "MX": ["10 mail.example.com"], "AAAA": [], "NS": ["ns1.example.com"]}},
                  "http": {"status": "ready", "http_status": 200, "scheme": "https",
                           "final_url": "https://example.com/", "server": "nginx",
                           "score": "3/6", "present": ["strict-transport-security"],
                           "missing": ["content-security-policy"], "cookies": []},
                  "tls": {"status": "ready", "tls_version": "TLSv1.3",
                          "issuer": {"organizationName": "Let's Encrypt"},
                          "not_after": "Jan 1 00:00:00 2027 GMT", "days_left": 400,
                          "legacy_protocols": {"TLSv1.0": False, "TLSv1.1": False}},
                  "nuclei": {"status": "ready", "counts": {"critical": 1},
                             "findings": [{"severity": "critical", "name": "Exposed panel", "matched_at": "https://example.com/admin"}]}}
        text = bot.format_web_report(req, result)
        self.assertIn("حرجة", text)
        self.assertIn("Exposed panel", text)
        self.assertIn("content-security-policy", text)
        self.assertIn("93.184.216.34", text)

    def test_send_long_chunks(self):
        sent = []
        orig = bot.send
        bot.send = lambda chat_id, text, reply_markup=None: sent.append(text)
        try:
            bot.send_long(1, "\n".join("سطر تجريبي طويل نسبياً لفحص التقسيم" for _ in range(400)))
        finally:
            bot.send = orig
        self.assertGreaterEqual(len(sent), 3)
        self.assertTrue(all(len(s) <= 4000 for s in sent))


if __name__ == "__main__":
    unittest.main()
