import base64, json, os, sys, tempfile, time, unittest
from unittest import mock

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


def origin_req(rid, deep=0):
    return {"id": rid, "user_id": 7, "username": "tester",
            "ip": "example.com", "auth_ref": "owner-proof-1", "top_ports": 0,
            "status": "pending", "kind": "origin",
            "origin_ip": "93.184.216.34", "deep": deep,
            "created_at": time.time(), "expires_at": time.time() + 3600}


class OriginStorageTests(unittest.TestCase):
    def test_origin_roundtrip(self):
        bot.save_request(origin_req("o1", deep=1))
        row = bot.get_request("o1")
        self.assertEqual(row["kind"], "origin")
        self.assertEqual(row["origin_ip"], "93.184.216.34")
        self.assertEqual(row["deep"], 1)

    def test_pass_secret_never_touches_db(self):
        bot.save_request(origin_req("o2"))
        bot.PASS_SECRETS["o2"] = ("X-Scanner-Pass", "TOPSECRETVALUE")
        with bot.db() as c:
            row = c.execute("SELECT * FROM scan_requests WHERE id='o2'").fetchone()
        self.assertNotIn("TOPSECRETVALUE", str(tuple(row)))


class PassPairParseTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bot.parse_pass_pair("X-Scanner-Pass: abc-123"),
                         ("X-Scanner-Pass", "abc-123"))
        self.assertIsNone(bot.parse_pass_pair("تخطي"))
        self.assertIsNone(bot.parse_pass_pair("no-colon-here"))
        self.assertIsNone(bot.parse_pass_pair("Bad Name: v"))
        self.assertIsNone(bot.parse_pass_pair("X-Ok: " + "v" * 300))


class OriginPermitTests(unittest.TestCase):
    def test_payload_shape(self):
        token = bot.create_origin_permit("example.com", "93.184.216.34", "r1",
                                         9999999999999)
        pb, sig = token.split(".")
        payload = json.loads(base64.urlsafe_b64decode(pb + "=" * (-len(pb) % 4)))
        self.assertEqual(payload["kind"], "origin")
        self.assertEqual(payload["host"], "example.com")
        self.assertEqual(payload["ip"], "93.184.216.34")


class OriginRunTests(unittest.TestCase):
    def test_secrets_popped_and_fields_passed(self):
        captured = {}
        def fake_call(method, path, body=None, permit=None, timeout=120):
            captured.update(body or {})
            captured["path"] = path
            return {"status": "completed"}
        bot.AUTH_SECRETS["o3"] = "session=zz"
        bot.PASS_SECRETS["o3"] = ("X-Scanner-Pass", "pw")
        bot.save_request(origin_req("o3", deep=1))
        with mock.patch.object(bot, "engine_call", side_effect=fake_call):
            bot.run_approved_origin_scan(bot.get_request("o3"))
        self.assertEqual(captured["path"], "/scans/origin")
        self.assertEqual(captured["origin_ip"], "93.184.216.34")
        self.assertEqual(captured["pass_header_name"], "X-Scanner-Pass")
        self.assertEqual(captured["pass_header_value"], "pw")
        self.assertNotIn("o3", bot.AUTH_SECRETS)
        self.assertNotIn("o3", bot.PASS_SECRETS)


class OriginCreateFlowTests(unittest.TestCase):
    def test_create_origin_request(self):
        state = {"ip": "example.com", "origin_ip": "93.184.216.34",
                 "auth_ref": "owner-proof-1", "proof_file_id": None,
                 "proof_text": "لوحة الاستضافة"}
        with mock.patch.object(bot, "send", lambda *a, **k: None), \
             mock.patch.object(bot, "notify_admin", lambda req: None):
            bot.create_origin_request(99, {"id": 7, "username": "tester"},
                                      dict(state), deep=True,
                                      pass_pair=("X-P", "v"))
        mine = [r for r in bot.list_requests(7) if r.get("kind") == "origin"]
        self.assertTrue(mine)
        self.assertEqual(bot.PASS_SECRETS.get(mine[0]["id"]), ("X-P", "v"))
        self.assertNotIn(99, bot.STATE)


class OriginReportTests(unittest.TestCase):
    def test_origin_report_renders(self):
        req = {"ip": "example.com", "auth_ref": "owner-proof-1"}
        result = {"target": "example.com",
                  "profile": "approved-origin-assessment-v1",
                  "deep": False, "pass_used": True,
                  "dns": {"status": "ready", "records": {"A": ["104.21.1.1"]}},
                  "http": {"status": "ready", "http_status": 200,
                           "scheme": "https", "final_url": "https://example.com/",
                           "score": "6/6", "present": [], "missing": [],
                           "cookies": [], "server": "nginx"},
                  "tls": {"status": "unavailable"},
                  "nuclei": {"status": "ready", "counts": {}, "total": 0,
                             "findings": [], "batches": []},
                  "crawl": {"status": "skipped"}, "origin": {}}
        text = bot.format_web_report(req, result, origin_ip="93.184.216.34")
        self.assertIn("93.184.216.34", text)
        self.assertIn("خادم الأصل", text)
        self.assertIn("بصمة مرور", text)


if __name__ == "__main__":
    unittest.main()
