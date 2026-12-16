import os, sys, tempfile, time, unittest
from unittest import mock

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


def web_req(rid, deep=0):
    return {"id": rid, "user_id": 7, "username": "tester",
            "ip": "example.com", "auth_ref": "owner-proof-1", "top_ports": 0,
            "status": "pending", "kind": "web", "deep": deep,
            "created_at": time.time(), "expires_at": time.time() + 3600}


class DeepStorageTests(unittest.TestCase):
    def test_deep_flag_roundtrip(self):
        bot.save_request(web_req("deep1", deep=1))
        self.assertEqual(bot.get_request("deep1")["deep"], 1)
        bot.save_request(web_req("quick1", deep=0))
        self.assertEqual(bot.get_request("quick1")["deep"], 0)

    def test_cookie_never_touches_db(self):
        bot.save_request(web_req("ck1"))
        bot.AUTH_SECRETS["ck1"] = "session=SUPERSECRET"
        with bot.db() as c:
            row = c.execute("SELECT * FROM scan_requests WHERE id='ck1'").fetchone()
        self.assertNotIn("SUPERSECRET", str(tuple(row)))


class DeepRunTests(unittest.TestCase):
    def test_cookie_popped_and_deep_passed(self):
        captured = {}
        def fake_call(method, path, body=None, permit=None, timeout=120):
            captured.update(body or {})
            captured["timeout"] = timeout
            return {"status": "completed"}
        bot.AUTH_SECRETS["run1"] = "session=abc"
        with mock.patch.object(bot, "engine_call", side_effect=fake_call), \
             mock.patch.object(bot, "resolve_host_ips", return_value=["1.1.1.1"]):
            bot.run_approved_web_scan(web_req("run1", deep=1))
        self.assertTrue(captured["deep"])
        self.assertEqual(captured["auth_cookie"], "session=abc")
        self.assertEqual(captured["timeout"], 1500)
        self.assertNotIn("run1", bot.AUTH_SECRETS)  # one-shot, dropped


class CreateFlowTests(unittest.TestCase):
    def test_create_deep_request_stashes_cookie_in_memory_only(self):
        state = {"ip": "example.com", "auth_ref": "owner-proof-1",
                 "proof_file_id": None, "proof_text": "لوحة الاستضافة"}
        sent = []
        with mock.patch.object(bot, "send", side_effect=lambda *a, **k: sent.append(a)), \
             mock.patch.object(bot, "notify_admin", lambda req: None):
            bot.create_web_request(99, {"id": 7, "username": "tester"},
                                   dict(state), deep=True, cookie="session=zz")
        rows = bot.list_requests(7)
        mine = [r for r in rows if r["ip"] == "example.com"]
        self.assertTrue(mine and mine[0]["deep"] == 1)
        self.assertEqual(bot.AUTH_SECRETS.get(mine[0]["id"]), "session=zz")
        self.assertNotIn(99, bot.STATE)


class DeepReportTests(unittest.TestCase):
    def test_deep_sections_render(self):
        req = {"ip": "example.com", "auth_ref": "owner-proof-1"}
        result = {"target": "example.com", "profile": "approved-web-assessment-v2",
                  "deep": True, "authenticated": True,
                  "resolved_ips": ["1.1.1.1"],
                  "dns": {"status": "ready", "records": {"A": ["1.1.1.1"]}},
                  "http": {"status": "ready", "http_status": 200, "scheme": "https",
                           "final_url": "https://example.com/", "score": "6/6",
                           "present": [], "missing": [], "cookies": []},
                  "tls": {"status": "unavailable"},
                  "nuclei": {"status": "ready", "counts": {"high": 1}, "total": 1,
                             "findings": [{"severity": "high", "name": "CVE thing",
                                           "matched_at": "https://example.com/x"}],
                             "batches": [{"label": "curated", "status": "ready", "total": 0},
                                         {"label": "cve-2025", "status": "ready", "total": 1}]},
                  "crawl": {"status": "ready", "total": 42,
                            "notable": ["https://example.com/admin"]},
                  "origin": {"status": "ready", "subdomains_checked": 30,
                             "candidates": [{"ip": "9.9.9.9",
                                             "via_subdomains": ["mail.example.com"],
                                             "serves_site": True}]}}
        text = bot.format_web_report(req, result)
        self.assertIn("عميق", text)
        self.assertIn("cve-2025", text)
        self.assertIn("42", text)
        self.assertIn("9.9.9.9", text)
        self.assertIn("حساب اختبار", text)


if __name__ == "__main__":
    unittest.main()
