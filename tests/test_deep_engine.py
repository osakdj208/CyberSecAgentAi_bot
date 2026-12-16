import os, sys, tempfile, unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import main


class NucleiArgsTests(unittest.TestCase):
    def test_cookie_header_only_when_supplied(self):
        self.assertNotIn("-H", main._nuclei_base_args())
        args = main._nuclei_base_args("session=abc")
        self.assertIn("-H", args)
        self.assertIn("Cookie: session=abc", args)


class DeepMergeTests(unittest.TestCase):
    def test_batches_merge_and_dedupe(self):
        f1 = {"template": "t1", "name": "A", "severity": "high",
              "matched_at": "https://x/a", "type": "http",
              "description": "", "reference": []}
        f2 = {"template": "t2", "name": "B", "severity": "low",
              "matched_at": "https://x/b", "type": "http",
              "description": "", "reference": []}
        def fake_run(targets, dirs, cookie, cap, headers=None):
            d = dirs[0]
            if "cves" in d and d.endswith("2025"):
                return {"status": "ready", "findings": [f1, f2],
                        "counts": {"high": 1, "low": 1}, "total": 2}
            if "cves" in d:
                return {"status": "timeout", "findings": [],
                        "counts": {}, "total": 0}
            return {"status": "ready", "findings": [f1],
                    "counts": {"high": 1}, "total": 1}
        with tempfile.TemporaryDirectory() as td:
            for year in ("2024", "2025"):
                os.makedirs(os.path.join(td, "http", "cves", year))
            with mock.patch.object(main, "NUCLEI_PATH", "/bin/true"), \
                 mock.patch.object(main, "NUCLEI_TEMPLATES", td), \
                 mock.patch.object(main, "_run_nuclei", side_effect=fake_run):
                out = main.nuclei_scan("example.com", deep=True)
        self.assertEqual(out["total"], 2)          # f1 deduped across batches
        self.assertEqual(out["counts"], {"high": 1, "low": 1})
        labels = {b["label"]: b["status"] for b in out["batches"]}
        self.assertEqual(labels["curated"], "ready")
        self.assertEqual(labels["cve-2025"], "ready")
        self.assertEqual(labels["cve-2024"], "timeout")


class CloudflareFilterTests(unittest.TestCase):
    def test_ranges(self):
        self.assertTrue(main._is_cloudflare("104.21.89.23"))
        self.assertTrue(main._is_cloudflare("172.67.136.82"))
        self.assertFalse(main._is_cloudflare("45.33.32.156"))
        self.assertFalse(main._is_cloudflare("junk"))


class CrtshParseTests(unittest.TestCase):
    def test_parses_and_filters(self):
        rows = [{"name_value": "a.example.com\n*.b.example.com"},
                {"name_value": "evil@x.example.com"},
                {"name_value": "other.org"}]
        with mock.patch.object(main, "fetch_json", return_value=rows):
            subs = main._crtsh_subdomains("example.com")
        self.assertIn("a.example.com", subs)
        self.assertIn("b.example.com", subs)
        self.assertNotIn("other.org", subs)
        self.assertTrue(all("@" not in s for s in subs))


class KatanaFilterTests(unittest.TestCase):
    def test_same_host_only_and_notable(self):
        class R: pass
        r = R()
        r.stdout = "\n".join([
            "https://example.com/",
            "https://example.com/admin/login",
            "https://other.com/admin",
            "not a url",
            "https://example.com/about",
        ])
        with mock.patch.object(main, "KATANA_PATH", "/bin/true"), \
             mock.patch.object(main.subprocess, "run", return_value=r):
            out = main.katana_crawl("example.com")
        self.assertEqual(out["status"], "ready")
        self.assertEqual(out["total"], 3)
        self.assertIn("https://example.com/admin/login", out["notable"])


class WebRequestModelTests(unittest.TestCase):
    def test_defaults(self):
        req = main.WebScanRequest(target_host="example.com",
                                  authorization_reference="ref-1234",
                                  confirm_authorized=True)
        self.assertFalse(req.deep)
        self.assertIsNone(req.auth_cookie)


if __name__ == "__main__":
    unittest.main()
