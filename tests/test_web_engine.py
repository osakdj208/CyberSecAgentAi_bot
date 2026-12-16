import base64, hashlib, hmac, json, os, socket, sys, time, unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import main
from fastapi import HTTPException


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def mint(payload: dict) -> str:
    p = b64url(json.dumps(payload, separators=(",", ":")).encode())
    s = b64url(hmac.new(os.environ["SCAN_APPROVAL_SECRET"].encode(),
                        p.encode(), hashlib.sha256).digest())
    return p + "." + s


def web_permit(host="example.com", ips=("1.1.1.1", "2.2.2.2"), exp_ms=None, kind="web"):
    return mint({"host": host, "ips": list(ips), "kind": kind, "id": "r1",
                 "exp": exp_ms or int((time.time() + 300) * 1000)})


class WebPermitTests(unittest.TestCase):
    def test_valid_permit_accepted(self):
        self.assertTrue(main.valid_web_permit(web_permit(), "example.com", ["1.1.1.1"]))
        self.assertTrue(main.valid_web_permit(web_permit(), "example.com", ["2.2.2.2", "1.1.1.1"]))

    def test_engine_ips_must_be_subset(self):
        self.assertFalse(main.valid_web_permit(web_permit(), "example.com", ["9.9.9.9"]))

    def test_wrong_host_and_kind_rejected(self):
        self.assertFalse(main.valid_web_permit(web_permit(), "other.com", ["1.1.1.1"]))
        self.assertFalse(main.valid_web_permit(web_permit(kind="ip"), "example.com", ["1.1.1.1"]))

    def test_expired_and_garbage_rejected(self):
        old = web_permit(exp_ms=int((time.time() - 10) * 1000))
        self.assertFalse(main.valid_web_permit(old, "example.com", ["1.1.1.1"]))
        self.assertFalse(main.valid_web_permit("junk", "example.com", ["1.1.1.1"]))
        self.assertFalse(main.valid_web_permit(None, "example.com", ["1.1.1.1"]))


class NormalizeHostTests(unittest.TestCase):
    def test_normalizes_urls_and_case(self):
        self.assertEqual(main.normalize_host("https://Example.COM/path?q=1"), "example.com")
        self.assertEqual(main.normalize_host("sub.example.co.uk."), "sub.example.co.uk")

    def test_rejects_ips_and_junk(self):
        for bad in ("8.8.8.8", "not a domain", "localhost", "exa mple.com", ""):
            with self.assertRaises(HTTPException):
                main.normalize_host(bad)


class ResolveGuardTests(unittest.TestCase):
    def fake(self, ip):
        return lambda host, port, proto=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    def test_private_resolution_refused(self):
        orig = socket.getaddrinfo
        socket.getaddrinfo = self.fake("192.168.1.5")
        try:
            with self.assertRaises(HTTPException):
                main.resolve_host_ips("example.com")
        finally:
            socket.getaddrinfo = orig

    def test_public_resolution_ok(self):
        orig = socket.getaddrinfo
        socket.getaddrinfo = self.fake("93.184.216.34")
        try:
            self.assertEqual(main.resolve_host_ips("example.com"), ["93.184.216.34"])
        finally:
            socket.getaddrinfo = orig


class HeaderAnalysisTests(unittest.TestCase):
    def test_scores_and_cookie_flags(self):
        out = main._analyze_headers(
            {"Strict-Transport-Security": "max-age=63072000", "Server": "nginx"},
            ["sid=abc; Secure; HttpOnly; SameSite=Lax", "track=1; Path=/"])
        self.assertEqual(out["score"], "1/6")
        self.assertIn("content-security-policy", out["missing"])
        self.assertEqual(out["server"], "nginx")
        self.assertTrue(out["cookies"][0]["flags"]["secure"])
        self.assertFalse(out["cookies"][1]["flags"]["httponly"])


class NucleiParseTests(unittest.TestCase):
    def test_parses_and_sorts(self):
        text = "\n".join([
            json.dumps({"template-id": "t-low", "info": {"name": "Low thing", "severity": "low"}, "matched-at": "https://x/low", "type": "http"}),
            "not json at all",
            json.dumps({"template-id": "t-crit", "info": {"name": "Crit thing", "severity": "critical", "description": "d"}, "matched-at": "https://x/c", "type": "http"}),
            "",
        ])
        findings, counts = main.parse_nuclei_jsonl(text)
        self.assertEqual(counts, {"low": 1, "critical": 1})
        self.assertEqual(findings[0]["template"], "t-crit")
        self.assertEqual(findings[1]["severity"], "low")


class CertMathTests(unittest.TestCase):
    def test_days_left(self):
        future = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 30 * 86400))
        days = main._cert_days_left(future)
        self.assertIn(days, (29, 30))
        self.assertIsNone(main._cert_days_left("garbage"))


if __name__ == "__main__":
    unittest.main()
