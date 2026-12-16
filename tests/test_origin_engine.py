import base64, hashlib, hmac, json, os, sys, time, unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import main
from fastapi import HTTPException


def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")

def permit(payload):
    pb = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(os.environ["SCAN_APPROVAL_SECRET"].encode(),
                   pb.encode(), hashlib.sha256).digest()
    return pb + "." + b64(sig)

def origin_permit(host="example.com", ip="93.184.216.34", kind="origin", exp_ms=None):
    return permit({"host": host, "ip": ip, "kind": kind, "id": "r1",
                   "exp": exp_ms or int(time.time() * 1000) + 600_000})


class OriginPermitTests(unittest.TestCase):
    def test_valid_origin_permit(self):
        host, ip = main.check_origin_target("example.com", "93.184.216.34",
                                            origin_permit())
        self.assertEqual((host, ip), ("example.com", "93.184.216.34"))

    def test_wrong_ip_rejected(self):
        with self.assertRaises(HTTPException) as ctx:
            main.check_origin_target("example.com", "93.184.216.99",
                                     origin_permit())
        self.assertEqual(ctx.exception.status_code, 403)

    def test_web_kind_permit_rejected(self):
        with self.assertRaises(HTTPException):
            main.check_origin_target("example.com", "93.184.216.34",
                                     origin_permit(kind="web"))

    def test_private_origin_rejected(self):
        with self.assertRaises(HTTPException):
            main.check_origin_target("example.com", "192.168.1.5",
                                     origin_permit(ip="192.168.1.5"))


class PassHeaderTests(unittest.TestCase):
    def test_valid(self):
        req = main.WebScanRequest(target_host="example.com",
                                  authorization_reference="ref-1234",
                                  confirm_authorized=True,
                                  pass_header_name="X-Scanner-Pass",
                                  pass_header_value="s3cret-value")
        self.assertEqual(main._pass_headers(req),
                         {"X-Scanner-Pass": "s3cret-value"})

    def test_absent(self):
        req = main.WebScanRequest(target_host="example.com",
                                  authorization_reference="ref-1234",
                                  confirm_authorized=True)
        self.assertEqual(main._pass_headers(req), {})

    def test_bad_name_rejected(self):
        req = main.WebScanRequest(target_host="example.com",
                                  authorization_reference="ref-1234",
                                  confirm_authorized=True,
                                  pass_header_name="Bad Name",
                                  pass_header_value="x")
        with self.assertRaises(HTTPException):
            main._pass_headers(req)

    def test_nuclei_args_carry_headers(self):
        args = main._nuclei_base_args(headers=["X-Scanner-Pass: s3cret-value",
                                               "Host: example.com"])
        self.assertIn("X-Scanner-Pass: s3cret-value", args)
        self.assertIn("Host: example.com", args)


class OriginProbeTests(unittest.TestCase):
    def test_probe_at_uses_origin_response(self):
        fake = (200, {"server": "nginx/1.24",
                      "strict-transport-security": "max-age=31536000"},
                ["sid=1; Secure; HttpOnly"])
        with mock.patch.object(main, "_raw_http_get", return_value=fake):
            out = main.http_probe_at("93.184.216.34", "example.com")
        self.assertEqual(out["status"], "ready")
        self.assertEqual(out["http_status"], 200)
        self.assertEqual(out["server"], "nginx/1.24")
        self.assertIn("strict-transport-security", out["present"])
        self.assertIn("93.184.216.34", out["final_url"])

    def test_probe_at_unavailable(self):
        with mock.patch.object(main, "_raw_http_get",
                               side_effect=OSError("refused")):
            out = main.http_probe_at("93.184.216.34", "example.com")
        self.assertEqual(out["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
