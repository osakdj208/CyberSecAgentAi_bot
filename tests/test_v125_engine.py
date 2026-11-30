"""Engine v0.15.0: ports-profile binding in the approval permit and
the extended top-1000 nmap profile.

- A permit minted with a bound profile authorizes only that profile.
- A legacy permit (no binding) authorizes the quick profile only.
- nmap_data: quick keeps the historical arguments byte-for-byte
  (top-ports clamped to 100, 85s host-timeout, 90s cap); extended
  uses --top-ports 1000 with a bounded 300s cap, and a timeout is
  reported honestly as timed_out instead of failing or fabricating.
subprocess is stubbed throughout; nothing executes."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import main
from fastapi import HTTPException
from pydantic import ValidationError

SECRET = "v125-test-secret"
FUTURE_MS = int(time.time() * 1000) + 600_000

XML = ('<nmaprun><host><ports>'
       '<port portid="80" protocol="tcp"><state state="open"/>'
       '<service name="http" product="Apache" version="2.4"/></port>'
       '<port portid="443" protocol="tcp"><state state="open"/>'
       '<service name="https"/></port>'
       '</ports></host></nmaprun>')


def mint(payload, secret=SECRET):
    p = base64.urlsafe_b64encode(json.dumps(
        payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(hmac.new(
        secret.encode(), p.encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")
    return p + "." + sig


def permit_with(ports_marker, exp=FUTURE_MS):
    payload = {"ip": "8.8.8.8", "id": "req-1", "exp": exp}
    if ports_marker is not None:
        payload["ports"] = ports_marker
    return mint(payload)


class PermitProfileBindingTests(unittest.TestCase):
    def check(self, permit, profile):
        with mock.patch.object(main, "PERMIT_SECRET", SECRET):
            return main.valid_dynamic_permit(permit, "8.8.8.8", profile)

    def test_bound_extended_matches_extended(self):
        self.assertTrue(self.check(permit_with("extended"), "extended"))

    def test_bound_extended_rejects_quick(self):
        self.assertFalse(self.check(permit_with("extended"), "quick"))

    def test_bound_quick_rejects_extended(self):
        self.assertFalse(self.check(permit_with("quick"), "extended"))

    def test_bound_quick_matches_quick(self):
        self.assertTrue(self.check(permit_with("quick"), "quick"))

    def test_legacy_permit_allows_quick_only(self):
        legacy = permit_with(None)
        self.assertTrue(self.check(legacy, "quick"))
        self.assertFalse(self.check(legacy, "extended"))

    def test_default_profile_argument_is_quick(self):
        with mock.patch.object(main, "PERMIT_SECRET", SECRET):
            self.assertTrue(main.valid_dynamic_permit(
                permit_with("quick"), "8.8.8.8"))
            self.assertFalse(main.valid_dynamic_permit(
                permit_with("extended"), "8.8.8.8"))

    def test_expired_permit_rejected_for_any_profile(self):
        old = permit_with("extended", exp=1000)
        self.assertFalse(self.check(old, "extended"))

    def test_wrong_target_rejected(self):
        with mock.patch.object(main, "PERMIT_SECRET", SECRET):
            self.assertFalse(main.valid_dynamic_permit(
                permit_with("extended"), "8.8.4.4", "extended"))

    def test_check_target_threads_profile(self):
        with mock.patch.object(main, "PERMIT_SECRET", SECRET):
            ok = main.check_target("8.8.8.8", permit_with("extended"),
                                   "extended")
            self.assertEqual(ok, "8.8.8.8")
            with self.assertRaises(HTTPException) as ctx:
                main.check_target("8.8.8.8", permit_with("extended"),
                                  "quick")
            self.assertEqual(ctx.exception.status_code, 403)


class FakeResult:
    returncode = 0
    stdout = XML
    stderr = ""


def run_nmap(top_ports, profile, raise_timeout=False):
    seen = {}

    def fake_run(command, **kw):
        seen["command"] = command
        seen["timeout"] = kw.get("timeout")
        if raise_timeout:
            raise subprocess.TimeoutExpired(command, kw.get("timeout"))
        return FakeResult()

    stub = types.SimpleNamespace(run=fake_run,
                                 TimeoutExpired=subprocess.TimeoutExpired)
    with mock.patch.object(main, "NMAP_PATH", "/fake/nmap"), \
         mock.patch.object(main, "subprocess", stub):
        return main.nmap_data("8.8.8.8", top_ports, profile), seen


class NmapProfileTests(unittest.TestCase):
    def test_quick_arguments_unchanged(self):
        out, seen = run_nmap(100, "quick")
        cmd = seen["command"]
        self.assertEqual(cmd[cmd.index("--top-ports") + 1], "100")
        self.assertEqual(cmd[cmd.index("--host-timeout") + 1], "85s")
        self.assertEqual(seen["timeout"], 90)
        self.assertEqual(out["summary"]["open_ports"], 2)
        self.assertNotIn("timed_out", out)

    def test_quick_clamps_above_100(self):
        out, seen = run_nmap(1000, "quick")
        cmd = seen["command"]
        self.assertEqual(cmd[cmd.index("--top-ports") + 1], "100")

    def test_extended_arguments(self):
        out, seen = run_nmap(1000, "extended")
        cmd = seen["command"]
        self.assertEqual(cmd[cmd.index("--top-ports") + 1], "1000")
        self.assertEqual(cmd[cmd.index("--host-timeout") + 1], "290s")
        self.assertEqual(seen["timeout"], 300)
        self.assertEqual(out["profile"], "extended")

    def test_extended_timeout_is_honest_not_fatal(self):
        out, _ = run_nmap(1000, "extended", raise_timeout=True)
        self.assertTrue(out["timed_out"])
        self.assertEqual(out["ports"], [])
        self.assertEqual(out["timeout_seconds"], 300)

    def test_quick_timeout_still_raises_408(self):
        with self.assertRaises(HTTPException) as ctx:
            run_nmap(100, "quick", raise_timeout=True)
        self.assertEqual(ctx.exception.status_code, 408)


class ScanRequestSchemaTests(unittest.TestCase):
    def test_defaults_are_quick(self):
        req = main.ScanRequest(target_ip="8.8.8.8",
                               authorization_reference="lab-1",
                               confirm_authorized=True)
        self.assertEqual(req.ports_profile, "quick")
        self.assertEqual(req.top_ports, 100)

    def test_extended_accepted_with_1000(self):
        req = main.ScanRequest(target_ip="8.8.8.8",
                               authorization_reference="lab-1",
                               confirm_authorized=True, top_ports=1000,
                               ports_profile="extended")
        self.assertEqual(req.ports_profile, "extended")

    def test_bogus_profile_rejected(self):
        with self.assertRaises(ValidationError):
            main.ScanRequest(target_ip="8.8.8.8",
                             authorization_reference="lab-1",
                             confirm_authorized=True,
                             ports_profile="everything")


if __name__ == "__main__":
    unittest.main()
