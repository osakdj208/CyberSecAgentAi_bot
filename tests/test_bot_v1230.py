"""Bot v12.30 — «التوائم المكشوفة» (/twins). Recorded
CT entries and recorded header sets only. Derivation
from the documented marker set (label match +
hyphen-part match), presence comparison against the
production host (suite + auth-ish signals), unreachable
twins listed as silent, honest failures for crt.sh and
for the production baseline; the /exposure section
rides suite diffs LOW and auth-only diffs INFO."""
import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

_spec = importlib.util.spec_from_file_location(
    "v1214tests", os.path.join(os.path.dirname(__file__),
                               "test_bot_v1214.py"))
_v14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_v14)

FULL = {
    "content-security-policy": ["default-src 'self'"],
    "strict-transport-security": ["max-age=63072000"],
    "x-frame-options": ["DENY"],
    "x-content-type-options": ["nosniff"],
    "referrer-policy": ["no-referrer"],
    "permissions-policy": ["camera=()"],
    "cross-origin-opener-policy": ["same-origin"],
    "cross-origin-resource-policy": ["same-origin"],
}
WEAK = {k: v for k, v in FULL.items()
        if k not in ("content-security-policy",
                     "strict-transport-security")}

ENTRIES = [
    {"name_value": "fixture.example\nwww.fixture.example"},
    {"name_value": "dev.fixture.example"},
    {"name_value": "staging.api.fixture.example"},
    {"name_value": "api-dev.fixture.example"},
    {"name_value": "*.qa.fixture.example"},
    {"name_value": "api.fixture.example"},
    {"common_name": "blog.fixture.example"},
]


def crtsh(entries):
    return lambda domain: entries


def fetch_factory(mapping):
    def fetch(url, origin=None):
        host = url.split("://", 1)[1]
        if host not in mapping:
            raise RuntimeError("no host " + host)
        return {"status": 200, "final_url": url,
                "headers": mapping[host]}
    return fetch


def fixture_fetch():
    return fetch_factory({
        "fixture.example": FULL,
        "dev.fixture.example": WEAK,
        "staging.api.fixture.example": FULL,
        "api-dev.fixture.example": FULL,
        # qa.fixture.example absent -> unreachable
    })


class DeriveTest(unittest.TestCase):
    def test_marker_derivation_exact(self):
        twins, production = bot.twins_derive(
            "fixture.example", ENTRIES)
        self.assertEqual(
            {t["host"] for t in twins},
            {"dev.fixture.example",
             "staging.api.fixture.example",
             "api-dev.fixture.example",
             "qa.fixture.example"})
        markers = {t["host"]: t["marker"] for t in twins}
        self.assertEqual(markers["dev.fixture.example"],
                         "dev")
        self.assertEqual(
            markers["staging.api.fixture.example"], "staging")
        self.assertEqual(markers["api-dev.fixture.example"],
                         "dev")
        self.assertEqual(markers["qa.fixture.example"], "qa")
        self.assertIn("fixture.example", production)
        self.assertIn("api.fixture.example", production)
        self.assertNotIn("dev.fixture.example", production)

    def test_no_twins(self):
        twins, _ = bot.twins_derive(
            "fixture.example",
            [{"name_value": "www.fixture.example"}])
        self.assertEqual(twins, [])

    def test_foreign_names_ignored(self):
        twins, production = bot.twins_derive(
            "fixture.example",
            [{"name_value": "dev.other.example"}])
        self.assertEqual(twins, [])
        self.assertEqual(production, ["fixture.example"])


class CompareTest(unittest.TestCase):
    def test_missing_csp_hsts_exactly_two(self):
        diffs = bot.twins_compare(FULL, WEAK)
        self.assertEqual(len(diffs), 2)
        labels = {d["label"] for d in diffs}
        self.assertEqual(labels, {"CSP", "HSTS"})
        for d in diffs:
            self.assertEqual(d["kind"], "suite")
            self.assertIn("الإنتاجي يفرضها", d["text"])

    def test_identical_no_diffs(self):
        self.assertEqual(bot.twins_compare(FULL, FULL), [])

    def test_auth_signal_diff(self):
        prod = dict(FULL)
        prod["www-authenticate"] = ["Basic realm=x"]
        diffs = bot.twins_compare(prod, FULL)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["kind"], "auth")

    def test_cookie_signal_diff(self):
        twin = dict(FULL)
        twin["set-cookie"] = ["sid=1; HttpOnly"]
        diffs = bot.twins_compare(FULL, twin)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["kind"], "auth")


class CollectTest(unittest.TestCase):
    def test_fixture_pair(self):
        res = bot.twins_collect(
            "fixture.example", crtsh_entries=crtsh(ENTRIES),
            fetch=fixture_fetch())
        self.assertTrue(res["ok"])
        self.assertEqual(res["prod_suite"], 8)
        by_host = {t["host"]: t for t in res["twins"]}
        dev = by_host["dev.fixture.example"]
        self.assertTrue(dev["reachable"])
        self.assertEqual(
            {d["label"] for d in dev["diffs"]},
            {"CSP", "HSTS"})
        self.assertEqual(
            by_host["staging.api.fixture.example"]["diffs"],
            [])
        qa = by_host["qa.fixture.example"]
        self.assertFalse(qa["reachable"])

    def test_crtsh_failure_named(self):
        res = bot.twins_collect(
            "fixture.example",
            crtsh_entries=lambda domain: None,
            fetch=fixture_fetch())
        self.assertFalse(res["ok"])
        self.assertIn("crt.sh", res["text"])

    def test_production_down_no_comparison(self):
        res = bot.twins_collect(
            "fixture.example", crtsh_entries=crtsh(ENTRIES),
            fetch=fetch_factory({}))
        self.assertFalse(res["ok"])
        self.assertIn("الإنتاجي", res["text"])

    def test_no_twins_honest_zero(self):
        res = bot.twins_collect(
            "fixture.example",
            crtsh_entries=crtsh(
                [{"name_value": "www.fixture.example"}]),
            fetch=fixture_fetch())
        self.assertTrue(res["ok"])
        self.assertEqual(res["twins"], [])


class CardTest(unittest.TestCase):
    def test_card_diffs_and_silent(self):
        with mock.patch.object(bot, "_crtsh_entries",
                               crtsh(ENTRIES)), \
                mock.patch.object(bot, "_headers_fetch",
                                  fixture_fetch()):
            card = bot.twins_card_lookup("fixture.example")
        self.assertIn("dev.fixture.example", card)
        self.assertIn("بلا CSP بينما الإنتاجي يفرضها", card)
        self.assertIn("بلا HSTS بينما الإنتاجي يفرضها", card)
        self.assertIn("موجود في الشهادات، لا يردّ", card)
        self.assertIn("ليس", card)  # honesty framing present

    def test_card_no_twins(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                crtsh([{"name_value": "www.fixture.example"}])), \
                mock.patch.object(bot, "_headers_fetch",
                                  fixture_fetch()):
            card = bot.twins_card_lookup("fixture.example")
        self.assertIn("لا توائم", card)


class ExposureSectionTest(unittest.TestCase):
    def test_suite_diffs_ride_low(self):
        entries = [{"name_value": "dev.fixture.example"}]

        def headers_fetch(url, origin=None):
            host = url.split("://", 1)[1]
            hdrs = WEAK if host == "dev.fixture.example" \
                else dict(_v14.CLEAN_HEADERS)
            return {"status": 200, "final_url": url,
                    "headers": hdrs}
        deps = _v14.clean_deps(
            crtsh_entries=lambda domain: entries,
            headers_fetch=headers_fetch)
        data = bot.exposure_build("fixture.example",
                                  deps=deps)
        comps = [c for c in data["components"]
                 if c["category"] == "twins"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "twins"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["severity"], bot._SEV_LOW)
        self.assertIn("CSP", mine[0]["evidence"])
        self.assertIn("HSTS", mine[0]["evidence"])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("twins_card", datas)
        self.assertIn("👯", bot.TWINS_PROMPT)


if __name__ == "__main__":
    unittest.main()
