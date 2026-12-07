"""Bot v12.40 — «🌑 ظلال DNS» (/shadows + /exposure
sections). Fabricated raw-DoH resolver only: one ghost
(all-NXDOMAIN), one dangling CNAME (target NXDOMAIN),
one private-IP answer, healthy controls (plain A, a
CNAME chain that resolves) silent. Death verdicts
require DNS status evidence: a failed lookup or a
SERVFAIL is «unknown», and the status-less plain
adapter degrades names to unverifiable — never dead.
The /exposure section rides dangling MED, ghosts and
private answers LOW, in the capped shadows category."""
import importlib.util
import os
import sys
import tempfile
import unittest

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

ENTRIES = [
    {"name_value": "shadow.example\nwww.shadow.example"},
    {"name_value": "app.shadow.example"},
    {"name_value": "ghost.shadow.example"},
    {"name_value": "legacy.shadow.example"},
    {"name_value": "vpn.shadow.example"},
]

ANSWERS = {
    ("shadow.example", "A"): (0, ["93.184.216.34"]),
    ("www.shadow.example", "A"): (0, ["93.184.216.34"]),
    ("app.shadow.example", "CNAME"):
        (0, ["app.hosting.example."]),
    ("app.hosting.example", "A"): (0, ["93.184.216.35"]),
    ("legacy.shadow.example", "CNAME"):
        (0, ["deadsvc.example.net."]),
    ("vpn.shadow.example", "A"): (0, ["192.168.1.10"]),
}
KNOWN = {"shadow.example", "www.shadow.example",
         "app.shadow.example", "app.hosting.example",
         "legacy.shadow.example", "vpn.shadow.example"}


def doh(name, rtype):
    key = (name, rtype)
    if key in ANSWERS:
        status, answers = ANSWERS[key]
        return {"status": status, "answers": list(answers)}
    if name in KNOWN:
        return {"status": 0, "answers": []}
    return {"status": 3, "answers": []}


def doh_clean(name, rtype):
    if rtype == "A":
        return {"status": 0, "answers": ["93.184.216.34"]}
    return {"status": 0, "answers": []}


class CollectTest(unittest.TestCase):
    def test_three_flagged_controls_silent(self):
        res = bot.shadows_collect(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=doh)
        self.assertTrue(res["ok"])
        self.assertEqual(res["names_total"], 6)
        self.assertEqual(res["ghosts"],
                         ["ghost.shadow.example"])
        self.assertEqual(len(res["dangling"]), 1)
        d = res["dangling"][0]
        self.assertEqual(d["name"], "legacy.shadow.example")
        self.assertEqual(d["target"], "deadsvc.example.net")
        self.assertEqual(d["reason"], "nxdomain")
        self.assertEqual(res["private"],
                         [{"name": "vpn.shadow.example",
                           "ips": ["192.168.1.10"]}])
        self.assertEqual(res["unknown"], 0)

    def test_clean_fixture_three_zeros(self):
        res = bot.shadows_collect(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=doh_clean)
        self.assertEqual(res["ghosts"], [])
        self.assertEqual(res["dangling"], [])
        self.assertEqual(res["private"], [])

    def test_lookup_failure_is_unknown_not_ghost(self):
        def flaky(name, rtype):
            if name == "ghost.shadow.example":
                return None
            return doh(name, rtype)
        res = bot.shadows_collect(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=flaky)
        self.assertEqual(res["ghosts"], [])
        self.assertGreaterEqual(res["unknown"], 1)

    def test_servfail_is_unknown_not_dead(self):
        def servfail(name, rtype):
            if name == "ghost.shadow.example":
                return {"status": 2, "answers": []}
            return doh(name, rtype)
        res = bot.shadows_collect(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=servfail)
        self.assertEqual(res["ghosts"], [])
        self.assertGreaterEqual(res["unknown"], 1)

    def test_crtsh_failure_named(self):
        res = bot.shadows_collect(
            "shadow.example",
            crtsh_entries=lambda d: None, doh=doh)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّر الاستعلام من crt.sh",
                      res["text"])

    def test_private_ip_parser(self):
        ips = bot._shadows_private_ips(
            ["192.168.0.5", "93.184.216.34",
             "hosting.example"],
            ["::1", "2606:2800:220:1:248:1893:25c8:1946",
             "10.0.0.9"])
        self.assertEqual(ips, ["192.168.0.5", "::1",
                               "10.0.0.9"])
        # documentation ranges are NOT internal
        # addressing (documented decision): no flag
        self.assertEqual(bot._shadows_private_ips(
            ["203.0.113.10", "198.51.100.7",
             "192.0.2.9"]), [])
        # CGNAT shared space and ULA are internal
        self.assertEqual(bot._shadows_private_ips(
            ["100.64.1.1"], ["fd00::5"]),
            ["100.64.1.1", "fd00::5"])

    def test_target_no_address_reason(self):
        def doh2(name, rtype):
            if name == "empty.example.net":
                return {"status": 0, "answers": []}
            return {"status": 0, "answers": []}
        state, reason = bot._shadows_target_state(
            "empty.example.net", doh2)
        self.assertEqual(state, "dangling")
        self.assertEqual(reason, "no-address")


class CardTest(unittest.TestCase):
    def test_card_three_sections(self):
        card = bot.shadows_card_lookup(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=doh)
        self.assertIn("🌑 ظلال DNS — shadow.example", card)
        self.assertIn("👻 ghost.shadow.example", card)
        self.assertIn("legacy.shadow.example ← "
                      "deadsvc.example.net", card)
        self.assertIn("vpn.shadow.example ← 192.168.1.10",
                      card)
        self.assertNotIn("www.shadow.example ←", card)

    def test_card_clean_zeros(self):
        card = bot.shadows_card_lookup(
            "shadow.example",
            crtsh_entries=lambda d: ENTRIES, doh=doh_clean)
        self.assertIn("لا مضيفات شبح", card)
        self.assertIn("لا سجلات معلّقة", card)
        self.assertIn("لا أسماء تحلّ إلى عناوين", card)


class ExposureSectionTest(unittest.TestCase):
    def test_sections_ride_with_severities(self):
        deps = _v14.clean_deps(
            crtsh_entries=lambda domain: ENTRIES,
            doh_raw=doh)
        data = bot.exposure_build("shadow.example",
                                  deps=deps)
        comps = [c for c in data["components"]
                 if c["category"] == "shadows"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "shadows"]
        sevs = sorted(f["severity"] for f in mine)
        self.assertEqual(sevs, sorted(
            [bot._SEV_MED, bot._SEV_LOW, bot._SEV_LOW]))
        titles = " ".join(f["title"] for f in mine)
        self.assertIn("مضيفات شبح", titles)
        self.assertIn("سجل CNAME معلّق", titles)
        self.assertIn("بعنوان خاص", titles)

    def test_statusless_adapter_no_death_verdicts(self):
        # clean_deps' plain doh_query hides DNS status:
        # names degrade to unverifiable — no findings.
        deps = _v14.clean_deps(
            crtsh_entries=lambda domain: ENTRIES)
        data = bot.exposure_build("shadow.example",
                                  deps=deps)
        mine = [f for f in data["findings"]
                if f["category"] == "shadows"]
        self.assertEqual(mine, [])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("shadows_card", datas)
        self.assertIn("🌑", bot.SHADOWS_PROMPT)


if __name__ == "__main__":
    unittest.main()
