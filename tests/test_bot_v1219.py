"""Bot v12.19 hostname-label secrets: a section inside
/exposure only. Every discovered hostname's labels are
scanned with (a) the 25 secret families and (b) a
token-shape heuristic (long hex / mixed-case token >= 20
chars, or credential vocabulary adjacent to a long
string). Hostnames are public in certificate-transparency
logs, so an embedded credential is exposed by
construction. Findings join the "secrets" scoring
category; the matched label is rendered MASKED only —
including in the finding's host attribution, so the full
label never reaches the report. Benign names (api, mail,
dev, long plain words) stay silent."""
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

FAKE_AKIA_LABEL = "AKIA" + "QW7KX9Z2M4P8R1T6"   # 20 chars
HEX_LABEL = "a1b2c3d4e5f6a7b8c9d0"              # 20 hex
TOKEN_LABEL = "Ab3dEf5hIj7kLm9nOp1q"            # 20 mixed
VOCAB_LABEL = "api-a1b2c3d4e5f6a7b8"            # vocab + tail


class LabelScanTest(unittest.TestCase):
    def test_family_hit_in_label(self):
        out = bot.hostname_label_findings(
            FAKE_AKIA_LABEL + ".example.com")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], bot._SEV_HIGH)
        self.assertIn("داخل اسم مضيف", out[0]["type"])

    def test_hex_label_heuristic(self):
        out = bot.hostname_label_findings(
            HEX_LABEL + ".example.com")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], bot._SEV_LOW)
        self.assertIn("سداسي", out[0]["type"])

    def test_token_label_heuristic(self):
        out = bot.hostname_label_findings(
            TOKEN_LABEL + ".example.com")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], bot._SEV_LOW)

    def test_vocab_label_heuristic(self):
        out = bot.hostname_label_findings(
            VOCAB_LABEL + ".example.com")
        self.assertEqual(len(out), 1)
        self.assertIn("مفردة اعتماد", out[0]["type"])

    def test_benign_names_silent(self):
        for host in ("api.example.com", "mail.example.com",
                     "dev.example.com", "www.example.com",
                     "superlonghostnamefortesting.example.com",
                     "my-company-website.example.com",
                     "token-based-auth.example.com"):
            self.assertEqual(bot.hostname_label_findings(host),
                             [], host)

    def test_masking_full_label_never_rendered(self):
        out = bot.hostname_label_findings(
            FAKE_AKIA_LABEL + ".example.com")
        blob = repr(out)
        self.assertNotIn(FAKE_AKIA_LABEL, blob)
        self.assertIn(bot._mask_secret(FAKE_AKIA_LABEL), blob)
        self.assertTrue(out[0]["host"].startswith(
            bot._mask_secret(FAKE_AKIA_LABEL)))


class ExposureIntegrationTest(unittest.TestCase):
    def test_section_scores_inside_secrets_category(self):
        import test_bot_v1214 as v14
        entries = [{"name_value": FAKE_AKIA_LABEL
                                  + ".clean.example",
                    "common_name": FAKE_AKIA_LABEL
                                   + ".clean.example"}]
        deps = v14.clean_deps(crtsh_entries=lambda d: entries)
        data = bot.exposure_build("clean.example", deps=deps)
        hits = [f for f in data["findings"]
                if "داخل اسم مضيف" in f["title"]]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["category"], "secrets")
        self.assertEqual(hits[0]["severity"], bot._SEV_HIGH)
        self.assertEqual(data["score"], 90)
        comp = [c for c in data["components"]
                if c["category"] == "hostnames"]
        self.assertTrue(comp and comp[0]["ok"])
        text = bot.exposure_report("clean.example", deps=deps)
        self.assertNotIn(FAKE_AKIA_LABEL, text)
        # the lowercased selected-host form is redacted too:
        # a flagged label is masked in host lists and
        # headings, not only inside its own finding
        self.assertNotIn(FAKE_AKIA_LABEL.lower(), text)
        self.assertIn("أسماء المضيفات نفسها", text)

    def test_benign_fixture_scores_unchanged(self):
        import test_bot_v1215 as v15
        data = bot.exposure_build(
            "fixture.example",
            deps=v15.fixture_deps([]))
        self.assertEqual(data["score"], 63)
        self.assertFalse(any(
            "اسم مضيف" in f["title"] for f in data["findings"]))


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_mentions_section(self):
        self.assertIn("(29) أسرار أسماء النطاقات",
                      bot.CATALOG_NOTE)
        self.assertEqual(
            bot._EXPOSURE_CATEGORY_LABELS["hostnames"],
            "أسرار أسماء النطاقات")


if __name__ == "__main__":
    unittest.main()
