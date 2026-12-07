"""Bot v12.8 secrets leak card:
(1) a 15-family regex pattern set over publicly served files
    (homepage + same-host JS only, capped), each family with an
    Arabic label, a severity, and a remediation line;
(2) placeholder values (example/dummy/your-/test/changeme/fake/
    demo/sample/xxxx) are excluded by rule;
(3) values are masked at capture (first 4 + last 4) — the full
    value never appears in a finding, a card, or storage;
(4) detection only: nothing here uses or tests a found key.
All network access is mocked; nothing here touches the internet.
All sample secrets below are FAKE fixtures invented for this suite."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

# FAKE fixture values, one per pattern family. Each is assembled
# from fragments so no complete token-shaped literal sits in this
# file (hosting secret scanners flag token-shaped strings even
# when they are invented fixtures).
FAKE = {
    "aws_id": "AKIA" + "K7X9P2QW8ZRT4MNB",
    "aws_secret": "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY" + "QW8ZRT4MNB",
    "private_key": "-----BEGIN RSA PRIVATE KEY-----",
    "stripe_secret": "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc",
    "stripe_pub": "pk_live_" + "TYooMQauvdEDq54NiTphI7jx",
    "github": "ghp_" + "Ab3dEf5hIj7kLm9nOp1qRs3tUv5wXy7zAb3d",
    "slack": "xoxb-" + "274839201847-2748392018473-" + "Ab3dEf5hIj7kLm9nOp1q",
    "sendgrid": ("SG." + "Ab3dEf5hIj7kLm9nOp1qRs" + "."
                 + "Ab3dEf5hIj7kLm9nOp1qRs3tUv5wXy7z" + "Ab3dEf5hIj7"),
    "db_uri": "mongodb://dbuser:Sup3rPassw0rd@db.internal.net:27017/appdb",
    "google": "AIza" + "SyD8f3kLm9nOp1qRs3tUv5wXy7zAb3dEf5h",
    "jwt": ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "."
            + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ" + "."
            + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"),
    "twilio": "SK" + "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "mailgun": "key-" + "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "auth_basic": "dXNlcjpwYXNzd29yZA==",
    "generic_key": "Zx9Qw8Er7Ty6Ui5Op4As3Df2",
    "generic_pw": "M9n8b7v6c5x4z3l2k1j0h",
}

SAMPLES = {
    "aws_id": f'var k = "{FAKE["aws_id"]}";',
    "aws_secret": f'aws_secret_access_key = "{FAKE["aws_secret"]}"',
    "private_key": FAKE["private_key"] + "\nMIIEowIBAAKCAQEA…",
    "stripe_secret": f'const s = "{FAKE["stripe_secret"]}";',
    "stripe_pub": f'const p = "{FAKE["stripe_pub"]}";',
    "github": f'token = "{FAKE["github"]}"',
    "slack": f'slack = "{FAKE["slack"]}"',
    "sendgrid": f'sg = "{FAKE["sendgrid"]}"',
    "db_uri": f'const url = "{FAKE["db_uri"]}";',
    "google": f'apiKey: "{FAKE["google"]}"',
    "jwt": f'const t = "{FAKE["jwt"]}";',
    "twilio": f'twilioKey = "{FAKE["twilio"]}"',
    "mailgun": f'mg = "{FAKE["mailgun"]}"',
    "auth_header": f'Authorization: "Basic {FAKE["auth_basic"]}"',
    "generic": f'api_key = "{FAKE["generic_key"]}"',
    "generic_pw": f'password: "{FAKE["generic_pw"]}"',
}


def scan(text):
    return bot.secrets_scan_text(text, "fixture.js")


class PatternFamiliesTest(unittest.TestCase):
    def test_each_family_detected(self):
        for name, snippet in SAMPLES.items():
            with self.subTest(family=name):
                found = scan(snippet)
                self.assertTrue(found, f"no finding for {name}")
                self.assertTrue(found[0]["fix"])
                self.assertTrue(found[0]["type"])

    def test_pattern_family_count(self):
        self.assertEqual(len(bot._SECRET_PATTERNS), 25)

    def test_aws_id_high_severity(self):
        found = scan(SAMPLES["aws_id"])
        self.assertEqual(found[0]["severity"], bot._SEV_HIGH)
        self.assertIn("AWS", found[0]["type"])

    def test_stripe_pub_is_low(self):
        found = scan(SAMPLES["stripe_pub"])
        self.assertEqual(found[0]["severity"], bot._SEV_LOW)

    def test_generic_password_is_high(self):
        found = scan(SAMPLES["generic_pw"])
        self.assertEqual(found[0]["severity"], bot._SEV_HIGH)
        self.assertIn("password", found[0]["type"])

    def test_auth_basic_is_high(self):
        found = scan(SAMPLES["auth_header"])
        self.assertEqual(found[0]["severity"], bot._SEV_HIGH)

    def test_line_number_reported(self):
        text = "var a = 1;\nvar b = 2;\n" + SAMPLES["aws_id"]
        found = scan(text)
        self.assertEqual(found[0]["line"], 3)

    def test_specific_family_wins_over_generic(self):
        # An sk_live_ value assigned to api_key is ONE finding,
        # labelled Stripe — the generic family must not duplicate it.
        found = scan(f'api_key = "{FAKE["stripe_secret"]}"')
        self.assertEqual(len(found), 1)
        self.assertIn("Stripe", found[0]["type"])

    def test_firebase_context_label(self):
        text = ('const firebaseConfig = { apiKey: "%s" };'
                % FAKE["google"])
        found = scan(text)
        self.assertTrue(any("Firebase" in f["type"] for f in found))

    def test_mixed_fixture(self):
        text = "\n".join(SAMPLES.values())
        found = scan(text)
        self.assertGreaterEqual(len(found), 14)
        types = " | ".join(f["type"] for f in found)
        for needle in ("AWS", "Stripe", "GitHub", "Slack",
                       "SendGrid", "Twilio", "Mailgun", "JWT"):
            self.assertIn(needle, types)


class PlaceholderExclusionTest(unittest.TestCase):
    PLACEHOLDERS = [
        'api_key = "your-api-key-here-123"',
        'api_key = "sk_live_example1234567890abcd"',
        'password = "changeme123456"',
        'api_key = "xxxxxxxxxxxx"',
        'secret = "dummy-value-987654"',
        'auth_token = "demo-token-12345678"',
        'var k = "AKIAIOSFODNN7EXAMPLE";',   # AWS docs sample key
        'api_key = "test_key_1234567890"',
        'api_key = "sample-api-key-12345"',
        'client_secret = "fake-secret-value-123"',
        'password = "undefined"',
        'api_key = "aaaaaaaaaaaaaaaa"',
    ]

    def test_placeholders_never_reported(self):
        for snippet in self.PLACEHOLDERS:
            with self.subTest(snippet=snippet[:40]):
                self.assertEqual(scan(snippet), [])


class MaskingTest(unittest.TestCase):
    def test_mask_shape(self):
        self.assertEqual(bot._mask_secret(FAKE["aws_id"]), "AKIA…4MNB")
        self.assertEqual(bot._mask_secret(FAKE["stripe_secret"]),
                         "sk_l…p7dc")

    def test_findings_never_carry_raw_value(self):
        text = "\n".join(SAMPLES.values())
        blob = repr(scan(text))
        for raw in FAKE.values():
            self.assertNotIn(raw, blob)

    def test_card_never_shows_raw_value(self):
        home = ('<html><script src="/app.js"></script>'
                f'<script>var g = "{FAKE["google"]}";</script></html>')
        pages = {
            "https://fixture.example/": home,
            "https://fixture.example/app.js":
                f'var s = "{FAKE["stripe_secret"]}";',
        }

        def fake_fetch(url):
            return {"final_url": url, "status": 200,
                    "body": pages[url]}

        with mock.patch.object(bot, "_secrets_fetch", fake_fetch):
            card = bot.secrets_card_lookup("https://fixture.example/")
        for raw in (FAKE["google"], FAKE["stripe_secret"]):
            self.assertNotIn(raw, card)
        self.assertIn(bot._mask_secret(FAKE["stripe_secret"]), card)
        self.assertIn("كشف تسرّب المفاتيح", card)
        self.assertIn("لا يجرّب أي مفتاح", card)


class CardFlowTest(unittest.TestCase):
    def test_zero_findings_honest_state(self):
        pages = {"https://plain.example":
                 "<html><body>hello</body></html>"}

        def fake_fetch(url):
            return {"final_url": url, "status": 200,
                    "body": pages[url]}

        with mock.patch.object(bot, "_secrets_fetch", fake_fetch):
            card = bot.secrets_card_lookup("plain.example")
        self.assertIn("لا تسرّب ظاهر", card)
        self.assertIn("الملفات المفحوصة: 1", card)

    def test_same_host_only_and_file_cap(self):
        scripts = ['<script src="/js/f%d.js"></script>' % i
                   for i in range(20)]
        scripts.append('<script src="https://evil.other.net/x.js">'
                       '</script>')
        home = "<html>" + "".join(scripts) + "</html>"
        calls = []

        def fake_fetch(url):
            calls.append(url)
            body = home if url.endswith("/") else "var ok = 1;"
            return {"final_url": url, "status": 200, "body": body}

        with mock.patch.object(bot, "_secrets_fetch", fake_fetch):
            bot.secrets_card_lookup("https://cap.example/")
        js_calls = [c for c in calls if c.endswith(".js")]
        same_host = [c for c in js_calls if "cap.example" in c]
        self.assertEqual(len(same_host), bot._SECRETS_MAX_FILES)
        # v12.17 widened the scope on purpose: the one
        # cross-origin script IS fetched now (under the
        # separate external cap), where v12.8 skipped it.
        ext = [c for c in js_calls if "evil.other.net" in c]
        self.assertEqual(ext, ["https://evil.other.net/x.js"])

    def test_failed_homepage_is_honest_error(self):
        def boom(url):
            raise OSError("no route")

        with mock.patch.object(bot, "_secrets_fetch", boom):
            card = bot.secrets_card_lookup("down.example")
        self.assertIn("لا فحص ولا تخمين", card)

    def test_invalid_target_rejected(self):
        card = bot.secrets_card_lookup("not a host!!")
        self.assertTrue(card.startswith("❌"))


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [data for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row
                     for data in [btn["callback_data"]]]
        self.assertIn("secrets_card", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99128},
                                "from": {"id": 99128},
                                "text": "/secrets"})
        self.assertEqual(bot.STATE[99128]["step"],
                         "secrets_await_target")
        self.assertTrue(any("كشف تسرّب المفاتيح" in t for t in sent))
        bot.STATE.pop(99128, None)


if __name__ == "__main__":
    unittest.main()
