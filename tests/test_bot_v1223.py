"""Bot v12.23 breached-password checker (/pwned). HIBP
range API with k-anonymity: SHA-1 is computed locally,
ONLY the first 5 hex chars ever reach the fetch function,
and the suffix match is local. HARD RULES under test:
the password never appears in any reply on any path;
the fetch URL contains exactly the 5-char prefix;
HIBP padding entries (count 0) are not findings; an
unreachable HIBP yields an honest no-verdict card.
Unit tests use RECORDED range payloads only — no live
HIBP dependency."""
import hashlib
import io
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

# SHA-1("password") =
# 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8 (public vector)
RECORDED_RANGE_5BAA6 = (
    "003CD215739D7C1B2218670D26F81408237:2\n"
    "003D68EB55068C33ACE09247EE4C639306B:29\n"
    "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\n"
    "1FDBC0A0F9A09E42A7E5A2B1C8D3E4F5A6B:0\n")

SECRET_PW = "Sup3rSecretTest!23"


def _digest(pw):
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()


def _range_without(pw, extra_lines=()):
    """A recorded-style range payload for pw's prefix that
    does NOT contain pw's suffix."""
    lines = ["A" * 35 + ":3", "B" * 35 + ":17"]
    lines.extend(extra_lines)
    return "\n".join(lines)


class CheckTest(unittest.TestCase):
    def test_known_vector_found_with_count(self):
        seen = []

        def fetch(prefix):
            seen.append(prefix)
            return RECORDED_RANGE_5BAA6

        res = bot.pwned_check("password", fetch=fetch)
        self.assertTrue(res["found"])
        self.assertEqual(res["count"], 9545824)
        self.assertEqual(seen, ["5BAA6"])

    def test_prefix_only_transmitted(self):
        seen = []
        digest = _digest(SECRET_PW)

        def fetch(prefix):
            seen.append(prefix)
            return _range_without(SECRET_PW)

        bot.pwned_check(SECRET_PW, fetch=fetch)
        self.assertEqual(seen, [digest[:5]])
        self.assertEqual(len(seen[0]), 5)
        self.assertNotIn(SECRET_PW, seen[0])
        self.assertNotIn(digest, seen[0])
        self.assertNotIn(digest[5:], seen[0])

    def test_clean_when_suffix_absent(self):
        res = bot.pwned_check(
            SECRET_PW,
            fetch=lambda p: _range_without(SECRET_PW))
        self.assertFalse(res["found"])
        self.assertEqual(res["count"], 0)

    def test_padding_zero_count_is_not_a_finding(self):
        digest = _digest(SECRET_PW)
        payload = _range_without(
            SECRET_PW,
            extra_lines=[digest[5:] + ":0"])
        res = bot.pwned_check(SECRET_PW,
                              fetch=lambda p: payload)
        self.assertFalse(res["found"])

    def test_parse_robustness(self):
        counts = bot._pwned_parse(
            "abc:5\n\nno-colon-here\nDEF:xyz\n"
            "  GHI : 42 \n")
        self.assertEqual(counts.get("ABC"), 5)
        self.assertNotIn("DEF", counts)
        self.assertEqual(counts.get("GHI"), 42)


class FetchContractTest(unittest.TestCase):
    def test_fetch_url_is_prefix_only(self):
        captured = {}

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.close()

        def fake_open(req, timeout=None):
            captured["url"] = req.full_url
            return Resp(b"AAAA:1\n")

        with mock.patch.object(bot.urllib.request, "urlopen",
                               fake_open):
            body = bot._pwned_fetch("5BAA6")
        self.assertEqual(
            captured["url"],
            "https://api.pwnedpasswords.com/range/5BAA6")
        self.assertIn("AAAA", body)

    def test_fetch_rejects_bad_prefix(self):
        with self.assertRaises(ValueError):
            bot._pwned_fetch("5BAA61")
        with self.assertRaises(ValueError):
            bot._pwned_fetch("password")


class NoEchoTest(unittest.TestCase):
    def test_found_card_never_echoes(self):
        digest = _digest(SECRET_PW)
        payload = "\n".join(
            ["C" * 35 + ":9", digest[5:] + ":12345"])
        card = bot.pwned_card(SECRET_PW,
                              fetch=lambda p: payload)
        self.assertNotIn(SECRET_PW, card)
        self.assertNotIn(digest, card)
        self.assertIn("12,345 مرة", card)
        self.assertIn("احذف رسالتك", card)

    def test_clean_card_never_echoes(self):
        card = bot.pwned_card(
            SECRET_PW,
            fetch=lambda p: _range_without(SECRET_PW))
        self.assertNotIn(SECRET_PW, card)
        self.assertIn("لم تظهر هذه الكلمة", card)
        self.assertIn("لا يعني أنها قوية", card)
        self.assertIn("احذف رسالتك", card)

    def test_error_card_never_echoes(self):
        def boom(prefix):
            raise ConnectionError("down")

        card = bot.pwned_card(SECRET_PW, fetch=boom)
        self.assertNotIn(SECRET_PW, card)
        self.assertIn("لا حكم على هذه الكلمة", card)
        self.assertIn("احذف رسالتك", card)

    def test_prompt_has_delete_instruction(self):
        self.assertIn("احذف", bot.PWNED_PROMPT)
        self.assertIn("k-anonymity", bot.PWNED_PROMPT)

    def test_too_long_rejected_without_echo(self):
        card = bot.pwned_card("x" * 201 + SECRET_PW)
        self.assertNotIn(SECRET_PW, card)
        self.assertIn("❌", card)

    def test_wiring(self):
        buttons = {(b["text"], b["callback_data"])
                   for row in bot.MAIN_KB["inline_keyboard"]
                   for b in row}
        self.assertIn(("🔑 كشف اختراق كلمات المرور",
                       "pwned_check"), buttons)
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("كشف اختراق كلمات المرور",
                      bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
