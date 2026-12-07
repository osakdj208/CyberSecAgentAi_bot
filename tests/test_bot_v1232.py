"""Bot v12.32 — «تدقيق JWT الجنائي» (extends /jwt).
Tokens are minted IN-TEST with real HMAC signatures:
one signed with a dictionary word must hit 🔴 (the
matched public word is the finding); one signed with
a random 32-byte secret must miss with the honest
"not proof of strength" line; alg=none stays 🔴;
RS256 is out of dictionary scope and a clean RS256
token keeps ZERO legacy flags (the v12.6 contract);
kid is informational only; jku/x5u raise the 🟠
external-key flag; masking invariants hold — the full
token, its signature segment and non-hit dictionary
words never appear on the card."""
import base64
import hashlib
import hmac
import json
import os
import secrets as std_secrets
import sys
import tempfile
import time
import unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
           "HS512": hashlib.sha512}


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def mint(header, payload, secret=None, alg="HS256"):
    head = b64url(json.dumps(header).encode())
    body = b64url(json.dumps(payload).encode())
    if secret is None:
        return f"{head}.{body}."
    sig = hmac.new(secret, f"{head}.{body}".encode(),
                   DIGESTS[alg]).digest()
    return f"{head}.{body}.{b64url(sig)}"


def future_payload(**over):
    now = int(time.time())
    payload = {"sub": "u1", "iat": now, "exp": now + 3600}
    payload.update(over)
    return payload


class DictionaryTest(unittest.TestCase):
    def test_dictionary_documented_size(self):
        words = bot._JWT_WEAK_SECRETS
        self.assertEqual(len(words), 57)
        self.assertEqual(len(set(words)), 57)
        for known in ("secret", "your-256-bit-secret",
                      "changeme", "keyboard cat"):
            self.assertIn(known, words)


class WeakSecretTest(unittest.TestCase):
    def test_hit_hs256_dictionary_word(self):
        tok = mint({"alg": "HS256", "typ": "JWT"},
                   future_payload(), b"secret")
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "hit")
        self.assertEqual(info["forensic"]["weak_word"],
                         "secret")
        self.assertTrue(any("يطابق سرّاً شائعاً" in f
                            for f in info["flags"]))
        card = bot.jwt_card_lookup(tok)
        self.assertIn("🔴", card)
        self.assertIn("«secret»", card)
        self.assertIn("التدقيق الجنائي", card)

    def test_hit_hs512_other_word(self):
        tok = mint({"alg": "HS512"},
                   future_payload(),
                   "your-256-bit-secret".encode(), "HS512")
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "hit")
        self.assertEqual(info["forensic"]["weak_word"],
                         "your-256-bit-secret")

    def test_miss_random_32byte_secret(self):
        strong = std_secrets.token_bytes(32)
        tok = mint({"alg": "HS256"}, future_payload(),
                   strong)
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "miss")
        self.assertFalse(any("يطابق سرّاً شائعاً" in f
                             for f in info["flags"]))
        self.assertEqual(info["flags"], [])
        card = bot.jwt_card_lookup(tok)
        self.assertIn("لا يعني أن السرّ قوي", card)
        # non-hit dictionary words are never dumped
        self.assertNotIn("keyboard cat", card)
        self.assertNotIn("hunter2", card)

    def test_wrong_signature_is_a_miss_not_a_hit(self):
        tok = mint({"alg": "HS256"}, future_payload(),
                   b"secret")
        head, body, _sig = tok.split(".")
        forged = f"{head}.{body}.{b64url(b'x' * 32)}"
        info = bot.jwt_analyze(forged)
        self.assertEqual(info["forensic"]["weak_state"],
                         "miss")


class AlgScopeTest(unittest.TestCase):
    def test_alg_none(self):
        tok = mint({"alg": "none"}, future_payload(), None)
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "none_alg")
        self.assertTrue(any("alg=none" in f
                            for f in info["flags"]))

    def test_rs256_out_of_scope_zero_flags(self):
        tok = mint({"alg": "RS256", "typ": "JWT"},
                   future_payload(), None)
        head, body = tok.split(".")[:2]
        tok = f"{head}.{body}.{b64url(b'fakesig')}"
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "not_hmac")
        self.assertEqual(info["flags"], [])

    def test_empty_signature_hs(self):
        tok = mint({"alg": "HS256"}, future_payload(), None)
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["forensic"]["weak_state"],
                         "empty")


class HeaderAuditTest(unittest.TestCase):
    def test_kid_informational_only(self):
        strong = std_secrets.token_bytes(32)
        tok = mint({"alg": "HS256", "kid": "../../etc/passwd"},
                   future_payload(), strong)
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["flags"], [])
        lines = "\n".join(info["forensic"]["lines"])
        self.assertIn("kid", lines)
        self.assertIn("حقن عبر kid", lines)

    def test_jku_external_flag(self):
        strong = std_secrets.token_bytes(32)
        tok = mint({"alg": "HS256",
                    "jku": "https://evil.example/keys.json"},
                   future_payload(), strong)
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("مصدر خارجي" in f
                            for f in info["flags"]))
        self.assertTrue(any("evil.example" in f
                            for f in info["flags"]))

    def test_x5u_external_flag(self):
        strong = std_secrets.token_bytes(32)
        tok = mint({"alg": "HS256",
                    "x5u": "https://keys.other.example/c.pem"},
                   future_payload(), strong)
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("x5u" in f
                            for f in info["flags"]))

    def test_x5c_note(self):
        strong = std_secrets.token_bytes(32)
        tok = mint({"alg": "HS256", "x5c": ["MIIBszCCARmg"]},
                   future_payload(), strong)
        info = bot.jwt_analyze(tok)
        lines = "\n".join(info["forensic"]["lines"])
        self.assertIn("x5c", lines)


class MaskingTest(unittest.TestCase):
    def test_token_and_signature_never_on_card(self):
        tok = mint({"alg": "HS256"}, future_payload(),
                   b"secret")
        card = bot.jwt_card_lookup(tok)
        self.assertNotIn(tok, card)
        self.assertNotIn(tok.split(".")[2], card)
        self.assertIn(tok[:10] + "…", card)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_prompt_mentions_forensic(self):
        self.assertIn("جنائي", bot.JWT_PROMPT)


if __name__ == "__main__":
    unittest.main()
