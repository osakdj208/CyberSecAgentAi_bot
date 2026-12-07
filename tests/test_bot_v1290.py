"""Tests for bot v12.90 — «🗂️ فرز
الملفات المشبوهة بالتجزئة» (/filetriage),
expert-list stage E10: suspicious-file
hash triage. HASH LOOKUP ONLY: an uploaded
file is hashed locally (temp file, always
deleted — the v12.79 discipline) and only
hex digests ever reach the two lookup legs
(MalwareBazaar, abuse.ch — no key;
VirusTotal — only with the owner's
VT_API_KEY in the service env). A pasted
hash is validated by length + charset.
«Not found» is «غير معروف في هذه القواعد»,
never «آمن». Nothing is stored.

Fixtures carry INDEPENDENTLY hand-computed
expectations: the empty-string and
«hello world» digest triples are the
published values; the EICAR test string's
MD5/SHA-256 are its published values; the
MalwareBazaar/VirusTotal payloads are the
documented shapes with scripted counts
(VT malicious report: 40 malicious +
2 suspicious + 20 harmless + 8 undetected
+ 3 type-unsupported = 73 engines).
"""
import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 901001
CHAT = 907777

EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EMPTY_SHA1 = ("da39a3ee5e6b4b0d3255bfef956018"
              "90afd80709")
EMPTY_SHA256 = ("e3b0c44298fc1c149afbf4c8996fb924"
                "27ae41e4649b934ca495991b7852b855")
HELLO_MD5 = "5eb63bbbe01eeed093cb22bb8f5acdc3"
HELLO_SHA1 = ("2aae6c35c94fcfb415dbe95f408b9ce9"
              "1ee846ed")
HELLO_SHA256 = ("b94d27b9934d3e08a52e52d7da7dabfa"
                "c484efe37a5380ee9088f7ace2efcde9")

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-"
         b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA256 = ("275a021bbfb6489e54d471899f7db9d1"
                "663fc695ec2fe2a2c4538aabf651fd0f")

VT_KEY = "synthetic-vt-key-for-tests"


@contextlib.contextmanager
def vt_env(key):
    old = os.environ.get("VT_API_KEY")
    if key is None:
        os.environ.pop("VT_API_KEY", None)
    else:
        os.environ["VT_API_KEY"] = key
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("VT_API_KEY", None)
        else:
            os.environ["VT_API_KEY"] = old


def mb_known(tags=None):
    return (200, {"query_status": "ok", "data": [{
        "sha256_hash": EICAR_SHA256,
        "file_type": "txt",
        "signature": "EICAR-Test-File",
        "first_seen": "2020-05-01 12:34:56",
        "tags": (tags if tags is not None
                 else ["eicar", "test-file"])}]})


def mb_notfound(_h):
    return (200, {"query_status": "hash_not_found"})


def mb_down(_h):
    return (None, None)


def vt_report_malicious(_h, _k):
    return (200, {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": 40, "suspicious": 2,
            "harmless": 20, "undetected": 8,
            "timeout": 0, "confirmed-timeout": 0,
            "failure": 0, "type-unsupported": 3},
        "popular_threat_classification": {
            "suggested_threat_label":
                "trojan.test/eicar"}}}})


def vt_report_suspicious(_h, _k):
    return (200, {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": 0, "suspicious": 3,
            "harmless": 50, "undetected": 10}}}})


def vt_report_clean(_h, _k):
    return (200, {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": 0, "suspicious": 0,
            "harmless": 60, "undetected": 10}}}})


def vt_notfound(_h, _k):
    return (404, {"error": {"code": "NotFoundError"}})


def vt_down(_h, _k):
    return (None, None)


# ------------------------------------------------ hash parsing

class ParseHashTest(unittest.TestCase):

    def test_md5_uppercase_lowered(self):
        kind, value = bot.filetriage_parse_hash(
            EICAR_MD5.upper())
        self.assertEqual(kind, "MD5")
        self.assertEqual(value, EICAR_MD5)

    def test_sha1(self):
        kind, value = bot.filetriage_parse_hash(
            HELLO_SHA1)
        self.assertEqual((kind, value),
                         ("SHA-1", HELLO_SHA1))

    def test_sha256_with_wrapping_whitespace(self):
        wrapped = (HELLO_SHA256[:32] + " \n"
                   + HELLO_SHA256[32:])
        kind, value = bot.filetriage_parse_hash(
            "  " + wrapped + " ")
        self.assertEqual((kind, value),
                         ("SHA-256", HELLO_SHA256))

    def test_refusals(self):
        for bad in ("", "   ", "xyz",
                    "a" * 48, "g" * 32,
                    "z" * 64, "44d88612fea8",
                    None):
            with self.assertRaises(ValueError):
                bot.filetriage_parse_hash(bad)


# ------------------------------------------------ digests + facts

class DigestTest(unittest.TestCase):

    def test_empty_triple(self):
        facts = bot.filetriage_file_facts(b"")
        self.assertEqual(facts["size"], 0)
        self.assertEqual(facts["digests"], {
            "md5": EMPTY_MD5, "sha1": EMPTY_SHA1,
            "sha256": EMPTY_SHA256})

    def test_hello_world_triple(self):
        facts = bot.filetriage_file_facts(
            b"hello world")
        self.assertEqual(facts["size"], 11)
        self.assertEqual(facts["digests"], {
            "md5": HELLO_MD5, "sha1": HELLO_SHA1,
            "sha256": HELLO_SHA256})

    def test_eicar_digests(self):
        facts = bot.filetriage_file_facts(EICAR)
        self.assertEqual(facts["size"], 68)
        self.assertEqual(
            facts["digests"]["md5"], EICAR_MD5)
        self.assertEqual(
            facts["digests"]["sha256"],
            EICAR_SHA256)
        self.assertEqual(
            facts["digests"]["sha1"],
            hashlib.sha1(EICAR).hexdigest())


class TempTracker:
    def __init__(self):
        self.paths = []
        self._real = tempfile.mkstemp

    def __call__(self, *a, **k):
        fd, path = self._real(*a, **k)
        self.paths.append(path)
        return fd, path

    def assert_all_gone(self, case):
        case.assertTrue(self.paths)
        for path in self.paths:
            case.assertFalse(
                os.path.exists(path), path)


class TempDeletionTest(unittest.TestCase):

    def test_temp_deleted_on_success(self):
        tracker = TempTracker()
        with mock.patch.object(
                bot.tempfile, "mkstemp", tracker):
            facts = bot.filetriage_file_facts(
                EICAR)
        self.assertEqual(facts["size"], 68)
        tracker.assert_all_gone(self)

    def test_temp_deleted_on_hash_failure(self):
        class Boom:
            def update(self, _chunk):
                raise RuntimeError("boom")

            def hexdigest(self):
                return "x"

        tracker = TempTracker()
        with mock.patch.object(
                bot.tempfile, "mkstemp", tracker), \
                mock.patch.object(
                    bot, "_ft_new_hashers",
                    lambda: {"md5": Boom(),
                             "sha1": Boom(),
                             "sha256": Boom()}):
            with self.assertRaises(RuntimeError):
                bot.filetriage_file_facts(EICAR)
        tracker.assert_all_gone(self)


# ------------------------------------------------ type guess

def make_zip(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in names:
            zf.writestr(name, "x")
    return buf.getvalue()


class GuessTypeTest(unittest.TestCase):

    def test_pe(self):
        self.assertIn(
            "PE", bot.filetriage_guess_type(
                b"MZ" + b"\x00" * 64))

    def test_elf(self):
        self.assertIn(
            "ELF", bot.filetriage_guess_type(
                b"\x7fELF\x02\x01\x01\x00"))

    def test_macho(self):
        self.assertIn(
            "Mach-O", bot.filetriage_guess_type(
                b"\xcf\xfa\xed\xfe" + b"\x00" * 8))
        self.assertIn(
            "Mach-O fat",
            bot.filetriage_guess_type(
                b"\xca\xfe\xba\xbe" + b"\x00" * 8))

    def test_pdf(self):
        self.assertIn(
            "PDF", bot.filetriage_guess_type(
                b"%PDF-1.7\nrest"))

    def test_zip_plain(self):
        label = bot.filetriage_guess_type(
            make_zip(["a.txt", "b.bin"]))
        self.assertIn("ZIP", label)
        self.assertNotIn("APK", label)

    def test_zip_apk(self):
        label = bot.filetriage_guess_type(
            make_zip(["AndroidManifest.xml",
                      "classes.dex"]))
        self.assertIn("APK", label)

    def test_script(self):
        self.assertIn(
            "سكربت", bot.filetriage_guess_type(
                b"#!/bin/sh\necho hi\n"))

    def test_text(self):
        self.assertIn(
            "نص", bot.filetriage_guess_type(
                b"just some plain text\n"))

    def test_unknown(self):
        self.assertIn(
            "غير معروف",
            bot.filetriage_guess_type(
                bytes(range(256))))


# ------------------------------------------------ MalwareBazaar

class MbLookupTest(unittest.TestCase):

    def test_known_exact_fields(self):
        tags = [f"tag{i}" for i in range(10)]
        out = bot.filetriage_mb_lookup(
            EICAR_SHA256, fetch=lambda h: mb_known(tags))
        self.assertEqual(out["state"], "known")
        self.assertEqual(out["signature"],
                         "EICAR-Test-File")
        self.assertEqual(out["file_type"], "txt")
        self.assertEqual(out["first_seen"],
                         "2020-05-01")
        self.assertEqual(len(out["tags"]), 8)
        self.assertEqual(out["tags_total"], 10)

    def test_known_without_signature(self):
        payload = (200, {"query_status": "ok",
                         "data": [{"file_type":
                                   "exe"}]})
        out = bot.filetriage_mb_lookup(
            "a" * 64, fetch=lambda h: payload)
        self.assertEqual(out["state"], "known")
        self.assertIsNone(out["signature"])

    def test_notfound(self):
        out = bot.filetriage_mb_lookup(
            "a" * 64, fetch=mb_notfound)
        self.assertEqual(out["state"], "notfound")

    def test_transport_failure(self):
        out = bot.filetriage_mb_lookup(
            "a" * 64, fetch=mb_down)
        self.assertEqual(out["state"], "error")

    def test_unexpected_status_is_error(self):
        out = bot.filetriage_mb_lookup(
            "a" * 64,
            fetch=lambda h: (200, {
                "query_status": "illegal_hash"}))
        self.assertEqual(out["state"], "error")

    def test_fetch_raising_is_error(self):
        def boom(_h):
            raise RuntimeError("net down")

        out = bot.filetriage_mb_lookup(
            "a" * 64, fetch=boom)
        self.assertEqual(out["state"], "error")


# ------------------------------------------------ VirusTotal

class VtLookupTest(unittest.TestCase):

    def test_unconfigured_never_calls_fetch(self):
        calls = []

        def spy(h, k):
            calls.append((h, k))
            return vt_report_malicious(h, k)

        with vt_env(None):
            out = bot.filetriage_vt_lookup(
                EICAR_SHA256, fetch=spy)
        self.assertEqual(out["state"],
                         "unconfigured")
        self.assertEqual(calls, [])

    def test_empty_token_forces_unconfigured(self):
        calls = []

        def spy(h, k):
            calls.append((h, k))
            return (200, {})

        with vt_env(VT_KEY):
            out = bot.filetriage_vt_lookup(
                EICAR_SHA256, spy, "")
        self.assertEqual(out["state"],
                         "unconfigured")
        self.assertEqual(calls, [])

    def test_report_malicious_exact(self):
        with vt_env(VT_KEY):
            out = bot.filetriage_vt_lookup(
                EICAR_SHA256,
                fetch=vt_report_malicious)
        self.assertEqual(out["state"], "report")
        self.assertEqual(out["malicious"], 40)
        self.assertEqual(out["suspicious"], 2)
        self.assertEqual(out["total"], 73)
        self.assertEqual(out["label"],
                         "trojan.test/eicar")

    def test_report_clean_counts(self):
        with vt_env(VT_KEY):
            out = bot.filetriage_vt_lookup(
                "b" * 64, fetch=vt_report_clean)
        self.assertEqual(out["state"], "report")
        self.assertEqual(out["malicious"], 0)
        self.assertEqual(out["suspicious"], 0)
        self.assertEqual(out["total"], 70)
        self.assertIsNone(out["label"])

    def test_notfound(self):
        with vt_env(VT_KEY):
            out = bot.filetriage_vt_lookup(
                "b" * 64, fetch=vt_notfound)
        self.assertEqual(out["state"], "notfound")

    def test_error_states(self):
        with vt_env(VT_KEY):
            self.assertEqual(
                bot.filetriage_vt_lookup(
                    "b" * 64, fetch=vt_down)
                ["state"], "error")
            self.assertEqual(
                bot.filetriage_vt_lookup(
                    "b" * 64,
                    fetch=lambda h, k: (500, {}))
                ["state"], "error")


# ------------------------------------------------ verdicts

class VerdictTest(unittest.TestCase):

    def collect(self, mb_fetch, vt_fetch,
                with_key):
        with vt_env(VT_KEY if with_key else None):
            return bot.filetriage_collect(
                EICAR_SHA256, mb_fetch=mb_fetch,
                vt_fetch=vt_fetch)

    def test_mb_known_is_malicious(self):
        out = self.collect(
            lambda h: mb_known(), None, False)
        self.assertEqual(out["verdict"],
                         "malicious")

    def test_vt_malicious_is_malicious(self):
        out = self.collect(
            mb_notfound, vt_report_malicious, True)
        self.assertEqual(out["verdict"],
                         "malicious")

    def test_vt_suspicious_only(self):
        out = self.collect(
            mb_notfound, vt_report_suspicious,
            True)
        self.assertEqual(out["verdict"],
                         "suspicious")

    def test_unknown_when_mb_answers_only(self):
        out = self.collect(mb_notfound, None,
                           False)
        self.assertEqual(out["verdict"],
                         "unknown")

    def test_unknown_when_vt_clean_report(self):
        out = self.collect(
            mb_notfound, vt_report_clean, True)
        self.assertEqual(out["verdict"],
                         "unknown")

    def test_unresolved_when_nobody_answers(self):
        out = self.collect(mb_down, None, False)
        self.assertEqual(out["verdict"],
                         "unresolved")

    def test_unresolved_when_both_fail(self):
        out = self.collect(mb_down, vt_down, True)
        self.assertEqual(out["verdict"],
                         "unresolved")


# ------------------------------------------------ cards

class CardTest(unittest.TestCase):

    def test_hash_card_unknown(self):
        with vt_env(None):
            card = bot.filetriage_card_from_hash(
                "MD5", EICAR_MD5, mb_fetch=mb_notfound)
        self.assertIn("بصمة ملصوقة", card)
        self.assertIn(f"MD5: {EICAR_MD5}", card)
        self.assertIn("غير موجودة في قاعدتهم",
                      card)
        self.assertIn("غير مهيّأة", card)
        self.assertIn("غير معروف في هذه القواعد",
                      card)
        self.assertIn("ليس حكم أمان", card)
        self.assertNotIn("✅", card)

    def test_hash_card_known(self):
        with vt_env(None):
            card = bot.filetriage_card_from_hash(
                "SHA-256", EICAR_SHA256,
                mb_fetch=lambda h: mb_known())
        self.assertIn("EICAR-Test-File", card)
        self.assertIn("معروف كخبيث", card)
        self.assertIn("2020-05-01", card)

    def test_upload_card_full(self):
        with vt_env(VT_KEY):
            card = bot.filetriage_card_from_upload(
                EICAR, "evil.exe",
                mb_fetch=lambda h: mb_known(),
                vt_fetch=vt_report_malicious)
        self.assertIn("ملف «evil.exe»", card)
        self.assertIn("68B", card)
        self.assertIn("نص — محتوى نصي", card)
        self.assertIn(
            f"SHA-256: {EICAR_SHA256}", card)
        self.assertIn(f"MD5: {EICAR_MD5}", card)
        self.assertIn("40 خبيث + 2 مشبوه "
                      "من أصل 73 محرّكاً", card)
        self.assertIn("trojan.test/eicar", card)
        self.assertIn("لم يُرفع الملف إلى أي "
                      "خدمة", card)
        self.assertIn("معروف كخبيث", card)

    def test_upload_card_unknown(self):
        with vt_env(None):
            card = bot.filetriage_card_from_upload(
                b"hello world", "note.txt",
                mb_fetch=mb_notfound)
        self.assertIn(
            f"SHA-256: {HELLO_SHA256}", card)
        self.assertIn("غير معروف في هذه القواعد",
                      card)
        self.assertIn("ليس حكم أمان", card)


# ------------------------------------------------ privacy

class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *a):
        return self._real.__exit__(*a)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


class PrivacyTest(unittest.TestCase):

    def test_cards_touch_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with vt_env(None), \
                mock.patch.object(bot, "db", spy_db):
            bot.filetriage_card_from_hash(
                "MD5", EICAR_MD5,
                mb_fetch=mb_notfound)
            bot.filetriage_card_from_upload(
                EICAR, "x.bin",
                mb_fetch=mb_notfound)
        self.assertEqual(log, [])

    def test_lookup_args_are_hex_only(self):
        calls = []

        def mb_spy(h):
            calls.append(("mb", h))
            return (200, {
                "query_status": "hash_not_found"})

        def vt_spy(h, k):
            calls.append(("vt", h, k))
            return (404, None)

        with vt_env(VT_KEY):
            bot.filetriage_card_from_upload(
                EICAR, "evil.exe",
                mb_fetch=mb_spy, vt_fetch=vt_spy)
        self.assertEqual(
            calls, [("mb", EICAR_SHA256),
                    ("vt", EICAR_SHA256, VT_KEY)])
        for call in calls:
            for arg in call[1:]:
                self.assertIsInstance(arg, str)
        self.assertNotIn(EICAR, [c for call in calls
                                  for c in call])


# ------------------------------------------------ handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        bot.send = fake_send
        bot.send_long = fake_long
        env = mock.patch.dict(os.environ)
        env.start()
        self._env = env
        os.environ.pop("VT_API_KEY", None)
        mb = mock.patch.object(
            bot, "_ft_mb_fetch", mb_notfound)
        mb.start()
        self._mb = mb

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        self._mb.stop()
        self._env.stop()
        bot.STATE.clear()

    def msg(self, text=None, doc=None):
        m = {"chat": {"id": CHAT},
             "from": {"id": USER}}
        if text is not None:
            m["text"] = text
        if doc is not None:
            m["document"] = doc
        return m

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_bare_command_opens_step(self):
        bot.handle_message(self.msg("/filetriage"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "filetriage_await_input")
        self.assertTrue(any(
            "فرز الملفات المشبوهة" in t
            for t in self.texts()))

    def test_button_opens_step(self):
        self.cb("filetriage_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "filetriage_await_input")

    def test_one_shot_hash(self):
        bot.handle_message(self.msg(
            "/filetriage " + EICAR_SHA256))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "غير معروف في هذه القواعد" in t
            for t in self.texts()))

    def test_one_shot_garbage_refused(self):
        bot.handle_message(self.msg(
            "/filetriage not-a-hash"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "ليست بصمة صالحة" in t
            for t in self.texts()))

    def test_step_accepts_pasted_hash(self):
        bot.handle_message(self.msg("/filetriage"))
        bot.handle_message(self.msg(EICAR_MD5))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            f"MD5: {EICAR_MD5}" in t
            for t in self.texts()))

    def test_step_bad_text_keeps_step(self):
        bot.handle_message(self.msg("/filetriage"))
        bot.handle_message(self.msg("مرحبا"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "filetriage_await_input")
        self.assertTrue(any(
            "ليست بصمة صالحة" in t
            for t in self.texts()))

    def test_step_accepts_document(self):
        bot.handle_message(self.msg("/filetriage"))
        doc = {"file_id": "fid1",
               "file_name": "evil.exe",
               "file_size": len(EICAR)}
        with mock.patch.object(
                bot, "download_app_bytes",
                lambda fid: EICAR):
            bot.handle_message(self.msg(doc=doc))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            f"SHA-256: {EICAR_SHA256}" in t
            for t in self.texts()))

    def test_step_oversize_document_keeps_step(self):
        bot.handle_message(self.msg("/filetriage"))
        doc = {"file_id": "fid2",
               "file_name": "big.bin",
               "file_size": 21 * 1024 * 1024}
        bot.handle_message(self.msg(doc=doc))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "filetriage_await_input")
        self.assertTrue(any(
            "يتجاوز حد التحليل" in t
            for t in self.texts()))

    def test_step_download_failure_keeps_step(self):
        bot.handle_message(self.msg("/filetriage"))
        doc = {"file_id": "fid3",
               "file_name": "x.bin",
               "file_size": 10}

        def boom(_fid):
            raise RuntimeError("telegram down")

        with mock.patch.object(
                bot, "download_app_bytes", boom):
            bot.handle_message(self.msg(doc=doc))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "filetriage_await_input")
        self.assertTrue(any(
            "تعذّر تنزيل الملف" in t
            for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.100")

    def test_catalog_item(self):
        self.assertIn(
            "(89) فرز الملفات المشبوهة",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("filetriage_card", callbacks)

    def test_prompt_states_hash_only(self):
        self.assertIn("لا يُرفع", bot.FILETRIAGE_PROMPT)
        self.assertIn("20MB", bot.FILETRIAGE_PROMPT)


if __name__ == "__main__":
    unittest.main()
