"""Bot v12.43 — client PDF report: the exposure
collect rendered as a shaped-Arabic PDF document.
Recorded exposure_build fixtures (dirty + all-failed)
drive the real renderer; pypdf extraction asserts the
Arabic survives shaped (extraction returns
presentation forms in logical order, so assertions
compare against arabic_reshaper.reshape() of the
original strings). Handler flow is exercised with
send/send_document patched."""
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
os.environ.setdefault("ENGINE_API_TOKEN", "test-token")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import arabic_reshaper  # noqa: E402
from pypdf import PdfReader  # noqa: E402

import bot  # noqa: E402

FAKE_DO = "dop_v1_" + "0123456789abcdef" * 4
MASKED_DO = "dop_…cdef"


def _finding(category, host, severity, title,
             source="قياس مباشر", evidence="دليل مقنّع",
             fix="أصلح السبب الجذري"):
    return {"category": category, "host": host,
            "severity": severity, "title": title,
            "source": source, "evidence": evidence,
            "fix": fix}


def _component(category, host, ok, error=None, notes=()):
    return {"category": category,
            "label": bot._EXPOSURE_CATEGORY_LABELS[category],
            "host": host, "ok": ok, "error": error,
            "notes": list(notes)}


def dirty_data():
    findings = []
    for i in range(4):
        findings.append(_finding(
            "secrets", "fixture.example", bot._SEV_HIGH,
            f"سرّ مكشوف في ملف جافاسكربت {i}",
            evidence=f"القيمة: {MASKED_DO}"))
    for i in range(3):
        findings.append(_finding(
            "headers", "fixture.example", bot._SEV_MED,
            f"غياب ترويسة حماية {i}"))
    for i in range(4):
        findings.append(_finding(
            "tls", "api.fixture.example", bot._SEV_LOW,
            f"ملاحظة TLS رقم {i}"))
    for i in range(2):
        findings.append(_finding(
            "apimap", "fixture.example", bot._SEV_INFO,
            f"نقطة نهاية موثّقة {i}"))
    components = [
        _component("secrets", "fixture.example", True),
        _component("headers", "fixture.example", True),
        _component("ghleaks", "fixture.example", False,
                   "تعذّر الوصول إلى الفهرس"),
        _component("tls", "api.fixture.example", True),
    ]
    return {"domain": "fixture.example",
            "hosts": ["fixture.example",
                      "api.fixture.example"],
            "wildcard": False, "discovery_failed": False,
            "components": components,
            "failed_components": [components[2]],
            "findings": findings, "infos": ["معلومة إضافية"],
            "host_ips": {}, "reputation": [],
            "label_redactions": [],
            "clean_hosts": [], "score": 50,
            "per_category": {"secrets": 40, "headers": 15,
                             "tls": 8},
            "partial": True, "elapsed": 42}


def failed_data():
    components = [
        _component("secrets", "fixture.example", False,
                   "انقطع الاتصال"),
        _component("ghleaks", "fixture.example", False,
                   "تعذّر الوصول إلى الفهرس"),
    ]
    return {"domain": "fixture.example",
            "hosts": ["fixture.example"],
            "wildcard": False, "discovery_failed": True,
            "components": components,
            "failed_components": components,
            "findings": [], "infos": [], "host_ips": {},
            "reputation": [], "label_redactions": [],
            "clean_hosts": [], "score": 100,
            "per_category": {}, "partial": True,
            "elapsed": 3}


def _extract(pdf_bytes):
    reader = PdfReader(io.BytesIO(pdf_bytes))
    text = "\n".join(page.extract_text() or ""
                     for page in reader.pages)
    return reader, text


def shaped(s):
    return arabic_reshaper.reshape(s)


class PdfRenderTest(unittest.TestCase):
    def _doc(self, data):
        with mock.patch.object(bot, "exposure_build",
                               lambda domain, deps=None: data):
            return bot.pdf_report_document("fixture.example")

    def test_document_ok_pages_and_size(self):
        doc = self._doc(dirty_data())
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["data"].startswith(b"%PDF"))
        self.assertEqual(doc["filename"],
                         "exposure-report-fixture.example.pdf")
        reader, _text = _extract(doc["data"])
        self.assertGreaterEqual(len(reader.pages), 2)
        self.assertGreater(len(doc["data"]), 5000)
        self.assertLess(len(doc["data"]), 2_000_000)

    def test_arabic_survives_shaped(self):
        doc = self._doc(dirty_data())
        _reader, text = _extract(doc["data"])
        for needle in ("تقرير الانكشاف الشامل",
                       "نتائج عالية الخطورة",
                       "نتائج متوسطة الخطورة",
                       "سرّ مكشوف في ملف جافاسكربت",
                       "مكوّنات تعذّرت",
                       "ملاحظة الصدق"):
            self.assertIn(shaped(needle), text, needle)
        self.assertIn("fixture.example", text)
        self.assertIn("50", text)
        # the failed component is named: its Arabic label
        # and its Latin brand both survive (extraction
        # orders the mixed line's runs visually, so the
        # two parts are asserted separately)
        self.assertIn(shaped("تسرّبات"), text)
        self.assertIn("GitHub", text)

    def test_masked_value_only_never_raw(self):
        doc = self._doc(dirty_data())
        _reader, text = _extract(doc["data"])
        self.assertNotIn(FAKE_DO, text)

    def test_failed_collect_still_renders(self):
        doc = self._doc(failed_data())
        self.assertTrue(doc["ok"])
        reader, text = _extract(doc["data"])
        self.assertGreaterEqual(len(reader.pages), 1)
        self.assertIn(shaped("لا نتائج انكشاف"), text)
        self.assertIn(shaped("كشف المفاتيح"), text)
        self.assertIn(shaped("تسرّبات"), text)
        self.assertIn("GitHub", text)

    def test_invalid_domain(self):
        doc = bot.pdf_report_document("not a domain!!")
        self.assertFalse(doc["ok"])
        self.assertIn("❌", doc["text"])


_CLEAN_PROBE = {
    "host": "x",
    "default": {"ok": True, "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256},
    "protocols": {"TLS 1.0": {"status": "rejected"},
                  "TLS 1.1": {"status": "rejected"},
                  "TLS 1.2": {"status": "enabled"},
                  "TLS 1.3": {"status": "enabled"}},
    "cert": {"expired": False, "not_yet_valid": False,
             "name_mismatch": False, "self_signed": False,
             "key_type": "EC", "key_bits": 256},
    "verify": {"ok": True},
    "hsts": {"ok": True, "present": True,
             "value": "max-age=31536000"},
}
_CLEAN_AUDIT = {
    "domain": "x", "mx_failed": False, "mx": ["mx.example"],
    "txt_failed": False,
    "spf": {"state": "present", "verdict": "ok",
            "record": "v=spf1 -all"},
    "dmarc": {"state": "present", "policy": "reject",
              "pct": 100, "record": "v=DMARC1; p=reject"},
    "dkim": {"found": ["google"], "checked": 14,
             "failed": False},
    "mta_sts": True, "tls_rpt": True,
}
_CLEAN_HEADERS = {
    "content-security-policy": [
        "default-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'self'; "
        "base-uri 'self'"],
    "strict-transport-security": [
        "max-age=31536000; includeSubDomains"],
    "x-content-type-options": ["nosniff"],
    "x-frame-options": ["DENY"],
    "referrer-policy": ["strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=()"],
    "cross-origin-opener-policy": ["same-origin"],
}


def clean_deps():
    return {
        "crtsh_entries": lambda domain: [
            {"name_value": "api.fixture.example",
             "common_name": "fixture.example"}],
        "secrets_fetch": lambda url: {
            "final_url": url, "status": 200,
            "body": "<html>ok</html>"},
        "exposed_fetch": lambda url: {
            "final_url": url, "status": 404, "body": b"nf"},
        "headers_fetch": lambda url, origin=None: {
            "status": 200, "final_url": url,
            "headers": dict(_CLEAN_HEADERS)},
        "gh_sg_fetch": lambda q: [],
        "gh_grep_fetch": lambda q: [],
        "archive_cdx_fetch": lambda domain: [],
        "archive_avail_fetch": lambda original: None,
        "archive_cap_fetch": lambda ts, original: "",
        "tls_probe": lambda host: dict(_CLEAN_PROBE),
        "tech_fetch": lambda url: {
            "final_url": url, "status": 200, "headers": {},
            "cookies": "", "body": ""},
        "email_data": lambda domain: dict(_CLEAN_AUDIT),
        "doh_query": lambda name, rtype: [],
        "doh_txt": lambda name: [],
        "doh_raw": lambda name, rtype: {
            "status": 0, "answers": []},
        "ip_light": lambda ip: {
            "ip": ip, "ok": True, "owner": "Fixture",
            "asn": "AS64500", "kind": "استضافة",
            "hits": [], "checked": [], "agree": True,
            "error": None},
        "takeover_fetch": lambda host: {
            "status": 404, "body": "not found"},
        "cert_light": lambda host: {"days_left": 90},
        "errors_fetch": lambda url: {
            "final_url": url, "status": 404, "headers": {},
            "body": "Not Found"},
        "buckets_fetch": lambda url: {
            "status": 404,
            "body": "<Error><Code>NoSuchBucket</Code>"
                    "</Error>",
            "error": None},
        "osv_fetch": lambda eco, name, version: {},
        "kev_fetch": lambda: [],
    }


class PdfRealBuildTest(unittest.TestCase):
    def test_real_exposure_build_flows_into_pdf(self):
        doc = bot.pdf_report_document(
            "fixture.example", deps=clean_deps())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["report"]["domain"],
                         "fixture.example")
        reader, text = _extract(doc["data"])
        self.assertGreaterEqual(len(reader.pages), 1)
        self.assertIn(shaped("تقرير الانكشاف الشامل"), text)
        self.assertIn("fixture.example", text)


class PdfHandlerTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("pdfreport_card", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None:
                sent.append(text)):
            bot.handle_message({"chat": {"id": 99143},
                                "from": {"id": 99143},
                                "text": "/pdfreport"})
        self.assertEqual(bot.STATE[99143]["step"],
                         "pdfreport_await_domain")
        self.assertTrue(any("PDF" in t for t in sent))
        bot.STATE.pop(99143, None)

    def _fake_doc(self, text):
        return {"ok": True, "domain": "fixture.example",
                "filename": "exposure-report-fixture.example.pdf",
                "data": b"%PDF-fake",
                "report": {"score": 73, "partial": False}}

    def test_state_flow_sends_document(self):
        sent, docs = [], []
        bot.STATE[99144] = {"step": "pdfreport_await_domain"}
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None:
                sent.append(text)), \
                mock.patch.object(
                    bot, "send_document",
                    lambda chat_id, filename, data,
                    caption=None: docs.append(
                        (filename, data, caption))), \
                mock.patch.object(
                    bot, "pdf_report_document",
                    self._fake_doc):
            bot.handle_message({"chat": {"id": 99144},
                                "from": {"id": 99144},
                                "text": "fixture.example"})
        self.assertEqual(len(docs), 1)
        self.assertTrue(docs[0][0].endswith(".pdf"))
        self.assertTrue(docs[0][1].startswith(b"%PDF"))
        self.assertTrue(any("73/100" in t for t in sent))
        bot.STATE.pop(99144, None)

    def test_state_flow_send_failure_is_honest(self):
        sent = []
        bot.STATE[99145] = {"step": "pdfreport_await_domain"}

        def boom(chat_id, filename, data, caption=None):
            raise OSError("telegram down")

        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None:
                sent.append(text)), \
                mock.patch.object(bot, "send_document", boom), \
                mock.patch.object(
                    bot, "pdf_report_document",
                    self._fake_doc):
            bot.handle_message({"chat": {"id": 99145},
                                "from": {"id": 99145},
                                "text": "fixture.example"})
        self.assertTrue(any("تعذّر إرسال" in t for t in sent))
        bot.STATE.pop(99145, None)


if __name__ == "__main__":
    unittest.main()
