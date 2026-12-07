"""Tests for bot v12.79 — «📱 عائلة تحليل
التطبيقات» (/apkdiff + /apkdeep + /ipa),
stage S5: the stronger-sibling family for
app files a user uploads about his own app.

The APK side is pinned against a STUBBED
androguard (the engine suite's established
pattern): FakeAppAPK reads a fixture spec
JSON + a text manifest out of the synthetic
APK zip itself, so the bot's own manifest
DOM walk — exported inference, intent-filter
surface, tri-state flags — is genuinely
exercised, as are the zip inventory and the
dex-string endpoint extraction, which run
on the real zip bytes. The IPA side is pure
stdlib, so its fixtures are fully real:
a zip carrying a plistlib-written
Info.plist, a synthetic mobileprovision
(XML plist embedded in junk CMS bytes), and
a Mach-O-magic executable.

Hand-computed fixture deltas (old -> new):
permissions +CAMERA (dangerous, verdict),
exported +.ShareActivity (open, verdict)
/ -.LegacyActivity, native libs +libnew.so
/ -libold.so, endpoints
+https://api.myservice.dev/v2
- http://legacy.myservice.dev/x, and
usesCleartextTraffic absent -> true
(verdict). The temp-file contract is
pinned on both paths: every temp file the
family creates is gone after success AND
after failure."""
import datetime
import io
import json
import os
import plistlib
import sys
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 791001
CHAT = 797791

# ------------------------------------------------ fixtures: APK

OLD_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application android:label="Example">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
    </activity>
    <activity android:name=".LegacyActivity" android:exported="true"/>
    <service android:name=".SyncService"/>
  </application>
</manifest>"""

NEW_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application android:label="Example" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
    </activity>
    <activity android:name=".ShareActivity" android:exported="true"/>
    <service android:name=".SyncService"/>
  </application>
</manifest>"""

OLD_SPEC = {
    "package": "com.example.app", "app_name": "Example",
    "version_name": "1.0", "version_code": "100",
    "min_sdk": "24", "target_sdk": "34",
    "main_activity": ".MainActivity",
    "permissions": ["android.permission.INTERNET",
                    "android.permission.ACCESS_NETWORK_STATE"],
    "manifest_xml": OLD_MANIFEST,
}
NEW_SPEC = {
    "package": "com.example.app", "app_name": "Example",
    "version_name": "2.0", "version_code": "200",
    "min_sdk": "24", "target_sdk": "34",
    "main_activity": ".MainActivity",
    "permissions": ["android.permission.INTERNET",
                    "android.permission.ACCESS_NETWORK_STATE",
                    "android.permission.CAMERA"],
    "manifest_xml": NEW_MANIFEST,
}
OLD_DEX = (b"\x00\x01https://api.myservice.dev/v1\x00"
           b"http://legacy.myservice.dev/x\x00noise")
NEW_DEX = (b"\x00\x01https://api.myservice.dev/v1\x00"
           b"https://api.myservice.dev/v2\x00noise")

DEEP_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.deep">
  <application android:debuggable="true" android:allowBackup="false" android:networkSecurityConfig="@xml/nsc">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.com"/>
        <data android:scheme="myapp"/>
      </intent-filter>
    </activity>
    <activity android:name=".InternalActivity" android:exported="false">
      <intent-filter><action android:name="com.example.INTERNAL"/></intent-filter>
    </activity>
    <provider android:name=".DataProvider" android:exported="true" android:permission="com.example.permission.READ"/>
  </application>
</manifest>"""

DEEP_SPEC = {
    "package": "com.example.deep", "app_name": "Deep",
    "version_name": "4.2", "version_code": "420",
    "min_sdk": "24", "target_sdk": "34",
    "main_activity": ".MainActivity",
    "permissions": ["android.permission.INTERNET",
                    "android.permission.RECORD_AUDIO"],
    "manifest_xml": DEEP_MANIFEST,
    "cert": {"subject": "CN=Deep Dev", "issuer": "CN=Deep Dev",
             "sha256": "AB CD EF 01 23 45",
             "not_after": "2030-01-01 00:00:00+00:00"},
}
DEEP_DEX = b"\x00https://api.deepservice.dev/v9\x00"


class _FakeCert:
    def __init__(self, spec):
        self.subject = SimpleNamespace(
            human_friendly=spec["subject"])
        self.issuer = SimpleNamespace(
            human_friendly=spec["issuer"])
        self.sha256_fingerprint = spec["sha256"]
        self.not_valid_after_utc = spec["not_after"]
        self.not_valid_after = spec["not_after"]


class FakeAppAPK:
    """Stubbed androguard APK: per-file facts ride inside the
    synthetic APK itself (fixture_spec.json + manifest_xml),
    so each fixture file carries its own identity."""

    def __init__(self, data, raw=False):
        z = zipfile.ZipFile(io.BytesIO(data))
        self._spec = json.loads(
            z.read("fixture_spec.json").decode("utf-8"))

    def get_package(self):
        return self._spec["package"]

    def get_app_name(self):
        return self._spec.get("app_name")

    def get_androidversion_name(self):
        return self._spec.get("version_name")

    def get_androidversion_code(self):
        return self._spec.get("version_code")

    def get_min_sdk_version(self):
        return self._spec.get("min_sdk")

    def get_target_sdk_version(self):
        return self._spec.get("target_sdk")

    def get_main_activity(self):
        return self._spec.get("main_activity")

    def get_permissions(self):
        return list(self._spec.get("permissions", []))

    def get_activities(self):
        return list(self._spec.get("activities", []))

    def get_services(self):
        return list(self._spec.get("services", []))

    def get_receivers(self):
        return list(self._spec.get("receivers", []))

    def get_providers(self):
        return list(self._spec.get("providers", []))

    def get_android_manifest_xml(self):
        if self._spec.get("manifest_broken"):
            raise RuntimeError("axml unreadable")
        from lxml import etree
        return etree.fromstring(
            self._spec["manifest_xml"].encode("utf-8"))

    def get_certificates(self):
        cert = self._spec.get("cert")
        return [_FakeCert(cert)] if cert else []


def make_apk(spec, dex=b"", libs=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x00\x01\x02")
        z.writestr("fixture_spec.json",
                   json.dumps(spec).encode("utf-8"))
        if dex:
            z.writestr("classes.dex", dex)
        for lib in libs:
            z.writestr(lib, b"\x7fELF")
    return buf.getvalue()


OLD_BYTES = make_apk(
    OLD_SPEC, dex=OLD_DEX,
    libs=["lib/arm64-v8a/libcore.so", "lib/arm64-v8a/libold.so"])
NEW_BYTES = make_apk(
    NEW_SPEC, dex=NEW_DEX,
    libs=["lib/arm64-v8a/libcore.so", "lib/arm64-v8a/libnew.so"])
DEEP_BYTES = make_apk(DEEP_SPEC, dex=DEEP_DEX)


def patched_parser():
    return mock.patch.object(bot, "_app_apk_class",
                             lambda: FakeAppAPK)


# ------------------------------------------------ fixtures: IPA

def _provision_blob():
    prov = {
        "Name": "Demo Dev Profile", "AppIDName": "Demo",
        "TeamIdentifier": ["TEAM123456"],
        "TeamName": "Example Team",
        "CreationDate": datetime.datetime(2026, 1, 1),
        "ExpirationDate": datetime.datetime(2027, 6, 30),
        "Platform": ["iOS"],
        "ProvisionedDevices": ["00008030-001234567890ABCD"],
        "Entitlements": {
            "application-identifier":
                "TEAM123456.com.example.demo",
            "get-task-allow": True,
            "com.apple.developer.team-identifier": "TEAM123456",
            "keychain-access-groups": ["TEAM123456.*"]}}
    return (b"\x30\x82\x04\x00CMS-JUNK-BYTES"
            + plistlib.dumps(prov) + b"\x00\x00TRAIL")


def make_ipa(with_provision=True):
    info = {
        "CFBundleIdentifier": "com.example.demo",
        "CFBundleName": "Demo",
        "CFBundleDisplayName": "Demo App",
        "CFBundleShortVersionString": "3.1",
        "CFBundleVersion": "310",
        "CFBundleExecutable": "Demo",
        "MinimumOSVersion": "15.0",
        "CFBundleURLTypes": [{
            "CFBundleURLName": "com.example.demo",
            "CFBundleURLSchemes": ["demoapp",
                                   "demoapp-secure"]}],
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {
                "insecure.example.com": {
                    "NSExceptionAllowsInsecureHTTPLoads": True}}}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist",
                   plistlib.dumps(info))
        z.writestr("Payload/Demo.app/Demo",
                   b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        z.writestr(
            "Payload/Demo.app/Frameworks/"
            "Alamofire.framework/Alamofire",
            b"\xcf\xfa\xed\xfe")
        if with_provision:
            z.writestr(
                "Payload/Demo.app/embedded.mobileprovision",
                _provision_blob())
    return buf.getvalue()


IPA_BYTES = make_ipa()
IPA_NOPROV_BYTES = make_ipa(with_provision=False)


# ------------------------------------------------ temp tracker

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
            case.assertFalse(os.path.exists(path), path)


# ------------------------------------------------ APK facts

class ApkFactsTests(unittest.TestCase):

    def test_old_facts(self):
        with patched_parser():
            facts = bot._apk_facts(OLD_BYTES)
        self.assertEqual(facts["package"], "com.example.app")
        self.assertEqual(facts["version_name"], "1.0")
        self.assertEqual(facts["permissions"], [
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.INTERNET"])
        self.assertEqual(facts["dangerous_permissions"], [])
        self.assertEqual(
            {c["name"] for c in facts["exported"]},
            {".MainActivity", ".LegacyActivity"})
        self.assertEqual(facts["native_libs"], [
            "lib/arm64-v8a/libcore.so",
            "lib/arm64-v8a/libold.so"])
        self.assertEqual(facts["native_abis"], ["arm64-v8a"])
        self.assertEqual(facts["endpoints"], [
            "http://legacy.myservice.dev/x",
            "https://api.myservice.dev/v1"])
        self.assertEqual(facts["cleartext_endpoints"],
                         ["http://legacy.myservice.dev/x"])
        self.assertIsNone(facts["flags"]["cleartext"])
        self.assertIsNone(facts["certificate"])
        self.assertTrue(facts["dom_ok"])

    def test_not_a_zip(self):
        with self.assertRaises(ValueError) as ctx:
            bot._apk_facts(b"this is not a zip")
        self.assertIn("ليس أرشيف ZIP", str(ctx.exception))

    def test_zip_without_manifest(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("classes.dex", b"\x00")
        with self.assertRaises(ValueError) as ctx:
            bot._apk_facts(buf.getvalue())
        self.assertIn("AndroidManifest.xml", str(ctx.exception))

    def test_unparseable_apk(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("AndroidManifest.xml", b"\x00")
        with patched_parser():
            with self.assertRaises(ValueError) as ctx:
                bot._apk_facts(buf.getvalue())
        self.assertIn("تعذّر تحليل ملف APK",
                      str(ctx.exception))


class ApkDiffTests(unittest.TestCase):

    def setUp(self):
        with patched_parser():
            self.old = bot._apk_facts(OLD_BYTES)
            self.new = bot._apk_facts(NEW_BYTES)

    def test_hand_computed_delta(self):
        d = bot.apk_diff(self.old, self.new)
        self.assertEqual(d["perm_added"],
                         ["android.permission.CAMERA"])
        self.assertEqual(d["perm_removed"], [])
        self.assertEqual(d["exp_added"], [".ShareActivity"])
        self.assertEqual(d["exp_removed"], [".LegacyActivity"])
        self.assertEqual(d["libs_added"],
                         ["lib/arm64-v8a/libnew.so"])
        self.assertEqual(d["libs_removed"],
                         ["lib/arm64-v8a/libold.so"])
        self.assertEqual(d["eps_added"],
                         ["https://api.myservice.dev/v2"])
        self.assertEqual(d["eps_removed"],
                         ["http://legacy.myservice.dev/x"])
        self.assertEqual(len(d["verdicts"]), 3)
        joined = "\n".join(d["verdicts"])
        self.assertIn("صلاحية خطيرة جديدة: "
                      "android.permission.CAMERA", joined)
        self.assertIn(".ShareActivity", joined)
        self.assertIn("HTTP الواضحة", joined)

    def test_diff_card(self):
        card = bot.apkdiff_card(self.old, self.new)
        self.assertIn("مقارنة نسختي تطبيق", card)
        self.assertIn("1.0 (100) ← 2.0 (200)", card)
        self.assertIn("➕ أُضيف (1)", card)
        self.assertIn("⚠️ فروق أمنية بارزة", card)
        self.assertIn("صلاحية خطيرة جديدة", card)

    def test_identical_versions_no_verdicts(self):
        d = bot.apk_diff(self.old, self.old)
        self.assertEqual(d["verdicts"], [])
        card = bot.apkdiff_card(self.old, self.old)
        self.assertIn("لا فروق أمنية بارزة", card)
        self.assertIn("لا تغيير", card)

    def test_package_mismatch_card(self):
        other = dict(self.new)
        other["package"] = "com.other.app"
        card = bot.apkdiff_card(self.old, other)
        self.assertIn("حزمتان مختلفتان", card)
        self.assertIn("com.example.app", card)
        self.assertIn("com.other.app", card)
        self.assertNotIn("➕ أُضيف", card)
        self.assertNotIn("فروق أمنية بارزة", card)


class ApkDeepTests(unittest.TestCase):

    def test_deep_card(self):
        with patched_parser():
            card = bot.apkdeep_card(DEEP_BYTES, "deep.apk")
        self.assertIn("التدقيق العميق للتطبيق", card)
        self.assertIn("com.example.deep", card)
        self.assertIn("قابل للتصحيح (debuggable): نعم — "
                      "مصرّح في البيان ⚠️", card)
        self.assertIn("النسخ الاحتياطي (allowBackup): لا — "
                      "مصرّح في البيان", card)
        self.assertIn("HTTP واضح (usesCleartextTraffic): "
                      "لم يُعثر عليه في البيان", card)
        self.assertIn("مُشار إليه في البيان", card)
        self.assertIn("المكوّنات المكشوفة (2)", card)
        self.assertIn(".MainActivity", card)
        self.assertIn(".DataProvider", card)
        self.assertIn("محمي بصلاحية: "
                      "com.example.permission.READ", card)
        self.assertNotIn(".InternalActivity", card)
        self.assertIn("android.intent.action.VIEW", card)
        self.assertIn("https://app.example.com", card)
        self.assertIn("myapp:", card)
        self.assertIn("CN=Deep Dev", card)
        self.assertIn("موقّعة ذاتياً", card)
        self.assertIn("abcdef012345", card)
        self.assertIn("2030-01-01", card)
        self.assertIn("android.permission.RECORD_AUDIO", card)

    def test_deep_facts_filters(self):
        with patched_parser():
            facts = bot._apk_facts(DEEP_BYTES)
        main = [c for c in facts["exported"]
                if c["name"] == ".MainActivity"][0]
        pairs = [p for f in main["filters"] for p in f["pairs"]]
        self.assertIn(("https", "app.example.com"), pairs)
        self.assertIn(("myapp", None), pairs)
        self.assertEqual(bot._app_deep_links(facts),
                         ["https://app.example.com", "myapp:"])
        self.assertIs(facts["flags"]["debuggable"], True)
        self.assertIs(facts["flags"]["allow_backup"], False)
        self.assertIsNone(facts["flags"]["cleartext"])
        self.assertTrue(facts["flags"]["network_config"])

    def test_broken_manifest_honesty(self):
        spec = dict(DEEP_SPEC)
        spec["manifest_broken"] = True
        spec["activities"] = [".MainActivity",
                              ".InternalActivity"]
        spec["services"] = [".SyncService"]
        data = make_apk(spec, dex=DEEP_DEX)
        with patched_parser():
            card = bot.apkdeep_card(data, "broken.apk")
        self.assertIn("تعذّرت قراءة شجرة البيان", card)
        self.assertIn("لم يُعثر عليه في البيان", card)
        self.assertNotIn("الروابط العميقة المعلنة", card)
        self.assertIn("أنشطة 2", card)
        self.assertIn("خدمات 1", card)

    def test_deep_card_rejects_junk(self):
        card = bot.apkdeep_card(b"junk bytes", "x.apk")
        self.assertTrue(card.startswith("❌"))
        self.assertIn("ليس أرشيف ZIP", card)


# ------------------------------------------------ IPA

class IpaTests(unittest.TestCase):

    def test_facts(self):
        facts = bot._ipa_facts(IPA_BYTES)
        self.assertEqual(facts["app_dir"], "Demo.app")
        self.assertEqual(facts["info_state"], "ok")
        self.assertEqual(facts["info"]["bundle_id"],
                         "com.example.demo")
        self.assertEqual(facts["info"]["version"], "3.1")
        self.assertEqual(facts["info"]["build"], "310")
        self.assertIs(facts["info"]["ats"]["arbitrary"], True)
        self.assertEqual(facts["info"]["ats"]["exceptions"],
                         ["insecure.example.com"])
        self.assertEqual(facts["macho"], "Mach-O 64-bit")
        self.assertEqual(facts["frameworks"], 1)
        self.assertEqual(facts["provision_state"], "ok")
        prov = facts["provision"]
        self.assertEqual(prov["teams"], ["TEAM123456"])
        self.assertIs(prov["get_task_allow"], True)
        self.assertTrue(prov["has_devices"])
        self.assertEqual(
            prov["entitlements"]["application-identifier"],
            "TEAM123456.com.example.demo")

    def test_card(self):
        card = bot.ipa_card(IPA_BYTES, "demo.ipa")
        self.assertIn("تدقيق IPA", card)
        self.assertIn("com.example.demo", card)
        self.assertIn("الإصدار: 3.1 (بناء 310)", card)
        self.assertIn("Mach-O 64-bit", card)
        self.assertIn("demoapp", card)
        self.assertIn("demoapp-secure", card)
        self.assertIn("NSAllowsArbitraryLoads: مفعّل", card)
        self.assertIn("insecure.example.com", card)
        self.assertIn("TEAM123456", card)
        self.assertIn("ينتهي: 2027-06-30", card)
        self.assertIn("get-task-allow", card)
        self.assertIn("نعم ⚠️", card)
        self.assertIn("مقيّد بأجهزة مسجّلة", card)
        self.assertIn("إطارات مضمّنة (Frameworks): 1", card)
        self.assertIn("application-identifier", card)

    def test_no_provision_declared(self):
        card = bot.ipa_card(IPA_NOPROV_BYTES, "store.ipa")
        self.assertIn("غير مضمّن في هذا الملف", card)
        self.assertIn("متجر التطبيقات", card)
        self.assertIn("com.example.demo", card)

    def test_not_a_zip(self):
        card = bot.ipa_card(b"not a zip at all", "x.ipa")
        self.assertTrue(card.startswith("❌"))
        self.assertIn("ليس أرشيف ZIP", card)

    def test_zip_without_payload(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("readme.txt", "hello")
        card = bot.ipa_card(buf.getvalue(), "x.ipa")
        self.assertTrue(card.startswith("❌"))
        self.assertIn("ليس ملف IPA معتاداً", card)


# ------------------------------------------------ temp files

class TempFileTests(unittest.TestCase):

    def test_apk_temp_deleted_on_success(self):
        tracker = TempTracker()
        with mock.patch.object(bot.tempfile, "mkstemp",
                               tracker), patched_parser():
            facts = bot.apk_parse_upload(DEEP_BYTES)
        self.assertEqual(facts["package"], "com.example.deep")
        tracker.assert_all_gone(self)

    def test_apk_temp_deleted_on_failure(self):
        tracker = TempTracker()
        with mock.patch.object(bot.tempfile, "mkstemp",
                               tracker):
            with self.assertRaises(ValueError):
                bot.apk_parse_upload(b"junk")
        tracker.assert_all_gone(self)

    def test_ipa_temp_deleted_on_success_and_failure(self):
        tracker = TempTracker()
        with mock.patch.object(bot.tempfile, "mkstemp",
                               tracker):
            facts = bot.ipa_parse_upload(IPA_BYTES)
            self.assertEqual(facts["app_dir"], "Demo.app")
            with self.assertRaises(ValueError):
                bot.ipa_parse_upload(b"junk")
        self.assertEqual(len(tracker.paths), 2)
        tracker.assert_all_gone(self)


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


class PrivacyTests(unittest.TestCase):

    def test_zero_storage_on_card_paths(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db), \
                patched_parser():
            bot.apkdeep_card(DEEP_BYTES, "deep.apk")
            old = bot.apk_parse_upload(OLD_BYTES)
            new = bot.apk_parse_upload(NEW_BYTES)
            bot.apkdiff_card(old, new)
            bot.ipa_card(IPA_BYTES, "demo.ipa")
        self.assertEqual(log, [])


# ------------------------------------------------ handlers

class HandlerFlowTests(unittest.TestCase):

    FILES = {"old": OLD_BYTES, "new": NEW_BYTES,
             "deep": DEEP_BYTES, "ipa": IPA_BYTES,
             "junk": b"junk-not-a-zip"}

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
        self._patches = [
            patched_parser(),
            mock.patch.object(
                bot, "download_app_bytes",
                lambda fid: self.FILES[fid])]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def msg(self, text):
        return {"chat": {"id": CHAT}, "from": {"id": USER},
                "text": text}

    def doc(self, file_id, name, size=1000):
        return {"chat": {"id": CHAT}, "from": {"id": USER},
                "document": {"file_id": file_id,
                             "file_name": name,
                             "file_size": size}}

    def cb(self, data):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})

    def test_apkdiff_full_flow(self):
        bot.handle_message(self.msg("/apkdiff"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdiff_await_old")
        bot.handle_message(self.doc("old", "old.apk"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdiff_await_new")
        self.assertTrue(any("قُبلت النسخة الأقدم" in t
                            and "com.example.app" in t
                            for t in self.texts()))
        bot.handle_message(self.doc("new", "new.apk"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مقارنة نسختي تطبيق" in t
            and "صلاحية خطيرة جديدة" in t
            for t in self.texts()))

    def test_apkdiff_corrupt_second_keeps_state(self):
        bot.handle_message(self.msg("/apkdiff"))
        bot.handle_message(self.doc("old", "old.apk"))
        bot.handle_message(self.doc("junk", "new.apk"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdiff_await_new")
        self.assertIn("apkdiff_old", bot.STATE[CHAT])
        bot.handle_message(self.doc("new", "new.apk"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any("مقارنة نسختي تطبيق" in t
                            for t in self.texts()))

    def test_apkdeep_via_button(self):
        self.cb("apkdeep_card")
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdeep_await_file")
        bot.handle_message(self.doc("deep", "deep.apk"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any("التدقيق العميق للتطبيق" in t
                            for t in self.texts()))

    def test_ipa_flow(self):
        bot.handle_message(self.msg("/ipa"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "ipa_await_file")
        bot.handle_message(self.doc("ipa", "demo.ipa"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any("تدقيق IPA" in t
                            and "com.example.demo" in t
                            for t in self.texts()))

    def test_wrong_extension_keeps_step(self):
        bot.handle_message(self.msg("/apkdeep"))
        bot.handle_message(self.doc("deep", "notes.pdf"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdeep_await_file")
        self.assertTrue(any("امتداد غير مدعوم" in t
                            for t in self.texts()))

    def test_oversize_refused(self):
        bot.handle_message(self.msg("/ipa"))
        bot.handle_message(self.doc(
            "ipa", "demo.ipa", size=21 * 1024 * 1024))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "ipa_await_file")
        self.assertTrue(any("يتجاوز حد التحليل" in t
                            for t in self.texts()))

    def test_non_document_reminder(self):
        bot.handle_message(self.msg("/apkdiff"))
        bot.handle_message(self.msg("hello"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "apkdiff_await_old")
        self.assertTrue(any("أرسل ملف .apk كمستند" in t
                            for t in self.texts()))


class CatalogAndVersionTests(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_items(self):
        self.assertIn("(74) مقارنة نسختي تطبيق",
                      bot.CATALOG_NOTE)
        self.assertIn("(75) التدقيق العميق للتطبيق",
                      bot.CATALOG_NOTE)
        self.assertIn("(76) تدقيق IPA", bot.CATALOG_NOTE)
        self.assertIn("androguard", bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"] for item in flat}
        self.assertIn("apkdiff_card", callbacks)
        self.assertIn("apkdeep_card", callbacks)
        self.assertIn("ipa_card", callbacks)


if __name__ == "__main__":
    unittest.main()
