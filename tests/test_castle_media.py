"""اختبارات castle_media — صور Pillow حقيقية (بما فيها EXIF GPS مصنوع)،
فيديو ffmpeg مولّد إن توفر (تخطٍّ صادق إن غاب)، فيكستشرات OCR عربية/
إنجليزية للأدوات 35/42/43، وغياب tesseract/whisper يعلن لا ينهار."""
import io
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import castle_media as cm

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except Exception:
    HAS_PIL = False
HAS_FFMPEG = shutil.which("ffmpeg") and shutil.which("ffprobe")


def _jpeg(img, **kw):
    buf = io.BytesIO()
    img.save(buf, format="JPEG", **kw)
    return buf.getvalue()


def checkerboard(size=800, cell=40):
    img = Image.new("RGB", (size, size), (255, 255, 255))
    d = ImageDraw.Draw(img)
    for y in range(0, size, cell):
        for x in range(0, size, cell):
            if (x // cell + y // cell) % 2:
                d.rectangle([x, y, x + cell - 1, y + cell - 1],
                            fill=(20, 20, 20))
    return img


def exif_gps_jpeg():
    img = checkerboard(400, 50)
    ex = Image.Exif()
    ex[271] = "HarisCam"                    # Make
    ex[272] = "Model X"                     # Model
    ex[305] = "HarisOS 1.0"                 # Software
    ex[306] = "2026:12:01 10:30:00"         # DateTime
    ex[0x8825] = {1: "N", 2: (15.0, 20.0, 30.0),   # 15.341667
                  3: "E", 4: (44.0, 10.0, 15.0),   # 44.170833
                  5: 0, 6: 120.5}
    return _jpeg(img, exif=ex.tobytes())


@unittest.skipUnless(HAS_PIL, "Pillow غير متوفرة")
class TestExif12(unittest.TestCase):
    def test_gps_device_time_extracted(self):
        r = cm.exif_report(exif_gps_jpeg())
        self.assertTrue(r["ok"])
        self.assertEqual(r["make"], "HarisCam")
        self.assertEqual(r["model"], "Model X")
        self.assertIn("2026:12:01", r["datetime"])
        self.assertIsNotNone(r["gps"])
        self.assertAlmostEqual(r["gps"]["lat"], 15.341667, places=5)
        self.assertAlmostEqual(r["gps"]["lon"], 44.170833, places=5)
        self.assertAlmostEqual(r["gps"]["altitude_m"], 120.5)
        self.assertIn("عالية", r["risk"])
        self.assertIn("15.341667", r["card"])      # كاملة للمالك
        self.assertIn("تحذير", r["card"])

    def test_strip_exif_removes_everything(self):
        stripped = cm.strip_exif(exif_gps_jpeg())
        r = cm.exif_report(stripped)
        self.assertIsNone(r["gps"])
        self.assertIsNone(r["model"])
        self.assertEqual(r["tags"], {})
        self.assertEqual((r["width"], r["height"]), (400, 400))

    def test_plain_image_no_exif(self):
        r = cm.exif_report(_jpeg(Image.new("RGB", (100, 80), (9, 9, 9))))
        self.assertIsNone(r["gps"])
        self.assertIn("لا بيانات EXIF", r["card"])

    def test_garbage_raises_honestly(self):
        with self.assertRaises(cm.CastleMediaError):
            cm.exif_report(b"not an image at all")
        with self.assertRaises(cm.CastleMediaError):
            cm.strip_exif(b"")

    def test_missing_pillow_announces_not_crashes(self):
        with mock.patch.object(cm, "_pil", return_value=None):
            with self.assertRaises(cm.CastleMediaError):
                cm.exif_report(b"x")
            caps = cm.media_capabilities()
            self.assertFalse(caps["pillow"])


@unittest.skipUnless(HAS_PIL, "Pillow غير متوفرة")
class TestProfile24AndPack25(unittest.TestCase):
    def test_sharp_square_scores_above_blurry_small(self):
        sharp = cm.profile_photo_check(_jpeg(checkerboard(1080, 30)))
        blurry = cm.profile_photo_check(
            _jpeg(Image.new("RGB", (120, 90), (128, 128, 128))))
        self.assertGreater(sharp["sharpness"], blurry["sharpness"])
        self.assertGreater(sharp["score"], blurry["score"])
        self.assertTrue(blurry["recommendations"])
        self.assertIn("/100", sharp["card"])

    def test_circular_preview_alpha(self):
        png = cm.circular_preview(_jpeg(checkerboard(600, 40)), size=256)
        img = Image.open(io.BytesIO(png))
        self.assertEqual(img.size, (256, 256))
        self.assertEqual(img.mode, "RGBA")
        self.assertEqual(img.getpixel((2, 2))[3], 0)        # زاوية شفافة
        self.assertEqual(img.getpixel((128, 128))[3], 255)  # مركز معتم

    def test_size_pack_exact_dimensions(self):
        src = _jpeg(Image.new("RGB", (1600, 1200), (70, 130, 200)))
        pack = cm.size_pack(src)
        self.assertEqual(set(pack), set(cm.SIZE_PACK_SPECS))
        for key, (w, h) in cm.SIZE_PACK_SPECS.items():
            img = Image.open(io.BytesIO(pack[key]))
            self.assertEqual(img.size, (w, h), key)
            self.assertEqual(img.format, "JPEG", key)

    def test_image_spec_check_38(self):
        r = cm.image_spec_check(_jpeg(checkerboard(1080, 30)))
        self.assertTrue(r["ok"])
        self.assertEqual(r["ratio_str"], "1:1")
        self.assertGreater(r["sharpness"], 200)
        names = [c["name"] for c in r["checks"]]
        self.assertTrue(any("إنستغرام" in n for n in names))
        self.assertIn("تقدير", r["card"])  # حدّ النص الصغير معلن


class TestOcrEngine(unittest.TestCase):
    def test_absent_tesseract_returns_none(self):
        with mock.patch("castle_media.shutil.which", return_value=None):
            self.assertFalse(cm.ocr_available())
            self.assertIsNone(cm.ocr_image(b"\x89PNG fake"))
            self.assertIsNone(cm.ocr_image("/nonexistent/path.png"))

    def test_ocr_never_crashes_on_garbage(self):
        result = cm.ocr_image(b"garbage bytes, not an image")
        self.assertTrue(result is None or isinstance(result, str))


INSIGHTS_AR = """رؤى الحساب — آخر 30 يوماً
الوصول 12,400 (+18.5%)
التفاعل 620
زيارات الملف الشخصي 800
متابعون جدد 40
الحفظ 124
المشاركات 62
"""

INSIGHTS_EN = """Account insights
Accounts reached 1.2K
Interactions 96
Profile visits 200
New followers 10
Total followers 5,000
"""

INSIGHTS_AR_DIGITS = "الوصول ٥٠٠٠\nالتفاعل ٢٥٠\n"


class TestInsights35(unittest.TestCase):
    def test_arabic_fixture_computed(self):
        r = cm.insights_from_ocr(INSIGHTS_AR)
        self.assertTrue(r["ok"])
        self.assertEqual(r["metrics"]["reach"], 12400)
        self.assertEqual(r["metrics"]["engagement"], 620)
        self.assertEqual(r["metrics"]["profile_visits"], 800)
        self.assertEqual(r["metrics"]["followers_new"], 40)
        self.assertEqual(r["changes_pct"]["reach"], 18.5)
        self.assertAlmostEqual(r["derived"]["engagement_rate_pct"], 5.0)
        self.assertAlmostEqual(r["derived"]["visit_to_follow_pct"], 5.0)
        self.assertAlmostEqual(r["derived"]["save_rate_pct"], 1.0)
        self.assertAlmostEqual(r["derived"]["share_rate_pct"], 0.5)
        self.assertIn("12,400", r["card"])

    def test_english_k_suffix_and_total_vs_new(self):
        r = cm.insights_from_ocr(INSIGHTS_EN)
        self.assertEqual(r["metrics"]["reach"], 1200)
        self.assertEqual(r["metrics"]["followers_new"], 10)
        self.assertEqual(r["metrics"]["followers_total"], 5000)
        self.assertAlmostEqual(r["derived"]["engagement_rate_pct"], 8.0)

    def test_arabic_indic_digits(self):
        r = cm.insights_from_ocr(INSIGHTS_AR_DIGITS)
        self.assertEqual(r["metrics"]["reach"], 5000)
        self.assertEqual(r["metrics"]["engagement"], 250)

    def test_empty_text_honest(self):
        r = cm.insights_from_ocr("لا أرقام هنا")
        self.assertFalse(r["ok"])
        self.assertEqual(r["found"], 0)
        self.assertIn("لم أجد", r["card"])


PRIVACY_AR = """إعدادات الخصوصية
حساب خاص — مفعّل
التحقق بخطوتين — غير مفعّل
نشاط تسجيل الدخول
الأصدقاء المقربون
الإشارات
التعليقات
المحظورون
"""

PRIVACY_EN = """Privacy settings
Private account On
Two-factor authentication
Login activity
Blocked accounts
"""


class TestPrivacy42(unittest.TestCase):
    def test_arabic_fixture(self):
        r = cm.privacy_settings_from_ocr(PRIVACY_AR)
        self.assertTrue(r["ok"])
        by_key = {i["key"]: i for i in r["items"]}
        self.assertTrue(by_key["private_account"]["found"])
        self.assertIn("مفعّلاً", by_key["private_account"]["state"])
        self.assertTrue(by_key["two_factor"]["found"])
        self.assertIn("غير مفعّل", by_key["two_factor"]["state"])
        self.assertTrue(by_key["login_activity"]["found"])
        self.assertFalse(by_key["apps_websites"]["found"])
        self.assertIn("التطبيقات والمواقع المرتبطة", r["missing_critical"])
        self.assertEqual(r["coverage_score"],
                         round(100 * r["found"] / r["total"]))
        self.assertIn("تغطية فحص لا أمان فعلي", r["card"])

    def test_english_fixture(self):
        r = cm.privacy_settings_from_ocr(PRIVACY_EN)
        by_key = {i["key"]: i for i in r["items"]}
        self.assertTrue(by_key["private_account"]["found"])
        self.assertTrue(by_key["two_factor"]["found"])
        self.assertTrue(by_key["blocked"]["found"])

    def test_empty_honest(self):
        r = cm.privacy_settings_from_ocr("")
        self.assertFalse(r["ok"])
        self.assertEqual(r["found"], 0)
        self.assertEqual(len(r["missing_critical"]), 4)


LOGIN_AR = """تنبيه أمني
تسجيل دخول جديد إلى حسابك
الجهاز: iPhone 15 Pro
الموقع: صنعاء، اليمن
الوقت: قبل ساعتين
عنوان IP: 185.12.34.56
"""

LOGIN_EN = """New login alert
Device: Samsung Galaxy S24
Location: Cairo, Egypt
Time: 2026-12-15 09:41
"""


class TestLoginAlert43(unittest.TestCase):
    def test_arabic_fixture(self):
        r = cm.login_alert_from_ocr(LOGIN_AR)
        self.assertTrue(r["ok"])
        self.assertIn("iPhone 15 Pro", r["device"])
        self.assertIn("صنعاء", r["location"])
        self.assertEqual(r["ip"], "185.12.34.56")
        self.assertIn("قبل ساعتين", r["time_text"])
        self.assertTrue(r["new_device"])
        self.assertTrue(r["needs_owner_confirmation"])
        self.assertIn("الحكم يحتاج تأكيدك", r["card"])

    def test_english_fixture(self):
        r = cm.login_alert_from_ocr(LOGIN_EN)
        self.assertIn("Samsung", r["device"])
        self.assertIn("Cairo", r["location"])
        self.assertIn("2026-12-15", r["time_text"])
        self.assertTrue(r["needs_owner_confirmation"])

    def test_empty_honest(self):
        r = cm.login_alert_from_ocr("مرحباً بك")
        self.assertFalse(r["ok"])
        self.assertTrue(r["needs_owner_confirmation"])


def _make_video(path, workdir):
    """فيديو 540x960 ‏3 ثوانٍ + صوت: نغمة/صمت/نغمة (لمقاطع silencedetect)."""
    wav_path = os.path.join(workdir, "tone.wav")
    rate = 16000
    with wave.open(wav_path, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        frames = b""
        for t in range(rate * 3):
            sec = t / rate
            amp = 0 if 1.0 <= sec < 2.0 else int(
                12000 * math.sin(2 * math.pi * 440 * sec))
            frames += struct.pack("<h", amp)
        wav.writeframes(frames)
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y",
         "-f", "lavfi", "-i", "testsrc2=size=540x960:rate=30:duration=3",
         "-i", wav_path, "-c:v", "libx264", "-pix_fmt", "yuv420p",
         "-c:a", "aac", "-shortest", path],
        check=True, capture_output=True, timeout=120)


@unittest.skipUnless(HAS_FFMPEG, "ffmpeg/ffprobe غير متوفرين — تخطٍّ صادق")
class TestVideoTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="castle_media_test_")
        cls.video = os.path.join(cls.tmp, "clip.mp4")
        _make_video(cls.video, cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_video_spec_check_37(self):
        r = cm.video_spec_check(self.video)
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["width"], r["height"]), (540, 960))
        self.assertEqual(r["ratio_str"], "9:16")
        self.assertAlmostEqual(r["fps"], 30, delta=1)
        self.assertAlmostEqual(r["duration_s"], 3, delta=0.6)
        self.assertEqual(r["video_codec"], "h264")
        self.assertTrue(r["has_audio"])
        ratio_check = r["checks"][0]
        self.assertEqual(ratio_check["status"], "ok")
        self.assertIn("ريلز", r["card"])

    def test_video_spec_missing_file_honest(self):
        r = cm.video_spec_check(os.path.join(self.tmp, "nope.mp4"))
        self.assertFalse(r["ok"])
        self.assertIn("⛔", r["card"])

    def test_best_covers_39_sorted_jpegs(self):
        covers = cm.best_covers(self.video, count=3)
        self.assertEqual(len(covers), 3)
        scores = [c["score"] for c in covers]
        self.assertEqual(scores, sorted(scores, reverse=True))
        for c in covers:
            self.assertTrue(c["jpeg_bytes"].startswith(b"\xff\xd8"))
            self.assertGreaterEqual(c["ts"], 0)
            self.assertLessEqual(c["ts"], 3.1)
            if HAS_PIL:
                img = Image.open(io.BytesIO(c["jpeg_bytes"]))
                self.assertLessEqual(img.width, 720)

    def test_transcribe_40_without_whisper_is_honest(self):
        real_which = shutil.which
        with mock.patch("castle_media.shutil.which",
                        side_effect=lambda n: None if n == "whisper"
                        else real_which(n)):
            outdir = os.path.join(self.tmp, "transcribe_out")
            r = cm.transcribe(self.video, outdir)
        self.assertFalse(r["ok"])                    # لا ادعاء تفريغ
        self.assertIn("whisper", r["reason"])
        self.assertTrue(os.path.isfile(r["audio_path"]))
        self.assertGreaterEqual(len(r["segments"]), 2)  # نغمة/صمت/نغمة
        for seg in r["segments"]:
            self.assertEqual(seg["text"], "")
            self.assertLess(seg["start"], seg["end"])
        self.assertIn("-->", r["srt_template"])
        self.assertIn("[اكتب النص هنا]", r["srt_template"])
        self.assertTrue(os.path.isfile(r["srt_path"]))
        self.assertIn("لا أدّعي تفريغاً لم يحدث", r["card"])


class TestMissingFfmpegHonesty(unittest.TestCase):
    def test_video_tools_announce_absence(self):
        with mock.patch("castle_media.shutil.which", return_value=None):
            r = cm.video_spec_check("/whatever.mp4")
            self.assertFalse(r["ok"])
            t = cm.transcribe("/whatever.mp4", "/tmp/castle_nowhere")
            self.assertFalse(t["ok"])
            self.assertIn("ffmpeg", t["reason"])
            with self.assertRaises(cm.CastleMediaError):
                cm.best_covers("/whatever.mp4")
            caps = cm.media_capabilities()
            self.assertFalse(caps["ffmpeg"])


class TestCapabilities(unittest.TestCase):
    def test_shape(self):
        caps = cm.media_capabilities()
        for key in ("pillow", "ffmpeg", "ffprobe", "tesseract", "whisper"):
            self.assertIsInstance(caps[key], bool)
        self.assertIn("قدرات الوسائط", caps["card"])


if __name__ == "__main__":
    unittest.main()
