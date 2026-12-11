"""Tests for bot v12.103 — «📥 مصنع الوسائط» (/download).

Isolated public-media downloader: strict host allowlist + SSRF
refusals, quality ladder from real format data, clip parsing,
smart-compress bitrate math, one-at-a-time queue, Telegram
file_id cache (ذاكرة برقية), honest login-wall errors, kill
switch, and handler/callback flows with the network mocked.
No test touches a real platform."""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)

import bot  # noqa: E402
import downloader as dl  # noqa: E402

CHAT = 777103
USER = 555103
ROOT = os.path.join(os.path.dirname(__file__), "..")


class TestAllowlist(unittest.TestCase):
    def test_five_platforms_accepted(self):
        cases = {
            "https://www.youtube.com/watch?v=abc": "youtube",
            "https://youtu.be/abc": "youtube",
            "https://music.youtube.com/watch?v=abc": "youtube",
            "https://www.tiktok.com/@a/video/123": "tiktok",
            "https://vm.tiktok.com/Zabc/": "tiktok",
            "https://vt.tiktok.com/Zabc/": "tiktok",
            "https://www.instagram.com/reel/XYZ/": "instagram",
            "https://www.instagram.com/stories/a/123/": "instagram",
            "https://www.facebook.com/watch/?v=1": "facebook",
            "https://fb.watch/abc/": "facebook",
            "https://x.com/a/status/1": "x",
            "https://twitter.com/a/status/1": "x",
        }
        for url, platform in cases.items():
            self.assertEqual(dl.validate_url(url)["platform"],
                             platform, url)

    def test_foreign_and_lookalike_hosts_refused(self):
        for url in ("https://example.com/video",
                    "https://youtube.com.evil.com/watch?v=x",
                    "https://evil-youtube.com/watch?v=x",
                    "https://notinstagram.com/reel/x",
                    "https://vimeo.com/123"):
            with self.assertRaises(dl.LinkRefused, msg=url):
                dl.validate_url(url)

    def test_ssrf_shapes_refused(self):
        for url in ("https://127.0.0.1/admin",
                    "https://10.0.0.5/video",
                    "https://[::1]/video",
                    "https://user:pass@www.youtube.com/watch?v=x",
                    "https://www.youtube.com:8443/watch?v=x",
                    "ftp://www.youtube.com/watch?v=x"):
            with self.assertRaises(dl.LinkRefused, msg=url):
                dl.validate_url(url)

    def test_url_extracted_from_free_text(self):
        link = dl.validate_url(
            "شوف هذا https://www.tiktok.com/@a/video/9?x=1 رائع")
        self.assertEqual(link["platform"], "tiktok")

    def test_extractor_allowlist_never_generic(self):
        self.assertNotIn("generic", dl.ALLOWED_EXTRACTORS)
        self.assertNotIn("default", dl.ALLOWED_EXTRACTORS)
        opts = dl._ydl_opts("instagram")
        self.assertEqual(opts["allowed_extractors"],
                         dl.ALLOWED_EXTRACTORS)
        self.assertIsNone(opts["cookiefile"])
        self.assertIsNone(opts["cookiesfrombrowser"])
        self.assertIsNone(opts["username"])
        self.assertIsNone(opts["password"])
        self.assertTrue(opts["noplaylist"])


class TestParsingAndMath(unittest.TestCase):
    def test_clip_formats(self):
        self.assertEqual(dl.parse_clip("2:10-2:40"), (130, 160))
        self.assertEqual(dl.parse_clip("1:02:03-1:02:30"),
                         (3723, 3750))
        self.assertEqual(dl.parse_clip("٩٠-١٢٠"), (90, 120))
        self.assertEqual(dl.parse_clip("0:05 إلى 0:20"), (5, 20))

    def test_clip_refusals(self):
        for bad in ("", "2:10", "2:40-2:10", "abc-def", "1:99-2:00"):
            with self.assertRaises(dl.LinkRefused, msg=bad):
                dl.parse_clip(bad)

    def test_compress_bitrates(self):
        video, audio = dl.compress_bitrates(25, 600)
        self.assertEqual((video, audio), (250, 64))
        video, audio = dl.compress_bitrates(49, 60)
        self.assertEqual(audio, 128)
        self.assertGreater(video, 5000)
        with self.assertRaises(dl.LinkRefused):
            dl.compress_bitrates(25, 0)

    def test_canonical_strips_tracking_keeps_meaning(self):
        a = dl.canonical_url(
            "https://www.youtube.com/watch?v=abc&utm_source=x&si=y")
        b = dl.canonical_url("https://youtube.com/watch?v=abc")
        self.assertEqual(a, b)
        self.assertNotEqual(
            a, dl.canonical_url("https://youtube.com/watch?v=zzz"))

    def test_cache_key_depends_on_option(self):
        url = "https://youtu.be/abc"
        k1 = dl.cache_key(url, dl.option_signature(
            {"kind": "video", "height": 720}))
        k2 = dl.cache_key(url, dl.option_signature(
            {"kind": "video", "height": 1080}))
        k3 = dl.cache_key(url + "?si=track", dl.option_signature(
            {"kind": "video", "height": 720}))
        self.assertNotEqual(k1, k2)
        self.assertEqual(k1, k3)


class TestQualityLadder(unittest.TestCase):
    INFO = {"duration": 60, "formats": [
        {"height": 1080, "width": 1920, "vcodec": "avc1",
         "acodec": "none", "filesize": 20_000_000, "tbr": 2600},
        {"height": 1080, "width": 1920, "vcodec": "vp9",
         "acodec": "none", "filesize": 15_000_000, "tbr": 2000},
        {"height": 720, "width": 1280, "vcodec": "avc1",
         "acodec": "mp4a", "filesize": 9_000_000, "tbr": 1200},
        {"height": 2160, "width": 3840, "vcodec": "vp9",
         "acodec": "none", "filesize": 90_000_000, "tbr": 12000},
        {"height": None, "vcodec": "none", "acodec": "mp4a",
         "filesize": 1_000_000, "abr": 128},
    ]}

    def test_ladder_dedupes_and_adds_audio(self):
        options = dl.quality_options(self.INFO)
        heights = [o["height"] for o in options]
        self.assertEqual(heights, [2160, 1080, 720])
        by_h = {o["height"]: o for o in options}
        # separate audio stream counted into the estimate
        self.assertEqual(by_h[1080]["size"], 21_000_000)
        self.assertEqual(by_h[720]["size"], 9_000_000)

    def test_oversize_option_flagged(self):
        options = dl.quality_options(self.INFO)
        self.assertIn("أكبر من حد الإرسال", options[0]["label"])
        self.assertNotIn("أكبر", options[-1]["label"])

    def test_no_video_formats_no_options(self):
        self.assertEqual(dl.quality_options({"formats": []}), [])

    def test_best_thumbnail_picks_largest(self):
        info = {"thumbnails": [
            {"url": "https://i.ytimg.com/small.jpg",
             "width": 120, "height": 90},
            {"url": "https://i.ytimg.com/big.jpg",
             "width": 1280, "height": 720}]}
        self.assertTrue(dl.best_thumbnail(info).endswith("big.jpg"))


class TestFriendlyErrors(unittest.TestCase):
    def test_login_wall_is_honest(self):
        msg = dl.friendly_error(
            Exception("ERROR: Login required"), "إنستغرام")
        self.assertIn("تسجيل دخول", msg)
        self.assertIn("لا أطلب", msg.replace("ولا يطلب", "لا أطلب")
                      if "ولا يطلب" in msg else msg)

    def test_unavailable_and_unsupported(self):
        self.assertIn("غير متاح", dl.friendly_error(
            Exception("Video unavailable"), "يوتيوب"))
        self.assertIn("ليس رابط", dl.friendly_error(
            Exception("Unsupported URL"), "يوتيوب"))


class TestQueue(unittest.TestCase):
    def test_one_at_a_time_in_order(self):
        queue = dl.DownloadQueue(maxsize=5)
        order, lock = [], threading.Lock()
        done = threading.Event()

        def make(n):
            def job():
                with lock:
                    order.append(("start", n))
                time.sleep(0.05)
                with lock:
                    order.append(("end", n))
                if n == 3:
                    done.set()
            return job

        self.assertEqual(queue.enqueue(1, make(1)), 1)
        self.assertEqual(queue.enqueue(2, make(2)), 2)
        self.assertEqual(queue.enqueue(3, make(3)), 3)
        self.assertTrue(done.wait(5))
        self.assertEqual(order, [("start", 1), ("end", 1),
                                 ("start", 2), ("end", 2),
                                 ("start", 3), ("end", 3)])

    def test_duplicate_user_and_full_queue_refused(self):
        queue = dl.DownloadQueue(maxsize=1)
        gate = threading.Event()
        queue.enqueue(1, lambda: gate.wait(5))
        time.sleep(0.1)
        self.assertIsNone(queue.enqueue(1, lambda: None))
        self.assertEqual(queue.enqueue(2, lambda: None), 2)
        self.assertIsNone(queue.enqueue(3, lambda: None))
        gate.set()

    def test_crashing_job_never_kills_worker(self):
        queue = dl.DownloadQueue(maxsize=5)
        done = threading.Event()

        def boom():
            raise RuntimeError("boom")

        queue.enqueue(1, boom)
        queue.enqueue(2, done.set)
        self.assertTrue(done.wait(5))


class _FakeYDL:
    captured = {}

    def __init__(self, opts):
        _FakeYDL.captured = opts

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def extract_info(self, url, download=True):
        workdir = os.path.dirname(_FakeYDL.captured["outtmpl"])
        if _FakeYDL.captured.get("writethumbnail"):
            name = "media.jpg"
            data = b"\xff\xd8\xff" + b"x" * 100
        elif any(p.get("key") == "FFmpegExtractAudio"
                 for p in _FakeYDL.captured.get("postprocessors", [])):
            name = "media.mp3"
            data = b"ID3" + b"x" * 100
        else:
            name = "media.mp4"
            data = b"\x00" * 2048
        with open(os.path.join(workdir, name), "wb") as fh:
            fh.write(data)
        return {"title": "مقطع اختبار", "duration": 60,
                "width": 720, "height": 1280}


class TestDownloadMediaOpts(unittest.TestCase):
    def setUp(self):
        self.workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.workdir, True)
        fake = types.ModuleType("yt_dlp")
        fake.YoutubeDL = _FakeYDL
        utils = types.ModuleType("yt_dlp.utils")
        utils.download_range_func = lambda _c, ranges: ("ranges",
                                                        ranges)
        fake.utils = utils
        patcher = mock.patch.dict(
            sys.modules, {"yt_dlp": fake, "yt_dlp.utils": utils})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_video_option_selector_and_caps(self):
        path, meta = dl.download_media(
            "https://youtu.be/abc", "youtube",
            {"kind": "video", "height": 720, "duration": 60},
            self.workdir)
        self.assertTrue(path.endswith("media.mp4"))
        opts = _FakeYDL.captured
        self.assertIn("height<=720", opts["format"])
        self.assertEqual(opts["max_filesize"], dl.MAX_SEND_BYTES)
        self.assertEqual(opts["merge_output_format"], "mp4")
        self.assertEqual(meta["size"], 2048)

    def test_mp3_and_thumb_options(self):
        path, _ = dl.download_media(
            "https://youtu.be/abc", "youtube",
            {"kind": "mp3", "bitrate": 320, "duration": 60},
            self.workdir)
        self.assertTrue(path.endswith("media.mp3"))
        pp = _FakeYDL.captured["postprocessors"][0]
        self.assertEqual(pp["preferredquality"], "320")
        path, _ = dl.download_media(
            "https://youtu.be/abc", "youtube",
            {"kind": "thumb", "duration": 60}, self.workdir)
        self.assertTrue(path.endswith("media.jpg"))
        self.assertTrue(_FakeYDL.captured["skip_download"])

    def test_clip_sets_download_ranges(self):
        dl.download_media(
            "https://youtu.be/abc", "youtube",
            {"kind": "video", "height": 720, "duration": 600,
             "clip": (130, 160)}, self.workdir)
        self.assertEqual(_FakeYDL.captured["download_ranges"],
                         ("ranges", [(130, 160)]))

    def test_overlong_refused_before_download(self):
        with self.assertRaises(dl.LinkRefused):
            dl.download_media(
                "https://youtu.be/abc", "youtube",
                {"kind": "video", "duration": dl.MAX_DURATION_S + 1},
                self.workdir)


@unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg required")
class TestCompressReal(unittest.TestCase):
    def test_compress_lands_under_target(self):
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        src = os.path.join(workdir, "src.mp4")
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
             "-i", "nullsrc=s=640x480:d=3:r=24,noise=alls=60:allf=t",
             "-f", "lavfi", "-i", "sine=frequency=440:d=3",
             "-shortest", "-c:v", "libx264", "-preset", "ultrafast",
             "-c:a", "aac", src],
            check=True, timeout=120, capture_output=True)
        self.assertGreater(os.path.getsize(src), 200 * 1024)
        out = dl.compress_file(src, 0.2, 3, workdir)
        self.assertLessEqual(os.path.getsize(out),
                             0.2 * 1024 * 1024 * 1.05)


class TestSendFile(unittest.TestCase):
    def test_streaming_multipart_and_file_id(self):
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        path = os.path.join(workdir, "media.mp4")
        with open(path, "wb") as fh:
            fh.write(b"\x00" * 5000)
        sent = []

        class FakeResp:
            status = 200

            def read(self):
                return b'{"ok":true,"result":{"video":' \
                       b'{"file_id":"FID123"}}}'

        class FakeConn:
            def __init__(self, host, timeout=None):
                sent.append(("host", host))

            def putrequest(self, method, url):
                sent.append(("request", method, url))

            def putheader(self, k, v):
                sent.append(("header", k, v))

            def endheaders(self):
                pass

            def send(self, data):
                sent.append(("body", data))

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        with mock.patch.object(dl.http.client, "HTTPSConnection",
                               FakeConn):
            result = dl.send_file("TOKEN", CHAT, path, "video",
                                  caption="تعليق")
        self.assertEqual(dl.extract_file_id(result, "video"),
                         "FID123")
        body = b"".join(d for tag, d in
                        [(s[0], s[1]) for s in sent if s[0] == "body"])
        self.assertIn(b'name="video"; filename="media.mp4"', body)
        self.assertIn("supports_streaming".encode(), body)
        self.assertIn("تعليق".encode(), body)
        request = [s for s in sent if s[0] == "request"][0]
        self.assertTrue(request[2].endswith("/sendVideo"))

    def test_extract_file_id_kinds(self):
        self.assertEqual(dl.extract_file_id(
            {"result": {"document": {"file_id": "D"}}}, "file"), "D")
        self.assertEqual(dl.extract_file_id(
            {"result": {"audio": {"file_id": "A"}}}, "mp3"), "A")
        self.assertEqual(dl.extract_file_id(
            {"result": {"photo": [{"file_id": "small"},
                                  {"file_id": "big"}]}}, "thumb"),
            "big")
        self.assertIsNone(dl.extract_file_id({}, "video"))


class TestBotGlue(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        patcher = mock.patch.object(
            bot, "send",
            lambda chat_id, text, markup=None:
                self.sent.append((chat_id, text, markup)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_version_catalog_and_menu(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("(104) مصنع الوسائط", bot.CATALOG_NOTE)
        flat = [b["callback_data"]
                for row in bot.MAIN_KB["inline_keyboard"] for b in row]
        self.assertIn("download_card", flat)

    def test_home_sets_own_state_only(self):
        with mock.patch.dict(os.environ,
                             {"DOWNLOAD_ENABLED": "1"}), \
                mock.patch.object(dl, "engine_available",
                                  return_value=(True, "ok")):
            bot.download_home(CHAT)
        self.assertEqual(bot.STATE[CHAT]["step"], "dl_await_url")
        self.assertIn("مصنع الوسائط", self.sent[-1][1])

    def test_kill_switch_disables_section_alone(self):
        with mock.patch.dict(os.environ,
                             {"DOWNLOAD_ENABLED": "0"}):
            bot.download_home(CHAT)
        self.assertNotIn(CHAT, bot.STATE)
        self.assertIn("موقوف", self.sent[-1][1])

    def test_bad_host_refused_in_flow(self):
        with mock.patch.dict(os.environ,
                             {"DOWNLOAD_ENABLED": "1"}), \
                mock.patch.object(dl, "engine_available",
                                  return_value=(True, "ok")):
            bot.download_start(CHAT, USER, "https://example.com/v")
        self.assertIn("خارج المنصات", self.sent[-1][1])
        self.assertEqual(bot.STATE[CHAT]["step"], "dl_await_url")

    def test_media_cache_roundtrip(self):
        key = "test-key-v12103"
        bot.media_cache_put(key, "FID", "video", "عنوان")
        row = bot.media_cache_get(key)
        self.assertEqual(row["file_id"], "FID")
        bot.media_cache_put(key, "FID2", "video", "عنوان")
        self.assertEqual(bot.media_cache_get(key)["file_id"], "FID2")
        bot.media_cache_drop(key)
        self.assertIsNone(bot.media_cache_get(key))

    def _session(self):
        sid = "testsess"
        bot._DL_SESSIONS[sid] = {
            "chat_id": CHAT, "user_id": USER,
            "link": {"url": "https://youtu.be/abc",
                     "platform": "youtube",
                     "platform_ar": "يوتيوب"},
            "info": {"title": "مقطع", "uploader": "قناة",
                     "duration": 60, "entry_count": 1},
            "options": [{"height": 720, "width": 1280,
                         "size": 9_000_000,
                         "label": "🎬 1280×720 — 8.6MB"}],
            "clip": None, "created": time.time(),
        }
        self.addCleanup(bot._DL_SESSIONS.pop, sid, None)
        return sid

    def test_options_card_buttons(self):
        sid = self._session()
        text, markup = bot._dl_options_card(
            sid, bot._DL_SESSIONS[sid])
        self.assertIn("يوتيوب", text)
        flat = [b["callback_data"]
                for row in markup["inline_keyboard"] for b in row]
        for expected in (f"dl:{sid}:q0", f"dl:{sid}:file",
                         f"dl:{sid}:mp3_192", f"dl:{sid}:thumb",
                         f"dl:{sid}:clip", f"dl:{sid}:comp25"):
            self.assertIn(expected, flat)

    def test_callback_cache_hit_resends_instantly(self):
        sid = self._session()
        option = {"kind": "video", "height": 720, "duration": 60}
        key = dl.cache_key("https://youtu.be/abc",
                           dl.option_signature(option))
        bot.media_cache_put(key, "CACHEDFID", "video", "مقطع")
        self.addCleanup(bot.media_cache_drop, key)
        calls = []
        with mock.patch.object(
                bot, "tg",
                lambda method, **kw: calls.append((method, kw))):
            handled = bot.download_callback(
                CHAT, USER, f"dl:{sid}:q0")
        self.assertTrue(handled)
        self.assertEqual(calls[0][0], "sendVideo")
        self.assertEqual(calls[0][1]["video"], "CACHEDFID")
        self.assertIn("ذاكرة تيليجرام", self.sent[-1][1])

    def test_callback_unknown_session(self):
        handled = bot.download_callback(CHAT, USER, "dl:nope:q0")
        self.assertTrue(handled)
        self.assertIn("انتهت صلاحية", self.sent[-1][1])

    def test_clip_state_flow(self):
        sid = self._session()
        bot.STATE[CHAT] = {"step": "dl_await_clip", "sid": sid}
        bot.handle_message({
            "chat": {"id": CHAT}, "from": {"id": USER},
            "text": "0:10-0:20"})
        self.assertEqual(bot._DL_SESSIONS[sid]["clip"], (10, 20))
        self.assertIn("القصّ مفعّل", self.sent[-1][1])

    def test_download_command_opens_section(self):
        with mock.patch.dict(os.environ,
                             {"DOWNLOAD_ENABLED": "1"}), \
                mock.patch.object(dl, "engine_available",
                                  return_value=(True, "ok")):
            bot.handle_message({
                "chat": {"id": CHAT}, "from": {"id": USER},
                "text": "/download"})
        self.assertEqual(bot.STATE[CHAT]["step"], "dl_await_url")


class TestDeployPins(unittest.TestCase):
    def test_dockerfile_and_requirements(self):
        dockerfile = open(os.path.join(ROOT, "Dockerfile"),
                          encoding="utf-8").read()
        self.assertIn("ffmpeg", dockerfile)
        self.assertIn("downloader.py", dockerfile)
        req = open(os.path.join(ROOT, "requirements.txt"),
                   encoding="utf-8").read()
        self.assertIn("yt-dlp[default,deno,curl-cffi", req)
        self.assertIn("==2026.12.6", req)

    def test_no_credential_paths_in_downloader(self):
        src = open(os.path.join(ROOT, "downloader.py"),
                   encoding="utf-8").read()
        self.assertIn('"cookiefile": None', src)
        self.assertNotIn("cookiesfrombrowser\": \"", src)
        self.assertIn("DOWNLOAD_ENABLED", src)


if __name__ == "__main__":
    unittest.main()
