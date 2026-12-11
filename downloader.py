#!/usr/bin/env python3
"""
📥 مصنع الوسائط — وحدة التنزيل المعزولة (bot v12.103).

Isolated media-download section for the CyberSecAgent bot. Design rules,
promised to the owner and pinned by tests:

- PUBLIC links only, from a strict host allowlist (YouTube, TikTok,
  Instagram, Facebook, X/Twitter). Any other host — and any IP-literal,
  credentialed, or non-standard-port URL — is refused before any
  network call (SSRF guard). yt-dlp itself is restricted to the five
  platforms' extractors; the generic extractor never runs.
- No login, no cookies, no passwords, ever. When a platform demands
  sign-in (private account, story wall, age gate, bot wall), the user
  gets an honest Arabic explanation, not a workaround.
- One job at a time (DownloadQueue worker thread) so a download can
  never starve the security tools sharing this free-tier container.
  Size cap 49MB (Telegram bot upload ceiling), duration cap, hard
  timeouts, temp dirs always cleaned.
- Kill switch: DOWNLOAD_ENABLED=0 disables this section alone.
- yt_dlp is imported lazily inside functions: if the dependency is
  missing/broken, importing this module (and the whole bot) still
  works and only this section reports itself unavailable.
- Watermark-free output only when the platform's own source provides
  it (yt-dlp's TikTok extractor returns the clean source); nothing
  here processes media to strip marks.
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

# ---------------------------------------------------------------- limits
MAX_SEND_MB = float(os.environ.get("DOWNLOAD_MAX_MB", "49"))
MAX_SEND_BYTES = int(MAX_SEND_MB * 1024 * 1024)
MAX_DURATION_S = int(os.environ.get("DOWNLOAD_MAX_DURATION", "3600"))
# Source ceiling for the compress path (download bigger, shrink to fit).
MAX_SOURCE_BYTES = int(os.environ.get("DOWNLOAD_MAX_SOURCE_MB", "250")) * 1024 * 1024
JOB_TIMEOUT_S = int(os.environ.get("DOWNLOAD_TIMEOUT", "600"))
QUEUE_MAX = int(os.environ.get("DOWNLOAD_QUEUE_MAX", "10"))


def enabled():
    """Kill switch: DOWNLOAD_ENABLED=0/false/no disables the section."""
    return os.environ.get("DOWNLOAD_ENABLED", "1").strip().lower() \
        not in ("0", "false", "no", "off")


def engine_available():
    """(ok, detail) — is yt-dlp importable and ffmpeg present?"""
    try:
        import yt_dlp  # noqa: F401
    except Exception as exc:
        return False, f"yt-dlp غير متاح ({type(exc).__name__})"
    if not shutil.which("ffmpeg"):
        return False, "ffmpeg غير متاح"
    return True, "ok"


# ---------------------------------------------------------------- allowlist
# platform -> (Arabic label, allowed host suffixes). A host matches when
# it equals a suffix or ends with "." + suffix.
PLATFORMS = {
    "youtube": ("يوتيوب", ("youtube.com", "youtu.be",
                           "youtube-nocookie.com")),
    "tiktok": ("تيك توك", ("tiktok.com",)),
    "instagram": ("إنستغرام", ("instagram.com",)),
    "facebook": ("فيسبوك", ("facebook.com", "fb.watch", "fb.com")),
    "x": ("X (تويتر)", ("x.com", "twitter.com")),
}

# yt-dlp extractor allowlist (regexes, fullmatch, case-insensitive):
# the five platforms only — never the generic extractor.
ALLOWED_EXTRACTORS = [
    "youtube", "youtubeytbe", "tiktok", r"vm\.tiktok",
    "instagram", "instagram:story", "facebook", "facebook:reel",
    "twitter", "end",
]

_URL_RE = re.compile(r"https?://[^\s<>()\[\]{}\"'«»]+", re.I)


def extract_first_url(text):
    """First http(s) URL in free text, trailing punctuation trimmed."""
    m = _URL_RE.search(text or "")
    if not m:
        return None
    return m.group(0).rstrip(".,;:!?؟،؛)]}")


class LinkRefused(ValueError):
    """User-facing refusal with an Arabic, honest reason."""


def validate_url(raw):
    """Validate + classify a user link.

    Returns {"url", "platform", "platform_ar", "host"} or raises
    LinkRefused with the exact Arabic reason shown to the user.
    No network access happens here."""
    url = extract_first_url(raw) or (raw or "").strip()
    if not url:
        raise LinkRefused("أرسل رابطًا عامًا من يوتيوب أو تيك توك أو "
                          "إنستغرام أو فيسبوك أو X.")
    if "://" not in url:
        url = "https://" + url
    try:
        parts = urllib.parse.urlparse(url)
    except Exception:
        raise LinkRefused("الرابط غير مفهوم — انسخه كاملًا من التطبيق "
                          "وأعد إرساله.")
    if parts.scheme not in ("http", "https"):
        raise LinkRefused("أقبل روابط http/https فقط.")
    if parts.username or parts.password:
        raise LinkRefused("رابط يحمل بيانات دخول مدمجة — مرفوض. أرسل "
                          "رابط المنشور العام نفسه.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise LinkRefused("الرابط بلا مضيف واضح — انسخه كاملًا وأعد "
                          "إرساله.")
    # IP literals (v4/v6) are never a platform: SSRF guard.
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or ":" in host:
        raise LinkRefused("روابط العناوين الرقمية مرفوضة — أرسل رابط "
                          "المنصة نفسه.")
    try:
        port = parts.port
    except ValueError:
        raise LinkRefused("منفذ الرابط غير صالح.")
    if port not in (None, 80, 443):
        raise LinkRefused("روابط المنافذ غير القياسية مرفوضة.")
    for platform, (label, suffixes) in PLATFORMS.items():
        for suffix in suffixes:
            if host == suffix or host.endswith("." + suffix):
                clean = urllib.parse.urlunparse(
                    ("https", host, parts.path or "/",
                     "", parts.query, ""))
                return {"url": clean, "platform": platform,
                        "platform_ar": label, "host": host}
    raise LinkRefused(
        f"المضيف «{host}» خارج المنصات المدعومة. أدعم الروابط العامة "
        "من: يوتيوب، تيك توك، إنستغرام، فيسبوك، X — فقط.")


_TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "si", "feature", "igsh", "igshid", "_t", "_r",
    "s", "t", "share_id", "sender_device", "is_from_webapp",
    "fbclid", "gclid", "ref_src", "ref_url",
}


def canonical_url(url):
    """Stable form for the file_id cache: tracking params stripped,
    meaningful ones (v=, list=…) kept, order normalized."""
    parts = urllib.parse.urlparse(url)
    host = (parts.hostname or "").lower()
    if host in ("www.youtube.com", "m.youtube.com", "music.youtube.com"):
        host = "youtube.com"
    if host in ("www.instagram.com",):
        host = "instagram.com"
    if host in ("www.tiktok.com", "m.tiktok.com"):
        host = "tiktok.com"
    if host in ("www.facebook.com", "m.facebook.com"):
        host = "facebook.com"
    if host in ("www.x.com", "mobile.twitter.com", "www.twitter.com"):
        host = "x.com" if host.endswith("x.com") else "twitter.com"
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query)
             if k not in _TRACKING_PARAMS]
    query.sort()
    return urllib.parse.urlunparse(
        ("https", host, parts.path.rstrip("/") or "/", "",
         urllib.parse.urlencode(query), ""))


def cache_key(url, option_sig):
    """Cache identity = canonical link + exact chosen option."""
    raw = canonical_url(url) + "|" + option_sig
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- parsing
_AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")


def parse_timestamp(text):
    """'2:10' / '1:02:03' / '90' (seconds) -> int seconds, or None."""
    s = (text or "").strip().translate(_AR_DIGITS)
    if not s:
        return None
    if re.fullmatch(r"\d+", s):
        return int(s)
    m = re.fullmatch(r"(?:(\d+):)?([0-5]?\d):([0-5]\d)", s)
    if not m:
        return None
    hours = int(m.group(1) or 0)
    return hours * 3600 + int(m.group(2)) * 60 + int(m.group(3))


def parse_clip(text):
    """'2:10-2:40' / '2:10 إلى 2:40' -> (start, end) seconds.

    Raises LinkRefused with guidance on any malformed range."""
    s = (text or "").strip().translate(_AR_DIGITS)
    s = s.replace("إلى", "-").replace("الى", "-").replace("–", "-") \
         .replace("—", "-")
    parts = [p.strip() for p in s.split("-") if p.strip()]
    if len(parts) != 2:
        raise LinkRefused("صيغة القصّ: بداية-نهاية، مثال: 2:10-2:40")
    start, end = parse_timestamp(parts[0]), parse_timestamp(parts[1])
    if start is None or end is None:
        raise LinkRefused("صيغة القصّ: بداية-نهاية، مثال: 2:10-2:40 "
                          "(دقائق:ثوانٍ)")
    if end <= start:
        raise LinkRefused("نهاية القصّ يجب أن تكون بعد بدايته.")
    if end - start > MAX_DURATION_S:
        raise LinkRefused(f"الجزء المقصوص أطول من الحد "
                          f"({MAX_DURATION_S // 60} دقيقة).")
    return start, end


def fmt_size(num_bytes):
    if not num_bytes:
        return "حجم غير معلن"
    mb = num_bytes / (1024 * 1024)
    if mb >= 1024:
        return f"{mb / 1024:.2f}GB"
    if mb >= 1:
        return f"{mb:.1f}MB"
    return f"{num_bytes / 1024:.0f}KB"


def fmt_duration(seconds):
    if not seconds:
        return "مدة غير معلنة"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def compress_bitrates(target_mb, duration_s):
    """(video_kbps, audio_kbps) to land under target_mb.

    Budget = target bits / duration, 8% container headroom; audio is
    clamped 64–128kbps, video never below 100kbps."""
    if not duration_s or duration_s <= 0:
        raise LinkRefused("مدة المقطع غير معروفة، فلا أستطيع حساب "
                          "ضغط دقيق.")
    total_kbps = target_mb * 1024 * 8 / duration_s * 0.92
    audio = 128 if total_kbps > 700 else 96 if total_kbps > 350 else 64
    video = max(100, int(total_kbps - audio))
    return video, audio


# ---------------------------------------------------------------- yt-dlp
def _ydl_opts(platform, extra=None):
    opts = {
        "quiet": True,
        "no_warnings": True,
        "noprogress": True,
        "noplaylist": True,
        "socket_timeout": 30,
        "retries": 3,
        "fragment_retries": 3,
        "concurrent_fragment_downloads": 1,
        "restrictfilenames": True,
        "windowsfilenames": True,
        "allowed_extractors": list(ALLOWED_EXTRACTORS),
        # Never any credential material, whatever the environment holds.
        "cookiefile": None,
        "cookiesfrombrowser": None,
        "username": None,
        "password": None,
        "geo_bypass": False,
    }
    if platform != "youtube":
        # TLS impersonation (curl-cffi) materially helps TikTok /
        # Instagram / Facebook answer datacenter IPs. Optional: any
        # failure to set it up just means plain requests.
        try:
            from yt_dlp.networking.impersonate import ImpersonateTarget
            opts["impersonate"] = ImpersonateTarget.from_str("chrome")
        except Exception:
            pass
    if extra:
        opts.update(extra)
    return opts


_LOGIN_HINTS = (
    "login required", "log in", "sign in", "private", "age",
    "confirm your age", "not a bot", "cookies", "authentication",
    "this account is private", "requested content is not available",
    "rate-limit", "rate limit", "too many requests", "http error 429",
    "http error 401", "http error 403",
)


def friendly_error(exc, platform_ar="المنصة"):
    """Map a yt-dlp/network failure to an honest Arabic explanation.
    Never leaks raw internals, never promises a workaround."""
    text = str(exc).lower()
    if any(h in text for h in _LOGIN_HINTS):
        return (f"🔒 {platform_ar} تطلب تسجيل دخول لهذا الرابط "
                "(حساب خاص، أو ستوري خلف جدار الدخول، أو حظر مؤقت "
                "لعنوان الخادم). هذا البوت لا يسجّل دخولًا ولا يطلب "
                "كلمة مرور أو كوكيز أبدًا، فلا أستطيع جلب هذا "
                "المحتوى. جرّب رابط منشور عام آخر.")
    if "unavailable" in text or "removed" in text or "404" in text \
            or "not found" in text or "does not exist" in text:
        return ("❌ المحتوى غير متاح: محذوف، أو الرابط ناقص، أو "
                "مقيّد في بلد الخادم. تأكد من الرابط وأعد المحاولة.")
    if "unsupported url" in text:
        return ("❌ هذا الرابط من المنصة لكنه ليس رابط منشور/مقطع "
                "مباشرًا (ربما صفحة حساب أو قائمة). أرسل رابط "
                "المقطع نفسه.")
    if "timed out" in text or "timeout" in text or "connection" in text:
        return ("⏳ انتهت مهلة الاتصال بالمنصة. جرّب مرة أخرى بعد "
                "قليل.")
    if "max_filesize" in text or "larger than" in text \
            or "file is larger" in text:
        return (f"📦 الملف أكبر من حدّ الإرسال "
                f"({MAX_SEND_MB:.0f}MB). اختر جودة أقل أو خيار "
                "الضغط الذكي.")
    return ("❌ تعذّر جلب هذا الرابط من المنصة الآن. قد تكون المنصة "
            "غيّرت شيئًا أو حظرت الخادم مؤقتًا — جرّب رابطًا عامًا "
            "آخر، وإن تكرر الفشل فالمحرك يحتاج تحديثًا.")


def _first_entry(info):
    """Playlists/carousels: phase 1 handles the first item only and
    says so via the returned flag."""
    if info and info.get("_type") == "playlist" and info.get("entries"):
        entries = [e for e in info["entries"] if e]
        if entries:
            return entries[0], len(entries)
    return info, 1


def probe(url, platform):
    """Metadata only (no download). Returns a compact info dict with
    real format data for the quality buttons. Raises LinkRefused."""
    import yt_dlp
    try:
        with yt_dlp.YoutubeDL(_ydl_opts(platform)) as ydl:
            info = ydl.extract_info(url, download=False)
    except LinkRefused:
        raise
    except Exception as exc:
        raise LinkRefused(friendly_error(
            exc, PLATFORMS[platform][0])) from exc
    if not info:
        raise LinkRefused(friendly_error("unavailable",
                                         PLATFORMS[platform][0]))
    info, entry_count = _first_entry(info)
    duration = info.get("duration")
    if info.get("is_live"):
        raise LinkRefused("🔴 البثوث المباشرة غير مدعومة في هذه "
                          "المرحلة — أرسل رابط مقطع منشور.")
    return {
        "id": str(info.get("id") or ""),
        "title": (info.get("title") or "بدون عنوان").strip(),
        "uploader": (info.get("uploader") or info.get("channel")
                     or "").strip(),
        "duration": duration,
        "webpage_url": info.get("webpage_url") or url,
        "formats": info.get("formats") or [],
        "thumbnails": info.get("thumbnails") or [],
        "thumbnail": info.get("thumbnail"),
        "entry_count": entry_count,
        "ext": info.get("ext"),
    }


def _format_size(fmt):
    return fmt.get("filesize") or fmt.get("filesize_approx") or 0


def quality_options(info):
    """Deduped video quality ladder from REAL format data.

    One option per height (best bitrate at that height), estimated
    size = video stream + best audio stream when separate. Sorted
    high→low, capped at 6. Each: {height, width, size, label}."""
    formats = info.get("formats") or []
    duration = info.get("duration") or 0
    audio_best = 0
    for f in formats:
        if f.get("acodec") not in (None, "none") \
                and f.get("vcodec") in (None, "none"):
            size = _format_size(f)
            if not size and f.get("abr") and duration:
                size = int(f["abr"] * 1000 / 8 * duration)
            audio_best = max(audio_best, size or 0)
    by_height = {}
    for f in formats:
        if f.get("vcodec") in (None, "none"):
            continue
        height = f.get("height")
        if not height:
            continue
        size = _format_size(f)
        if not size and f.get("tbr") and duration:
            size = int(f["tbr"] * 1000 / 8 * duration)
        if f.get("acodec") in (None, "none"):
            size = (size or 0) + audio_best
        current = by_height.get(height)
        score = (f.get("tbr") or 0)
        if current is None or score > current["_score"]:
            by_height[height] = {
                "height": int(height),
                "width": int(f.get("width") or 0),
                "size": int(size or 0),
                "_score": score,
            }
    options = [by_height[h] for h in sorted(by_height, reverse=True)]
    # Thin a long ladder: keep top, then spread (max 6 buttons).
    if len(options) > 6:
        keep = [options[0]]
        step = (len(options) - 1) / 5
        for i in range(1, 6):
            cand = options[round(i * step)]
            if cand not in keep:
                keep.append(cand)
        options = keep
    for opt in options:
        opt.pop("_score", None)
        dims = f"{opt['width']}×{opt['height']}" if opt["width"] \
            else f"{opt['height']}p"
        opt["label"] = f"🎬 {dims} — {fmt_size(opt['size'])}"
        if opt["size"] and opt["size"] > MAX_SEND_BYTES:
            opt["label"] += " ⚠️ أكبر من حد الإرسال"
    return options


def best_thumbnail(info):
    """Highest-resolution thumbnail URL from real metadata, or None."""
    thumbs = [t for t in (info.get("thumbnails") or []) if t.get("url")]
    if thumbs:
        best = max(thumbs, key=lambda t: (t.get("width") or 0)
                   * (t.get("height") or 0))
        return best["url"]
    return info.get("thumbnail")


def _format_selector(height):
    if height:
        return (f"bv*[height<={int(height)}]+ba/"
                f"b[height<={int(height)}]/bv*+ba/b")
    return "bv*+ba/b"


def download_media(url, platform, option, workdir):
    """Download one chosen option into workdir. Returns (path, meta).

    option: {"kind": video|file|mp3|thumb|compress,
             "height": int|None, "bitrate": int (mp3),
             "target_mb": float (compress),
             "clip": (start, end)|None, "duration": seconds|None}
    Raises LinkRefused with a user-facing Arabic reason."""
    import yt_dlp
    kind = option.get("kind") or "video"
    clip = option.get("clip")
    duration = option.get("duration")
    if duration and duration > MAX_DURATION_S and not clip:
        raise LinkRefused(
            f"⏱️ مدة المقطع {fmt_duration(duration)} تتجاوز حدّ "
            f"القسم ({MAX_DURATION_S // 60} دقيقة). استخدم القصّ "
            "من–إلى لجلب جزء منه.")
    outtmpl = os.path.join(workdir, "media.%(ext)s")
    extra = {"outtmpl": outtmpl}
    if kind == "mp3":
        extra["format"] = "ba/b"
        extra["postprocessors"] = [{
            "key": "FFmpegExtractAudio",
            "preferredcodec": "mp3",
            "preferredquality": str(option.get("bitrate") or 192),
        }]
        extra["max_filesize"] = MAX_SEND_BYTES
    elif kind == "thumb":
        extra.update({"skip_download": True, "writethumbnail": True,
                      "format": "bv*+ba/b"})
    elif kind == "compress":
        extra["format"] = _format_selector(option.get("height") or 1080)
        extra["merge_output_format"] = "mp4"
        extra["max_filesize"] = MAX_SOURCE_BYTES
    else:  # video / file — original streams merged, never re-encoded
        extra["format"] = _format_selector(option.get("height"))
        extra["merge_output_format"] = "mp4"
        extra["max_filesize"] = MAX_SEND_BYTES
    if clip:
        from yt_dlp.utils import download_range_func
        extra["download_ranges"] = download_range_func(
            None, [(int(clip[0]), int(clip[1]))])
        extra["force_keyframes_at_cuts"] = False
    try:
        with yt_dlp.YoutubeDL(_ydl_opts(platform, extra)) as ydl:
            info = ydl.extract_info(url, download=True)
    except LinkRefused:
        raise
    except Exception as exc:
        raise LinkRefused(friendly_error(
            exc, PLATFORMS[platform][0])) from exc
    info, _ = _first_entry(info or {})
    files = [os.path.join(workdir, name) for name in os.listdir(workdir)
             if os.path.isfile(os.path.join(workdir, name))
             and not name.endswith((".part", ".ytdl"))]
    if not files:
        raise LinkRefused(friendly_error("unavailable",
                                         PLATFORMS[platform][0]))
    if kind == "thumb":
        images = [f for f in files if f.lower().endswith(
            (".jpg", ".jpeg", ".png", ".webp"))]
        if not images:
            raise LinkRefused("🖼️ لا توجد صورة غلاف متاحة لهذا "
                              "الرابط.")
        path = max(images, key=os.path.getsize)
    elif kind == "mp3":
        audios = [f for f in files if f.lower().endswith(".mp3")]
        if not audios:
            raise LinkRefused("🎵 تعذّر استخراج الصوت من هذا الرابط.")
        path = max(audios, key=os.path.getsize)
    else:
        videos = [f for f in files if f.lower().endswith(
            (".mp4", ".mkv", ".webm", ".mov"))]
        path = max(videos or files, key=os.path.getsize)
    if kind == "compress":
        target_mb = float(option.get("target_mb") or 25)
        clip_dur = (clip[1] - clip[0]) if clip else \
            (info.get("duration") or duration)
        path = compress_file(path, target_mb, clip_dur, workdir)
    size = os.path.getsize(path)
    if size > MAX_SEND_BYTES:
        raise LinkRefused(
            f"📦 الناتج {fmt_size(size)} أكبر من حدّ إرسال تيليجرام "
            f"للبوتات ({MAX_SEND_MB:.0f}MB). اختر جودة أقل أو "
            "الضغط الذكي.")
    if size == 0:
        raise LinkRefused(friendly_error("unavailable",
                                         PLATFORMS[platform][0]))
    meta = {
        "title": (info.get("title") or "media").strip(),
        "duration": info.get("duration") or duration,
        "width": info.get("width"), "height": info.get("height"),
        "size": size,
    }
    return path, meta


def compress_file(path, target_mb, duration_s, workdir):
    """ffmpeg re-encode to land under target_mb (smart compression).
    One retry at 82% bitrate if the first pass overshoots."""
    if os.path.getsize(path) <= target_mb * 1024 * 1024:
        return path
    if not duration_s:
        duration_s = probe_duration(path)
    video_kbps, audio_kbps = compress_bitrates(target_mb, duration_s)
    out = os.path.join(workdir, "compressed.mp4")
    for attempt in range(2):
        scale = "scale='min(1280,iw)':-2"
        cmd = [
            "ffmpeg", "-y", "-v", "error", "-i", path,
            "-vf", scale, "-c:v", "libx264", "-preset", "veryfast",
            "-b:v", f"{video_kbps}k", "-maxrate", f"{video_kbps}k",
            "-bufsize", f"{video_kbps * 2}k",
            "-c:a", "aac", "-b:a", f"{audio_kbps}k",
            "-movflags", "+faststart", out,
        ]
        try:
            subprocess.run(cmd, check=True, timeout=JOB_TIMEOUT_S,
                           capture_output=True, text=True)
        except Exception as exc:
            raise LinkRefused("❌ تعذّر ضغط المقطع في بيئة الخادم "
                              "الحالية.") from exc
        if os.path.getsize(out) <= target_mb * 1024 * 1024 * 1.02:
            return out
        video_kbps = int(video_kbps * 0.82)
    return out


def probe_duration(path):
    """Seconds via ffprobe, or None."""
    try:
        out = subprocess.run(
            ["ffprobe", "-v", "error", "-show_entries",
             "format=duration", "-of", "json", path],
            capture_output=True, text=True, timeout=30, check=True)
        return float(json.loads(out.stdout)["format"]["duration"])
    except Exception:
        return None


def probe_dimensions(path):
    """(width, height, duration) via ffprobe, Nones when unknown."""
    try:
        out = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "v:0",
             "-show_entries", "stream=width,height",
             "-show_entries", "format=duration", "-of", "json", path],
            capture_output=True, text=True, timeout=30, check=True)
        data = json.loads(out.stdout)
        stream = (data.get("streams") or [{}])[0]
        dur = (data.get("format") or {}).get("duration")
        return (stream.get("width"), stream.get("height"),
                int(float(dur)) if dur else None)
    except Exception:
        return None, None, None


# ---------------------------------------------------------------- queue
class DownloadQueue:
    """One job at a time on a daemon worker thread.

    The bot's update consumer is single-threaded; every probe and
    download runs here instead, so the security tools never wait
    behind a media job — and media jobs never pile onto the small
    free-tier container. Jobs are callables taking no arguments;
    each is responsible for its own user-facing error reporting,
    and a crashing job never kills the worker."""

    def __init__(self, maxsize=QUEUE_MAX):
        self._maxsize = maxsize
        self._lock = threading.Lock()
        self._pending = []          # [(user_id, fn)]
        self._running_user = None
        self._worker = None

    def _ensure_worker(self):
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(
                target=self._run, name="media-download-worker",
                daemon=True)
            self._worker.start()

    def enqueue(self, user_id, fn):
        """Queue fn for user_id. Returns 1-based position (1 = runs
        next / now), or None when the queue is full or this user
        already has a job waiting/running."""
        with self._lock:
            if self._running_user == user_id or \
                    any(u == user_id for u, _ in self._pending):
                return None
            if len(self._pending) >= self._maxsize:
                return None
            self._pending.append((user_id, fn))
            position = len(self._pending) + \
                (1 if self._running_user is not None else 0)
            self._ensure_worker()
            return position

    def position_of(self, user_id):
        with self._lock:
            if self._running_user == user_id:
                return 0
            for i, (u, _) in enumerate(self._pending):
                if u == user_id:
                    return i + 1 + \
                        (1 if self._running_user is not None else 0)
            return None

    def _run(self):
        while True:
            with self._lock:
                if not self._pending:
                    self._worker = None
                    return
                user_id, fn = self._pending.pop(0)
                self._running_user = user_id
            try:
                fn()
            except Exception as exc:  # job reports its own errors
                print("media job error:", type(exc).__name__, exc)
            finally:
                with self._lock:
                    self._running_user = None


# ---------------------------------------------------------------- telegram
_SEND_METHODS = {
    "video": ("sendVideo", "video", "video/mp4"),
    "file": ("sendDocument", "document", "application/octet-stream"),
    "mp3": ("sendAudio", "audio", "audio/mpeg"),
    "thumb": ("sendPhoto", "photo", "image/jpeg"),
}


def extract_file_id(result, kind):
    """file_id from a Telegram send result, by media kind."""
    if not isinstance(result, dict):
        return None
    msg = result.get("result") or {}
    if kind == "video":
        return (msg.get("video") or {}).get("file_id")
    if kind == "mp3":
        return (msg.get("audio") or {}).get("file_id")
    if kind == "thumb":
        photos = msg.get("photo") or []
        return photos[-1].get("file_id") if photos else None
    return (msg.get("document") or {}).get("file_id")


def send_file(token, chat_id, path, kind, caption=None, title=None,
              duration=None):
    """Stream a local file to Telegram (multipart, chunked — the
    file never loads whole into RAM). Returns the API result dict;
    raises RuntimeError on HTTP/API failure. The token is used only
    in the request path and never logged."""
    method, field, ctype = _SEND_METHODS.get(
        kind, _SEND_METHODS["file"])
    if kind == "file" and path.lower().endswith(".mp4"):
        ctype = "video/mp4"
    if kind == "thumb" and path.lower().endswith(".png"):
        ctype = "image/png"
    boundary = "HarisMedia" + uuid.uuid4().hex
    filename = os.path.basename(path)
    fields = [("chat_id", str(chat_id))]
    if caption:
        fields.append(("caption", caption[:1024]))
    if kind == "video":
        fields.append(("supports_streaming", "true"))
        width, height, dur = probe_dimensions(path)
        if width:
            fields.append(("width", str(width)))
        if height:
            fields.append(("height", str(height)))
        if dur or duration:
            fields.append(("duration", str(int(dur or duration))))
    if kind == "mp3":
        if title:
            fields.append(("title", title[:64]))
        if duration:
            fields.append(("duration", str(int(duration))))
    head = b""
    for name, value in fields:
        head += (f"--{boundary}\r\nContent-Disposition: form-data; "
                 f"name=\"{name}\"\r\n\r\n{value}\r\n").encode("utf-8")
    head += (f"--{boundary}\r\nContent-Disposition: form-data; "
             f"name=\"{field}\"; filename=\"{filename}\"\r\n"
             f"Content-Type: {ctype}\r\n\r\n").encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode()
    size = os.path.getsize(path)
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=300)
    try:
        conn.putrequest("POST", f"/bot{token}/{method}")
        conn.putheader("Content-Type",
                       f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length",
                       str(len(head) + size + len(tail)))
        conn.endheaders()
        conn.send(head)
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(256 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
        conn.send(tail)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
    finally:
        conn.close()
    try:
        data = json.loads(body)
    except Exception:
        raise RuntimeError(f"telegram HTTP {resp.status}: {body[:200]}")
    if not data.get("ok"):
        raise RuntimeError(
            f"telegram {method} failed: "
            f"{data.get('description', body[:200])}")
    return data


def make_workdir():
    return tempfile.mkdtemp(prefix="haris-media-")


def cleanup_workdir(path):
    if path:
        shutil.rmtree(path, ignore_errors=True)


def option_signature(option):
    """Stable signature of a chosen option for the file_id cache."""
    clip = option.get("clip")
    clip_sig = f"{int(clip[0])}-{int(clip[1])}" if clip else "-"
    return (f"{option.get('kind')}|h={option.get('height') or '-'}"
            f"|b={option.get('bitrate') or '-'}"
            f"|t={option.get('target_mb') or '-'}|c={clip_sig}")


def now_ts():
    return time.time()
