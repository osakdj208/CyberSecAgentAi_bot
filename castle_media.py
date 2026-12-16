"""castle_media — أدوات الوسائط واللقطات من قسم «قلعة هاريس الرقمية».

الأدوات: 12 (EXIF) · 24 (صورة بروفايل) · 25 (حزمة مقاسات) ·
35 (رؤى من لقطة إحصاءات) · 37 (مواصفات فيديو) · 38 (مواصفات صورة) ·
39 (أفضل أغلفة) · 40 (تفريغ صوتي/ترجمة) · 42 (خصوصية من لقطة) ·
43 (تنبيه دخول من لقطة).

الاعتماديات: stdlib فقط + Pillow باستيراد كسول محمي (إن غابت تعلن
الأداة تعذّرها بـ CastleMediaError أو قاموس ok=False، ولا تنهار الوحدة).
ffmpeg/ffprobe و tesseract و whisper أدوات CLI خارجية تُستدعى عبر
subprocess بمهلات وحدود حجم، ويُعلن غيابها بصدق. لا مكتبات ثقيلة.

API
---
media_capabilities() -> dict
    {pillow, ffmpeg, ffprobe, tesseract, whisper: bool, card}
ocr_available() -> bool
ocr_image(path_or_bytes, lang="ara+eng") -> str | None
    None إن غاب tesseract أو فشل؛ لا ينهار أبداً.

# 12 — EXIF
exif_report(image_bytes) -> dict   # {ok, format, width, height, make,
    # model, software, datetime, datetime_original, gps:{lat,lon,
    # altitude}|None, tags, risk, card} — الإحداثيات كاملة للمالك نفسه
    # مع تحذير صريح في البطاقة.
strip_exif(image_bytes) -> bytes   # نسخة منزوعة البيانات (ترفع
    # CastleMediaError إن غابت Pillow أو فسدت الصورة)

# 24 — صورة بروفايل
profile_photo_check(image_bytes) -> dict  # {ok, width, height, aspect,
    # sharpness, sharpness_label, brightness, score, recommendations, card}
circular_preview(image_bytes, size=512) -> bytes  # PNG بقصّ دائري

# 25 — حزمة مقاسات (قصّ مركزي، JPEG)
size_pack(image_bytes) -> dict[str, bytes]  # مفاتيح SIZE_PACK_SPECS:
    # ig_profile 320x320 · ig_post_square 1080x1080 ·
    # ig_post_portrait 1080x1350 · ig_story_reel 1080x1920 ·
    # fb_profile 720x720 · fb_cover 1640x924 · fb_post 1200x630

# 35 — رؤى من نص OCR لقطة إحصاءات (عربي/إنجليزي)
insights_from_ocr(text) -> dict  # {ok, metrics, derived, found, missing,
    # recommendations, card}

# 37 — مواصفات فيديو عبر ffprobe
video_spec_check(path) -> dict  # {ok, width, height, ratio, fps,
    # duration_s, size_bytes, bitrate, video_codec, audio_codec,
    # checks:[{name,status,detail}], card} — ok=False مع سبب إن غاب ffprobe

# 38 — مواصفات صورة
image_spec_check(image_bytes) -> dict  # {ok, width, height, ratio,
    # size_bytes, format, sharpness, brightness, detail_density,
    # checks, card}

# 39 — أفضل أغلفة من فيديو
best_covers(video_path, count=9) -> list[dict]
    # [{ts, score, sharpness, brightness, jpeg_bytes}] مرتبة بالأفضل؛
    # ترفع CastleMediaError إن غاب ffmpeg/Pillow أو فسد الفيديو.

# 40 — تفريغ/ترجمة — بصدق كامل
transcribe(video_path, workdir) -> dict
    # {ok, reason, audio_path, duration_s, segments:[{start,end,text}],
    #  srt_template, srt_path, card}
    # ok=True فقط إن وُجد whisper CLI في PATH ونجح فعلاً وأنتج نصاً.
    # وإلا ok=False مع صوت مستخرج (16kHz mono WAV) ومقاطع كلام من
    # silencedetect وقالب SRT جاهز للملء اليدوي. لا ادعاء تفريغ لم يحدث.

# 42 — خصوصية من نص OCR لقطة إعدادات
privacy_settings_from_ocr(text) -> dict  # {ok, items:[{key,label,found,
    # state,critical,advice}], coverage_score, missing_critical, card}
    # الدرجة «تغطية فحص» لا أمان فعلي: وجود البند في اللقطة ≠ تفعيله.

# 43 — تنبيه دخول من نص OCR
login_alert_from_ocr(text) -> dict  # {ok, device, browser, location, ip,
    # time_text, new_device, flags, needs_owner_confirmation=True, card}
    # الحكم النهائي للمالك دائماً؛ الأداة تستخرج وتُنبّه فقط.

كل بطاقة (card) عربية بنتائج محسوبة وحدود معلنة. حدود الحجم والمهلات
في الثوابت أسفل. لا تُرفع أي بيانات لأي خدمة؛ كل شيء محلي.
"""
import io
import json
import math
import os
import re
import shutil
import subprocess
import tempfile

# ---------------------------------------------------------------- حدود
MAX_IMAGE_BYTES = 20 * 1024 * 1024        # 20MB للصورة الواحدة
MAX_VIDEO_BYTES = 250 * 1024 * 1024       # 250MB لملف فيديو محلي
MAX_PIXELS = 40_000_000                   # حماية من قنابل فك الضغط
MAX_OCR_BYTES = 20 * 1024 * 1024
MAX_TRANSCRIBE_S = 3600                   # ساعة تفريغ كحد أقصى
FFPROBE_TIMEOUT_S = 30
FFMPEG_FRAME_TIMEOUT_S = 60
FFMPEG_AUDIO_TIMEOUT_S = 300
TESSERACT_TIMEOUT_S = 60
WHISPER_TIMEOUT_S = int(os.environ.get("CASTLE_WHISPER_TIMEOUT", "900"))
WHISPER_MODEL = os.environ.get("CASTLE_WHISPER_MODEL", "tiny")

SIZE_PACK_SPECS = {
    "ig_profile": (320, 320),
    "ig_post_square": (1080, 1080),
    "ig_post_portrait": (1080, 1350),
    "ig_story_reel": (1080, 1920),
    "fb_profile": (720, 720),
    "fb_cover": (1640, 924),
    "fb_post": (1200, 630),
}


class CastleMediaError(ValueError):
    """تعذّر صادق: اعتماد غائب أو مدخل فاسد أو حدّ متجاوز."""


# ------------------------------------------------------------ اعتماديات
def _pil():
    """استيراد كسول محمي لـ Pillow؛ يرجع (Image, ImageOps, ImageDraw) أو None."""
    try:
        from PIL import Image, ImageDraw, ImageOps
        return Image, ImageOps, ImageDraw
    except Exception:
        return None


def _require_pil():
    pil = _pil()
    if pil is None:
        raise CastleMediaError(
            "مكتبة Pillow غير متوفرة على هذا الخادم، فتعذّرت معالجة الصورة. "
            "ثبّتها (pip install Pillow) ثم أعد المحاولة.")
    return pil


def media_capabilities():
    caps = {
        "pillow": _pil() is not None,
        "ffmpeg": shutil.which("ffmpeg") is not None,
        "ffprobe": shutil.which("ffprobe") is not None,
        "tesseract": shutil.which("tesseract") is not None,
        "whisper": shutil.which("whisper") is not None,
    }
    names = {"pillow": "Pillow (معالجة صور)", "ffmpeg": "ffmpeg (فيديو/صوت)",
             "ffprobe": "ffprobe (فحص فيديو)",
             "tesseract": "tesseract (OCR عربي/إنجليزي)",
             "whisper": "whisper (تفريغ صوتي)"}
    lines = [f"🧰 قدرات الوسائط على هذا الخادم: "
             f"{sum(1 for v in caps.values() if v)}/5 متوفرة"]
    for k, label in names.items():
        lines.append(("✅ " if caps[k] else "⛔ ") + label +
                     ("" if caps[k] else " — غير متوفر، أدواته ستعلن تعذّرها"))
    lines.append(f"المصدر والحد: فحص PATH المحلي لخمس أدوات · "
                 f"متوفرة {sum(1 for v in caps.values() if v)} · "
                 f"غائبة {sum(1 for v in caps.values() if not v)}")
    caps["card"] = "\n".join(lines)
    return caps


def _run(cmd, timeout):
    """subprocess بمهلة؛ يرجع CompletedProcess أو يرفع CastleMediaError."""
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CastleMediaError(
            f"تجاوزت الأداة الخارجية مهلة {timeout} ثانية وأُوقفت.")
    except OSError as exc:
        raise CastleMediaError(f"تعذّر تشغيل الأداة الخارجية: {exc}")


# ------------------------------------------------------------ صور: أساس
def _open_image(image_bytes):
    Image, ImageOps, _ = _require_pil()
    if not image_bytes:
        raise CastleMediaError("الصورة فارغة.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise CastleMediaError(
            f"الصورة أكبر من حدّ {MAX_IMAGE_BYTES // (1024*1024)}MB.")
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except Exception:
        raise CastleMediaError("تعذّر قراءة الصورة؛ الملف تالف أو ليس صورة.")
    if img.width * img.height > MAX_PIXELS:
        raise CastleMediaError("أبعاد الصورة ضخمة فوق حدّ الأمان.")
    fmt = img.format
    img = ImageOps.exif_transpose(img)  # تطبيق اتجاه EXIF قبل أي قصّ
    return img, fmt


def _center_crop(img, ratio_w, ratio_h):
    w, h = img.size
    target = ratio_w / ratio_h
    if w / h > target:
        new_w = int(h * target)
        x = (w - new_w) // 2
        return img.crop((x, 0, x + new_w, h))
    new_h = int(w / target)
    y = (h - new_h) // 2
    return img.crop((0, y, w, y + new_h))


def _jpeg_bytes(img, quality=90):
    Image, _, _ = _require_pil()
    if img.mode not in ("RGB", "L"):
        bg = Image.new("RGB", img.size, (255, 255, 255))
        if img.mode in ("RGBA", "LA", "P"):
            rgba = img.convert("RGBA")
            bg.paste(rgba, mask=rgba.split()[-1])
            img = bg
        else:
            img = img.convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def _image_metrics(img):
    """حدة (تباين لابلاسيان)، إضاءة، تباين، كثافة تفاصيل — بلا numpy."""
    gray = img.convert("L")
    if max(gray.size) > 512:
        gray.thumbnail((512, 512))
    w, h = gray.size
    px = list(gray.getdata())
    n = len(px)
    mean = sum(px) / n if n else 0.0
    var = sum((p - mean) ** 2 for p in px) / n if n else 0.0
    lap_sum = lap_sq = 0.0
    lap_n = detail = 0
    for y in range(1, h - 1):
        row = y * w
        for x in range(1, w - 1):
            i = row + x
            lap = px[i - w] + px[i + w] + px[i - 1] + px[i + 1] - 4 * px[i]
            lap_sum += lap
            lap_sq += lap * lap
            lap_n += 1
            if abs(lap) > 30:
                detail += 1
    if lap_n:
        lap_mean = lap_sum / lap_n
        sharpness = lap_sq / lap_n - lap_mean ** 2
        detail_density = round(100.0 * detail / lap_n, 2)
    else:
        sharpness, detail_density = 0.0, 0.0
    return {"sharpness": round(sharpness, 1), "brightness": round(mean, 1),
            "contrast": round(math.sqrt(var), 1),
            "detail_density": detail_density}


def _sharpness_label(v):
    if v < 50:
        return "ضبابية/ناعمة جداً"
    if v < 200:
        return "ناعمة"
    if v < 1000:
        return "حادة جيدة"
    return "حادة جداً"


def _fmt_bytes(n):
    if n is None:
        return "0B"
    if n < 1024:
        return f"{n}B"
    if n < 1024 * 1024:
        return f"{n/1024:.1f}KB"
    return f"{n/(1024*1024):.2f}MB"


def _ratio_str(w, h):
    if not w or not h:
        return "0:0"
    g = math.gcd(w, h)
    return f"{w//g}:{h//g}"


# ------------------------------------------------------------ 12: EXIF
def _rational_float(v):
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _dms_to_decimal(dms, ref):
    try:
        d, m, s = (_rational_float(x) for x in dms)
        if None in (d, m, s):
            return None
        dec = d + m / 60.0 + s / 3600.0
        if str(ref).upper() in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except (TypeError, ValueError):
        return None


def exif_report(image_bytes):
    """12: قراءة EXIF حقيقية. الإحداثيات كاملة لأنها صورة المالك نفسه،
    مع تحذير صريح؛ استخدم strip_exif قبل أي مشاركة."""
    Image, _, _ = _require_pil()
    if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
        raise CastleMediaError("الصورة فارغة أو فوق حدّ الحجم.")
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except Exception:
        raise CastleMediaError("تعذّر قراءة الصورة؛ الملف تالف أو ليس صورة.")
    from PIL.ExifTags import GPSTAGS, TAGS
    exif = img.getexif()
    tags = {}
    for tag_id, value in exif.items():
        if tag_id in (0x8825, 0x8769, 0xA005):  # مؤشرات IFD فرعية
            continue
        name = TAGS.get(tag_id, str(tag_id))
        text = str(value).strip("\x00 ").strip()
        if text:
            tags[name] = text[:200]
    try:
        exif_ifd = exif.get_ifd(0x8769)
    except Exception:
        exif_ifd = {}
    for tag_id, value in (exif_ifd or {}).items():
        name = TAGS.get(tag_id, str(tag_id))
        if name not in tags:
            text = str(value).strip("\x00 ").strip()
            if text:
                tags[name] = text[:200]
    gps = None
    try:
        gps_ifd = exif.get_ifd(0x8825) or {}
    except Exception:
        gps_ifd = {}
    if gps_ifd:
        named = {GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
        lat = _dms_to_decimal(named.get("GPSLatitude"),
                              named.get("GPSLatitudeRef"))
        lon = _dms_to_decimal(named.get("GPSLongitude"),
                              named.get("GPSLongitudeRef"))
        alt = _rational_float(named.get("GPSAltitude"))
        if lat is not None and lon is not None:
            gps = {"lat": lat, "lon": lon,
                   "altitude_m": round(alt, 1) if alt is not None else None}
    report = {
        "ok": True, "format": img.format, "width": img.width,
        "height": img.height, "size_bytes": len(image_bytes),
        "make": tags.get("Make"), "model": tags.get("Model"),
        "software": tags.get("Software"),
        "datetime": tags.get("DateTime"),
        "datetime_original": tags.get("DateTimeOriginal"),
        "gps": gps, "tags": tags,
    }
    if gps:
        report["risk"] = "عالية — موقع دقيق مكشوف"
    elif report["model"] or report["datetime_original"]:
        report["risk"] = "متوسطة — جهاز ووقت مكشوفان"
    elif tags:
        report["risk"] = "منخفضة — بيانات وصفية محدودة"
    else:
        report["risk"] = "لا بيانات EXIF ظاهرة"
    lines = ["🕵️ فحص EXIF — ما تخفيه صورتك (12)",
             f"الأبعاد: {img.width}×{img.height} · الحجم: "
             f"{_fmt_bytes(len(image_bytes))} · الصيغة: {img.format or '0'}"]
    if report["make"] or report["model"]:
        lines.append(f"📷 الجهاز: {report['make'] or ''} "
                     f"{report['model'] or ''}".strip())
    if report["software"]:
        lines.append(f"🛠 البرنامج: {report['software']}")
    when = report["datetime_original"] or report["datetime"]
    if when:
        lines.append(f"🕐 وقت الالتقاط/التعديل: {when}")
    if gps:
        lines.append(f"📍 الموقع (لك وحدك، كاملاً): {gps['lat']}, {gps['lon']}"
                     + (f" · ارتفاع {gps['altitude_m']}م"
                        if gps["altitude_m"] is not None else ""))
        lines.append("⚠️ تحذير: من يحصل على الملف الأصلي يرى هذا الموقع "
                     "بدقة أمتار. انزع البيانات قبل المشاركة.")
    else:
        lines.append("📍 إحداثيات GPS مقاسة: 0 في هذه الصورة.")
    if not tags and not gps:
        lines.append("لا بيانات EXIF إطلاقاً — غالباً نُزعت سابقاً أو "
                     "التُقطت بلقطة شاشة.")
    lines.append(f"درجة الانكشاف: {report['risk']} · وسوم EXIF "
                 f"مقاسة: {len(tags)} · GPS: {1 if gps else 0}/1 · "
                 f"جهاز معلن: {1 if report['model'] else 0}/1")
    lines.append(f"المصدر والحد: ملف الصورة المُدخل نفسه "
                 f"({_fmt_bytes(len(image_bytes))} · "
                 f"{img.width}×{img.height})؛ بعض المنصات تنزع "
                 "EXIF عند الرفع وبعضها لا — انزعها قبل الإرسال.")
    report["card"] = "\n".join(lines)
    return report


def strip_exif(image_bytes):
    """12: نسخة منزوعة EXIF (مع تثبيت الاتجاه البصري قبل النزع)."""
    img, fmt = _open_image(image_bytes)
    if fmt == "PNG":
        buf = io.BytesIO()
        img.save(buf, format="PNG")  # بلا أي بيانات وصفية من الأصل
        return buf.getvalue()
    return _jpeg_bytes(img, quality=92)


# -------------------------------------------------- 24: صورة بروفايل
def profile_photo_check(image_bytes):
    img, fmt = _open_image(image_bytes)
    w, h = img.size
    m = _image_metrics(img)
    recs = []
    min_side = min(w, h)
    res_score = 40 if min_side >= 1080 else 32 if min_side >= 720 else \
        22 if min_side >= 320 else 12 if min_side >= 150 else 4
    if min_side < 320:
        recs.append("الدقة أقل من 320px — ستظهر ضبابية؛ استخدم صورة أكبر.")
    elif min_side < 720:
        recs.append("الدقة مقبولة للعرض الصغير؛ 1080px أو أكثر أفضل.")
    sharp_score = round(30 * min(1.0, math.log1p(m["sharpness"]) /
                                 math.log1p(1000)))
    if m["sharpness"] < 50:
        recs.append("الصورة ناعمة/ضبابية — جرّب لقطة أحدة أو إضاءة أقوى.")
    bright = m["brightness"]
    bright_score = 15 if 90 <= bright <= 185 else 9 if 60 <= bright <= 215 \
        else 3
    if bright < 60:
        recs.append("الصورة معتمة؛ ارفع الإضاءة حتى يظهر الوجه بوضوح.")
    elif bright > 215:
        recs.append("الصورة مفرطة الإضاءة؛ خفّف السطوع/التعريض.")
    aspect = w / h if h else 0
    square_score = 15 if 0.9 <= aspect <= 1.11 else 9 if 0.75 <= aspect <= 1.33 \
        else 3
    if square_score < 15:
        recs.append("الصورة ليست مربعة؛ القصّ الدائري سيقتطع من الجوانب — "
                    "وسّط الوجه واترك هامشاً حوله.")
    score = res_score + sharp_score + bright_score + square_score
    verdict = "ممتازة كبروفايل" if score >= 85 else "جيدة" if score >= 65 \
        else "تحتاج تحسيناً" if score >= 45 else "ضعيفة كبروفايل"
    if not recs:
        recs.append("لا ملاحظات؛ جرّب المعاينة الدائرية قبل الاعتماد.")
    report = {"ok": True, "width": w, "height": h, "format": fmt,
              "size_bytes": len(image_bytes), "aspect": round(aspect, 3),
              "sharpness": m["sharpness"],
              "sharpness_label": _sharpness_label(m["sharpness"]),
              "brightness": bright, "contrast": m["contrast"],
              "score": score, "verdict": verdict, "recommendations": recs}
    report["card"] = "\n".join([
        "👤 فحص صورة البروفايل (24)",
        f"الأبعاد: {w}×{h} · النسبة {_ratio_str(w, h)} · "
        f"الحجم {_fmt_bytes(len(image_bytes))}",
        f"الحدة: {m['sharpness']} ({report['sharpness_label']}) · "
        f"الإضاءة: {bright}/255 · التباين: {m['contrast']}",
        f"الدرجة: {score}/100 — {verdict}",
        "التوصيات:"] + [f"• {r}" for r in recs] + [
        f"المصدر والحد: ملف الصورة المُدخل ({_fmt_bytes(len(image_bytes))}"
        f" · {w}×{h} · {fmt or '0'})؛ قياس حدة وإضاءة ونسبة "
        "فقط، بلا كشف وجوه."])
    return report


def circular_preview(image_bytes, size=512):
    """24: معاينة القصّ الدائري كما تظهر في البروفايل (PNG شفاف الحواف)."""
    Image, _, ImageDraw = _require_pil()
    img, _ = _open_image(image_bytes)
    size = max(64, min(int(size), 1024))
    square = _center_crop(img.convert("RGBA"), 1, 1).resize((size, size))
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, size - 1, size - 1), fill=255)
    square.putalpha(mask)
    buf = io.BytesIO()
    square.save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------- 25: حزمة مقاسات
def size_pack(image_bytes):
    """25: قصّ مركزي لكل مقاس معلن؛ JPEG. إن كان المصدر أصغر من المقاس
    يُكبَّر (قد يلين) — الأبعاد الخارجة مطابقة للمواصفة دائماً."""
    Image, _, _ = _require_pil()
    img, _ = _open_image(image_bytes)
    out = {}
    for key, (tw, th) in SIZE_PACK_SPECS.items():
        cropped = _center_crop(img, tw, th)
        resized = cropped.resize((tw, th), Image.LANCZOS)
        out[key] = _jpeg_bytes(resized, quality=90)
    return out


# ------------------------------------------------------------ OCR
def ocr_available():
    return shutil.which("tesseract") is not None


def ocr_image(path_or_bytes, lang="ara+eng"):
    """OCR عبر tesseract CLI إن توفر؛ None بصدق إن غاب أو فشل."""
    exe = shutil.which("tesseract")
    if not exe:
        return None
    tmp_path = None
    try:
        if isinstance(path_or_bytes, (bytes, bytearray)):
            if not path_or_bytes or len(path_or_bytes) > MAX_OCR_BYTES:
                return None
            fd, tmp_path = tempfile.mkstemp(suffix=".png",
                                            prefix="castle_ocr_")
            with os.fdopen(fd, "wb") as fh:
                fh.write(bytes(path_or_bytes))
            path = tmp_path
        else:
            path = str(path_or_bytes)
            if not os.path.isfile(path) or \
                    os.path.getsize(path) > MAX_OCR_BYTES:
                return None
        for attempt_lang in (lang, "eng", None):
            cmd = [exe, path, "stdout", "--psm", "6"]
            if attempt_lang:
                cmd += ["-l", attempt_lang]
            try:
                proc = _run(cmd, TESSERACT_TIMEOUT_S)
            except CastleMediaError:
                return None
            if proc.returncode == 0:
                text = proc.stdout.decode("utf-8", "replace").strip()
                if text:
                    return text
                if attempt_lang is None:
                    return ""
            # لغة غير مثبّتة غالباً — جرّب التالية
        return None
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ------------------------------------------- تحليل نص OCR: أدوات مشتركة
_AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹",
                           "01234567890123456789")


def _normalize_text(text):
    text = (text or "").translate(_AR_DIGITS)
    text = text.replace("٬", ",").replace("٫", ".").replace("٪", "%")
    text = re.sub(r"[\u064b-\u0652\u0640]", "", text)  # تشكيل وتطويل
    return text


_NUM_RE = re.compile(
    r"([+-]?\d[\d,]*(?:\.\d+)?)\s*(k|m|ألف|الف|آلاف|مليون|ملايين)?",
    re.IGNORECASE)
_MULT = {"k": 1_000, "m": 1_000_000, "ألف": 1_000, "الف": 1_000,
         "آلاف": 1_000, "مليون": 1_000_000, "ملايين": 1_000_000}


def _extract_number(line):
    """أول رقم غير نسبة مئوية في السطر، مع مضاعفات k/m/ألف/مليون."""
    for match in _NUM_RE.finditer(line):
        tail = line[match.end():match.end() + 2]
        if "%" in tail:  # نسبة تغيّر، ليست القيمة نفسها
            continue
        raw = match.group(1).replace(",", "")
        try:
            value = float(raw)
        except ValueError:
            continue
        mult = _MULT.get((match.group(2) or "").lower(), 1)
        value *= mult
        return int(value) if value == int(value) else round(value, 2)
    return None


def _extract_change_pct(line):
    m = re.search(r"([+-]?\d+(?:\.\d+)?)\s*%", line)
    return float(m.group(1)) if m else None


# ------------------------------------------------- 35: رؤى الإحصاءات
_INSIGHT_METRICS = [
    ("reach", "الوصول", ["الوصول", "حسابات تم الوصول", "accounts reached",
                          "reach"]),
    ("impressions", "مرات الظهور", ["مرات الظهور", "impressions"]),
    ("views", "المشاهدات", ["المشاهدات", "views", "plays"]),
    ("engagement", "التفاعل", ["التفاعل", "interactions", "engagement"]),
    ("likes", "الإعجاب", ["الإعجاب", "اعجاب", "likes"]),
    ("comments", "التعليقات", ["التعليقات", "comments"]),
    ("shares", "المشاركات", ["المشاركات", "shares"]),
    ("saves", "الحفظ", ["الحفظ", "محفوظة", "saves", "saved"]),
    ("followers_new", "متابعون جدد",
     ["متابعون جدد", "متابعين جدد", "new followers", "net followers",
      "متابع جديد"]),
    ("followers_total", "إجمالي المتابعين",
     ["إجمالي المتابعين", "اجمالي المتابعين", "total followers",
      "المتابعون", "المتابعين", "followers"]),
    ("profile_visits", "زيارات الملف الشخصي",
     ["زيارات الملف", "زيارة الملف", "profile visits", "profile views"]),
]


def insights_from_ocr(text):
    """35: استخراج أرقام لقطة إحصاءات + مؤشرات محسوبة وتوصيات."""
    norm = _normalize_text(text)
    lines = [ln.strip() for ln in norm.splitlines() if ln.strip()]
    lower = [ln.lower() for ln in lines]
    metrics, changes = {}, {}
    for key, _label, keywords in _INSIGHT_METRICS:
        for i, low in enumerate(lower):
            if not any(kw in low for kw in keywords):
                continue
            # «متابعون جدد» لا تُحسب إجمالياً والعكس
            if key == "followers_total" and ("جدد" in low or "new" in low):
                continue
            value = _extract_number(lines[i])
            src = i
            if value is None:  # الرقم في سطر مجاور (تخطيط اللقطات)
                for j in (i + 1, i - 1):
                    if 0 <= j < len(lines):
                        value = _extract_number(lines[j])
                        if value is not None:
                            src = j
                            break
            if value is not None:
                metrics[key] = value
                pct = _extract_change_pct(lines[i]) or \
                    _extract_change_pct(lines[src])
                if pct is not None:
                    changes[key] = pct
                break
    derived = {}
    if metrics.get("reach") and metrics.get("engagement") is not None:
        derived["engagement_rate_pct"] = round(
            100.0 * metrics["engagement"] / metrics["reach"], 2)
    if metrics.get("profile_visits") and \
            metrics.get("followers_new") is not None:
        derived["visit_to_follow_pct"] = round(
            100.0 * metrics["followers_new"] / metrics["profile_visits"], 2)
    if metrics.get("reach") and metrics.get("saves") is not None:
        derived["save_rate_pct"] = round(
            100.0 * metrics["saves"] / metrics["reach"], 2)
    if metrics.get("reach") and metrics.get("shares") is not None:
        derived["share_rate_pct"] = round(
            100.0 * metrics["shares"] / metrics["reach"], 2)
    recs = []
    er = derived.get("engagement_rate_pct")
    if er is not None:
        if er < 1:
            recs.append(f"معدل التفاعل {er}% من الوصول — منخفض؛ جرّب خطافاً "
                        "أقوى في أول ثوانٍ وسؤالاً صريحاً في التعليقات.")
        elif er < 3:
            recs.append(f"معدل التفاعل {er}% — مقبول؛ المحتوى القابل للحفظ "
                        "والمشاركة يرفعه عادة.")
        else:
            recs.append(f"معدل التفاعل {er}% — قوي؛ كرّر صيغة هذا المحتوى.")
    vtf = derived.get("visit_to_follow_pct")
    if vtf is not None and vtf < 5:
        recs.append(f"تحويل زيارات الملف لمتابعة {vtf}% — راجع صورة "
                    "البروفايل والسطر الأول من النبذة والمنشور المثبّت.")
    if metrics.get("reach") and metrics.get("followers_total") and \
            metrics["reach"] < metrics["followers_total"] * 0.1:
        recs.append("الوصول أقل من 10% من متابعيك — النشر في وقت نشاط "
                    "جمهورك والمقاطع القصيرة يوسّعانه.")
    for key, pct in changes.items():
        if pct <= -20:
            label = dict((k, l) for k, l, _ in _INSIGHT_METRICS)[key]
            recs.append(f"«{label}» تراجع {abs(pct)}% عن الفترة السابقة — "
                        "قارن ما تغيّر في المحتوى/التوقيت.")
    if not recs and metrics:
        recs.append("الأرقام مستقرة؛ تابعها أسبوعياً بنفس اللقطة للمقارنة.")
    labels = {k: l for k, l, _ in _INSIGHT_METRICS}
    missing = [labels[k] for k, _, _ in _INSIGHT_METRICS if k not in metrics]
    card_lines = [f"📊 رؤى من لقطة الإحصاءات (35) — أرقام "
                  f"مقاسة: {len(metrics)}/{len(_INSIGHT_METRICS)}"
                  f" · مؤشرات محسوبة: {len(derived)} · أسطر "
                  f"نص: {len(lines)}"]
    if metrics:
        for key, label, _ in _INSIGHT_METRICS:
            if key in metrics:
                extra = (f" ({changes[key]:+}% عن الفترة السابقة)"
                         if key in changes else "")
                card_lines.append(f"• {label}: {metrics[key]:,}{extra}")
    else:
        card_lines.append(f"لم أجد رقمًا معروفًا — أرقام "
                          f"معروفة مقاسة: 0 من "
                          f"{len(_INSIGHT_METRICS)} في "
                          f"{len(lines)} سطرًا و{len(norm)} حرفًا "
                          "من نص اللقطة.")
    for name, key in [("معدل التفاعل من الوصول", "engagement_rate_pct"),
                      ("تحويل الزيارة لمتابعة", "visit_to_follow_pct"),
                      ("معدل الحفظ", "save_rate_pct"),
                      ("معدل المشاركة", "share_rate_pct")]:
        if key in derived:
            card_lines.append(f"🧮 {name}: {derived[key]}%")
    if recs:
        card_lines.append("التوصيات المحسوبة:")
        card_lines += [f"• {r}" for r in recs]
    if missing:
        card_lines.append("لم يظهر في النص: " + "، ".join(missing) +
                          " (غيابها من اللقطة لا يعني صفراً).")
    card_lines.append(f"المصدر والحد: نص OCR اللقطة المُدخل "
                      f"({len(lines)} سطرًا · {len(norm)} حرفًا)؛ "
                      f"أرقام مستخرجة {len(metrics)} وغائبة "
                      f"{len(missing)}، وغيابها من اللقطة لا "
                      "يعني صفرًا في الحساب.")
    return {"ok": bool(metrics), "metrics": metrics, "changes_pct": changes,
            "derived": derived, "found": len(metrics), "missing": missing,
            "recommendations": recs, "card": "\n".join(card_lines)}


# ------------------------------------------------- فيديو: ffprobe أساس
def _check_video_path(path):
    if not path or not os.path.isfile(path):
        raise CastleMediaError("ملف الفيديو غير موجود.")
    size = os.path.getsize(path)
    if size > MAX_VIDEO_BYTES:
        raise CastleMediaError(
            f"الفيديو أكبر من حدّ {MAX_VIDEO_BYTES // (1024*1024)}MB.")
    return size


def _ffprobe(path):
    exe = shutil.which("ffprobe")
    if not exe:
        raise CastleMediaError(
            "ffprobe غير متوفر على هذا الخادم، فتعذّر فحص الفيديو.")
    proc = _run([exe, "-v", "error", "-show_streams", "-show_format",
                 "-of", "json", str(path)], FFPROBE_TIMEOUT_S)
    if proc.returncode != 0:
        raise CastleMediaError("تعذّر قراءة الفيديو؛ الملف تالف أو صيغة "
                               "غير مدعومة.")
    try:
        return json.loads(proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        raise CastleMediaError("مخرجات ffprobe غير مفهومة.")


def _video_info(path):
    size = _check_video_path(path)
    data = _ffprobe(path)
    streams = data.get("streams") or []
    v = next((s for s in streams if s.get("codec_type") == "video"), None)
    a = next((s for s in streams if s.get("codec_type") == "audio"), None)
    if not v:
        raise CastleMediaError("لا مسار فيديو في هذا الملف.")
    fmt = data.get("format") or {}

    def _fps(s):
        raw = s.get("avg_frame_rate") or s.get("r_frame_rate") or ""
        try:
            num, den = raw.split("/")
            return round(float(num) / float(den), 2) if float(den) else None
        except (ValueError, ZeroDivisionError):
            return None

    rotation = 0
    for side in v.get("side_data_list") or []:
        if "rotation" in side:
            rotation = abs(int(side["rotation"])) % 360
    if not rotation:
        try:
            rotation = abs(int((v.get("tags") or {}).get("rotate", 0))) % 360
        except (TypeError, ValueError):
            rotation = 0
    w, h = int(v.get("width") or 0), int(v.get("height") or 0)
    if rotation in (90, 270):
        w, h = h, w
    duration = fmt.get("duration") or v.get("duration")
    bitrate = fmt.get("bit_rate") or v.get("bit_rate")
    return {"width": w, "height": h, "fps": _fps(v),
            "duration_s": round(float(duration), 2) if duration else None,
            "size_bytes": size,
            "bitrate": int(bitrate) if bitrate else None,
            "video_codec": v.get("codec_name"),
            "audio_codec": a.get("codec_name") if a else None,
            "has_audio": a is not None, "rotation": rotation}


# ------------------------------------------------- 37: مواصفات فيديو
def video_spec_check(path):
    """37: مقارنة بمواصفات ريلز/فيسبوك المعلنة (تقريبية قابلة للتغيير)."""
    try:
        info = _video_info(path)
    except CastleMediaError as exc:
        size = os.path.getsize(path) if path and \
            os.path.isfile(path) else 0
        return {"ok": False, "reason": str(exc),
                "card": f"🎬 فحص مواصفات الفيديو (37)\n⛔ {exc}\n"
                        f"قياسات مكتملة: 0 · حجم الملف المُدخل: "
                        f"{_fmt_bytes(size)}\n"
                        f"المصدر والحد: ملف الفيديو المُدخل "
                        f"وffprobe المحلي."}
    w, h, fps, dur = info["width"], info["height"], info["fps"], \
        info["duration_s"]
    ratio = w / h if h else 0
    checks = []

    def add(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})

    add("ريلز/ستوري: نسبة 9:16 عمودية",
        "ok" if abs(ratio - 9 / 16) < 0.03 else "fail",
        f"نسبتك {_ratio_str(w, h)} ({w}×{h})")
    add("ريلز: دقة 1080×1920 مثالية، 720×1280 حدّ أدنى عملي",
        "ok" if w >= 1080 else "warn" if w >= 720 else "fail",
        f"عرضك {w}px")
    add("فيسبوك: نسب مقبولة (9:16 / 4:5 / 1:1 / 16:9)",
        "ok" if any(abs(ratio - r) < 0.03
                    for r in (9 / 16, 4 / 5, 1.0, 16 / 9)) else "warn",
        f"نسبتك {_ratio_str(w, h)} — غيرها يُقصّ أو يُحاط بأشرطة")
    if fps:
        add("معدل إطارات 24–60", "ok" if 24 <= fps <= 60 else "warn",
            f"{fps}fps" + (" — فوق 60 يُخفَّض عند الرفع غالباً"
                           if fps > 60 else ""))
    if dur:
        add("مدة ريلز عملية (حتى 3 دقائق انتشاراً)",
            "ok" if dur <= 180 else "warn",
            f"{dur:.1f} ثانية" + (" — الأطول يعمل لكنه يخرج من قالب "
                                  "الريلز القصير" if dur > 180 else ""))
    add("ترميز فيديو H.264 مفضّل للرفع",
        "ok" if info["video_codec"] == "h264" else "warn",
        f"ترميزك {info['video_codec'] or '0'} — غيره قد يُعاد ترميزه "
        "ويفقد جودة")
    add("صوت موجود (AAC مفضّل)",
        "ok" if info["has_audio"] else "warn",
        f"الصوت: {info['audio_codec'] or 'لا صوت'}")
    if info["bitrate"]:
        mbps = info["bitrate"] / 1e6
        add("معدل بت كافٍ لجودة الرفع",
            "ok" if mbps >= 4 else "warn" if mbps >= 1.5 else "fail",
            f"{mbps:.1f}Mbps" + (" — منخفض، الضغط عند الرفع سيؤذيه"
                                 if mbps < 4 else ""))
    icons = {"ok": "✅", "warn": "⚠️", "fail": "⛔"}
    lines = ["🎬 فحص مواصفات الفيديو (37)",
             f"{w}×{h} · {_ratio_str(w, h)} · {fps or 0}fps · "
             f"{dur if dur is not None else 0} ثانية · "
             f"{_fmt_bytes(info['size_bytes'])} · "
             f"{info['video_codec'] or '0'}/{info['audio_codec'] or 'بلا صوت'}"]
    lines += [f"{icons[c['status']]} {c['name']} — {c['detail']}"
              for c in checks]
    lines.append(f"فحوص ناجحة: "
                 f"{sum(1 for c in checks if c['status'] == 'ok')}"
                 f"/{len(checks)} · تحذيرات: "
                 f"{sum(1 for c in checks if c['status'] == 'warn')}"
                 f" · فاشلة: "
                 f"{sum(1 for c in checks if c['status'] == 'fail')}")
    lines.append(f"المصدر والحد: ffprobe على ملف الفيديو "
                 f"المُدخل ({_fmt_bytes(info['size_bytes'])})؛ "
                 "مواصفات المنصات المعلنة تقريبية وتتغير، "
                 "والفحص لا يضمن قبولاً أو انتشاراً.")
    info.update({"ok": True, "ratio": round(ratio, 4),
                 "ratio_str": _ratio_str(w, h), "checks": checks,
                 "card": "\n".join(lines)})
    return info


# ------------------------------------------------- 38: مواصفات صورة
def image_spec_check(image_bytes):
    img, fmt = _open_image(image_bytes)
    w, h = img.size
    ratio = w / h if h else 0
    m = _image_metrics(img)
    checks = []

    def add(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})

    add("منشور إنستغرام: عرض 1080px",
        "ok" if w >= 1080 else "warn" if w >= 720 else "fail", f"عرضك {w}px")
    add("منشور إنستغرام: نسبة بين 1.91:1 و 4:5",
        "ok" if 0.8 - 0.01 <= ratio <= 1.91 + 0.01 else "warn",
        f"نسبتك {_ratio_str(w, h)} — خارجها تُقصّ عند النشر")
    add("ستوري/ريلز غلاف: 9:16",
        "ok" if abs(ratio - 9 / 16) < 0.03 else "warn",
        f"نسبتك {_ratio_str(w, h)}")
    add("حدة كافية للنشر",
        "ok" if m["sharpness"] >= 200 else "warn" if m["sharpness"] >= 50
        else "fail",
        f"{m['sharpness']} ({_sharpness_label(m['sharpness'])})")
    add("حجم ملف معقول للرفع",
        "ok" if len(image_bytes) <= 8 * 1024 * 1024 else "warn",
        _fmt_bytes(len(image_bytes)))
    # تقدير نص صغير: كثافة تفاصيل عالية + دقة منخفضة = نص يذوب عند الرفع
    small_text_risk = "عالٍ" if (m["detail_density"] > 12 and w < 1080) \
        else "متوسط" if m["detail_density"] > 12 else "منخفض"
    icons = {"ok": "✅", "warn": "⚠️", "fail": "⛔"}
    lines = ["🖼 فحص مواصفات الصورة (38)",
             f"{w}×{h} · {_ratio_str(w, h)} · {fmt or '0'} · "
             f"{_fmt_bytes(len(image_bytes))} · حدة {m['sharpness']} "
             f"({_sharpness_label(m['sharpness'])}) · إضاءة {m['brightness']}/255"]
    lines += [f"{icons[c['status']]} {c['name']} — {c['detail']}"
              for c in checks]
    lines.append(f"🔤 خطر ذوبان النص الصغير عند الرفع: {small_text_risk} "
                 f"(كثافة تفاصيل {m['detail_density']}%)")
    lines.append(f"فحوص ناجحة: "
                 f"{sum(1 for c in checks if c['status'] == 'ok')}"
                 f"/{len(checks)} · تحذيرات: "
                 f"{sum(1 for c in checks if c['status'] == 'warn')}"
                 f" · فاشلة: "
                 f"{sum(1 for c in checks if c['status'] == 'fail')}")
    lines.append(f"المصدر والحد: ملف الصورة المُدخل "
                 f"({_fmt_bytes(len(image_bytes))} · {w}×{h})؛ "
                 "«النص الصغير» تقدير من كثافة الحواف والدقة، "
                 "لا قياس لحجم خط فعلي.")
    return {"ok": True, "width": w, "height": h, "format": fmt,
            "size_bytes": len(image_bytes), "ratio": round(ratio, 4),
            "ratio_str": _ratio_str(w, h), "sharpness": m["sharpness"],
            "sharpness_label": _sharpness_label(m["sharpness"]),
            "brightness": m["brightness"], "contrast": m["contrast"],
            "detail_density": m["detail_density"],
            "small_text_risk": small_text_risk, "checks": checks,
            "card": "\n".join(lines)}


# ------------------------------------------------- 39: أفضل أغلفة
def best_covers(video_path, count=9):
    """39: لقطات مرشحة عبر ffmpeg مرتبة بحدة+إضاءة+تباين محسوبة."""
    Image, _, _ = _require_pil()
    exe = shutil.which("ffmpeg")
    if not exe:
        raise CastleMediaError(
            "ffmpeg غير متوفر على هذا الخادم، فتعذّر استخراج اللقطات.")
    info = _video_info(video_path)  # يرفع بصدق إن غاب ffprobe/فسد الملف
    duration = info["duration_s"]
    if not duration or duration <= 0:
        raise CastleMediaError("مدة الفيديو مجهولة؛ تعذّر توزيع اللقطات.")
    count = max(1, min(int(count), 20))
    candidates = min(max(count * 3, count), 27)
    frames = []
    for i in range(candidates):
        ts = duration * (0.05 + 0.90 * (i / max(1, candidates - 1)))
        proc = _run([exe, "-v", "error", "-ss", f"{ts:.3f}", "-i",
                     str(video_path), "-frames:v", "1",
                     "-vf", "scale='min(720,iw)':-2",
                     "-f", "image2pipe", "-vcodec", "mjpeg", "-"],
                    FFMPEG_FRAME_TIMEOUT_S)
        if proc.returncode != 0 or not proc.stdout:
            continue
        try:
            frame = Image.open(io.BytesIO(proc.stdout))
            frame.load()
        except Exception:
            continue
        m = _image_metrics(frame)
        sharp_n = min(1.0, math.log1p(m["sharpness"]) / math.log1p(2000))
        bright_n = 1.0 - abs(m["brightness"] - 128) / 128.0
        contrast_n = min(1.0, m["contrast"] / 64.0)
        score = round(100 * (0.55 * sharp_n + 0.25 * bright_n +
                             0.20 * contrast_n), 1)
        frames.append({"ts": round(ts, 2), "score": score,
                       "sharpness": m["sharpness"],
                       "brightness": m["brightness"],
                       "jpeg_bytes": proc.stdout})
    if not frames:
        raise CastleMediaError("تعذّر استخراج أي لقطة من الفيديو.")
    frames.sort(key=lambda f: f["score"], reverse=True)
    return frames[:count]


# ------------------------------------------------- 40: تفريغ/ترجمة
def _srt_ts(seconds):
    seconds = max(0.0, float(seconds))
    ms = int(round((seconds - int(seconds)) * 1000))
    s = int(seconds)
    if ms == 1000:
        s, ms = s + 1, 0
    return (f"{s//3600:02d}:{(s%3600)//60:02d}:{s%60:02d},{ms:03d}")


def _srt_template(segments, duration):
    segs = segments or [{"start": 0.0, "end": duration or 0.0, "text": ""}]
    blocks = []
    for i, seg in enumerate(segs, 1):
        blocks.append(f"{i}\n{_srt_ts(seg['start'])} --> "
                      f"{_srt_ts(seg['end'])}\n[اكتب النص هنا]\n")
    return "\n".join(blocks)


def _silence_segments(ffmpeg, audio_path, duration):
    """مقاطع الكلام = عكس الصمت من silencedetect."""
    proc = _run([ffmpeg, "-v", "info", "-i", audio_path, "-af",
                 "silencedetect=noise=-35dB:d=0.5", "-f", "null", "-"],
                FFMPEG_AUDIO_TIMEOUT_S)
    log = proc.stderr.decode("utf-8", "replace")
    silences, start = [], None
    for line in log.splitlines():
        m = re.search(r"silence_start:\s*([\d.]+)", line)
        if m:
            start = float(m.group(1))
        m = re.search(r"silence_end:\s*([\d.]+)", line)
        if m and start is not None:
            silences.append((start, float(m.group(1))))
            start = None
    if start is not None and duration:
        silences.append((start, duration))
    speech, cursor = [], 0.0
    for s, e in silences:
        if s - cursor >= 0.3:
            speech.append({"start": round(cursor, 2), "end": round(s, 2),
                           "text": ""})
        cursor = max(cursor, e)
    if duration and duration - cursor >= 0.3:
        speech.append({"start": round(cursor, 2),
                       "end": round(duration, 2), "text": ""})
    return speech


def _parse_srt(text):
    segments = []
    for block in re.split(r"\n\s*\n", text.strip()):
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        ts_line = next((ln for ln in lines if "-->" in ln), None)
        if not ts_line:
            continue

        def parse(t):
            t = t.strip().replace(",", ".")
            parts = [float(p) for p in t.split(":")]
            while len(parts) < 3:
                parts.insert(0, 0.0)
            return parts[0] * 3600 + parts[1] * 60 + parts[2]
        try:
            a, b = ts_line.split("-->")
            start, end = parse(a), parse(b)
        except ValueError:
            continue
        body = " ".join(ln for ln in lines if "-->" not in ln
                        and not ln.isdigit())
        segments.append({"start": round(start, 2), "end": round(end, 2),
                         "text": body})
    return segments


def transcribe(video_path, workdir):
    """40: استخراج صوت + whisper CLI إن وُجد فعلاً، وإلا نتيجة صادقة."""
    result = {"ok": False, "reason": None, "audio_path": None,
              "duration_s": None, "segments": [], "srt_template": "",
              "srt_path": None}
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        result["reason"] = ("ffmpeg غير متوفر على هذا الخادم، فتعذّر "
                            "استخراج الصوت أصلاً.")
        result["card"] = (f"🎙 تفريغ/ترجمة (40)\n⛔ {result['reason']}\n"
                            f"مقاطع مفرّغة: 0 · مدة مقاسة: "
                            f"{result.get('duration_s') or 0} ثانية\n"
                            "المصدر والحد: ملف الفيديو المُدخل "
                            "وأدوات ffmpeg/whisper المحلية.")
        return result
    try:
        _check_video_path(video_path)
        info = _video_info(video_path)
    except CastleMediaError as exc:
        result["reason"] = str(exc)
        result["card"] = (f"🎙 تفريغ/ترجمة (40)\n⛔ {exc}\n"
                            f"مقاطع مفرّغة: 0 · مدة مقاسة: "
                            f"{result.get('duration_s') or 0} ثانية\n"
                            "المصدر والحد: ملف الفيديو المُدخل "
                            "وأدوات ffmpeg/whisper المحلية.")
        return result
    duration = info["duration_s"]
    result["duration_s"] = duration
    if duration and duration > MAX_TRANSCRIBE_S:
        result["reason"] = (f"الفيديو أطول من حدّ التفريغ "
                            f"{MAX_TRANSCRIBE_S // 60} دقيقة.")
        result["card"] = (f"🎙 تفريغ/ترجمة (40)\n⛔ {result['reason']}\n"
                            f"مقاطع مفرّغة: 0 · مدة مقاسة: "
                            f"{result.get('duration_s') or 0} ثانية\n"
                            "المصدر والحد: ملف الفيديو المُدخل "
                            "وأدوات ffmpeg/whisper المحلية.")
        return result
    os.makedirs(workdir, exist_ok=True)
    audio_path = os.path.join(str(workdir), "audio.wav")
    try:
        proc = _run([ffmpeg, "-v", "error", "-y", "-i", str(video_path),
                     "-vn", "-ac", "1", "-ar", "16000", audio_path],
                    FFMPEG_AUDIO_TIMEOUT_S)
    except CastleMediaError as exc:
        result["reason"] = str(exc)
        result["card"] = (f"🎙 تفريغ/ترجمة (40)\n⛔ {exc}\n"
                            f"مقاطع مفرّغة: 0 · مدة مقاسة: "
                            f"{result.get('duration_s') or 0} ثانية\n"
                            "المصدر والحد: ملف الفيديو المُدخل "
                            "وأدوات ffmpeg/whisper المحلية.")
        return result
    if proc.returncode != 0 or not os.path.isfile(audio_path):
        result["reason"] = ("تعذّر استخراج الصوت — قد لا يحوي الفيديو "
                            "مساراً صوتياً.")
        result["card"] = (f"🎙 تفريغ/ترجمة (40)\n⛔ {result['reason']}\n"
                            f"مقاطع مفرّغة: 0 · مدة مقاسة: "
                            f"{result.get('duration_s') or 0} ثانية\n"
                            "المصدر والحد: ملف الفيديو المُدخل "
                            "وأدوات ffmpeg/whisper المحلية.")
        return result
    result["audio_path"] = audio_path
    try:
        speech = _silence_segments(ffmpeg, audio_path, duration)
    except CastleMediaError:
        speech = []
    result["segments"] = speech
    result["srt_template"] = _srt_template(speech, duration)
    template_path = os.path.join(str(workdir), "template.srt")
    try:
        with open(template_path, "w", encoding="utf-8") as fh:
            fh.write(result["srt_template"])
        result["srt_path"] = template_path
    except OSError:
        pass

    whisper = shutil.which("whisper")
    if not whisper:
        result["reason"] = (
            "لا محرك تفريغ (whisper CLI) على هذا الخادم، فلم يحدث تفريغ. "
            "استخرجتُ الصوت وقسّمتُ مقاطع الكلام وجهّزت قالب SRT "
            "لملئه يدوياً أو بمحرك خارجي.")
        result["card"] = "\n".join([
            "🎙 تفريغ/ترجمة (40)",
            f"⛔ {result['reason']}",
            f"الصوت المستخرج: {audio_path} (WAV أحادي 16kHz)",
            f"مقاطع كلام مكتشفة بالصمت: {len(speech)}"
            + (f" · المدة {duration} ثانية" if duration else ""),
            f"قالب SRT مولّد: {len(result['srt_template'])} "
            f"حرفًا بتوقيتات {len(speech)} مقطعًا — لا أدّعي "
            "تفريغاً لم يحدث.",
            f"المصدر والحد: صوت مستخرج محليًا من الفيديو "
            f"المُدخل ({duration or 0} ثانية) وتقسيم صمت "
            f"ffmpeg؛ مقاطع نصية مفرّغة: 0."])
        return result
    # whisper موجود فعلاً — محاولة حقيقية، ونجاحها وحده يرفع ok
    try:
        proc = _run([whisper, audio_path, "--model", WHISPER_MODEL,
                     "--output_format", "srt", "--output_dir", str(workdir),
                     "--fp16", "False"], WHISPER_TIMEOUT_S)
    except CastleMediaError as exc:
        proc = None
        result["reason"] = f"فشل تشغيل whisper: {exc}"
    srt_file = os.path.join(str(workdir), "audio.srt")
    if proc is not None and proc.returncode == 0 and \
            os.path.isfile(srt_file):
        with open(srt_file, encoding="utf-8", errors="replace") as fh:
            segments = _parse_srt(fh.read())
        if segments and any(s["text"] for s in segments):
            result.update({"ok": True, "reason": None,
                           "segments": segments, "srt_path": srt_file,
                           "srt_template": ""})
            preview = " ".join(s["text"] for s in segments)[:300]
            result["card"] = "\n".join([
                "🎙 تفريغ/ترجمة (40)",
                f"✅ فرّغ whisper (نموذج {WHISPER_MODEL}) الصوت فعلاً: "
                f"{len(segments)} مقطعاً.",
                f"بداية النص: {preview}",
                f"أحرف نص مفرّغة: "
                f"{sum(len(sg['text']) for sg in segments)} · "
                f"مدة الفيديو: {duration or 0} ثانية.",
                "المصدر والحد: whisper المحلي على الصوت "
                "المستخرج من الفيديو المُدخل؛ دقة النموذج "
                "الصغير محدودة خاصة بالعربية واللهجات."])
            return result
        result["reason"] = "شغّلتُ whisper لكنه لم ينتج نصاً قابلاً للقراءة."
    elif proc is not None:
        tail = proc.stderr.decode("utf-8", "replace").strip()[-200:]
        result["reason"] = f"فشل whisper (رمز {proc.returncode}): {tail}"
    result["card"] = "\n".join([
        "🎙 تفريغ/ترجمة (40)",
        f"⛔ {result['reason']}",
        f"الصوت المستخرج محفوظ: {audio_path}، وقالب SRT "
        f"({len(result['srt_template'])} حرفًا) بتوقيتات "
        f"{len(speech)} مقطع كلام.",
        f"المصدر والحد: صوت مستخرج محليًا من الفيديو "
        f"المُدخل ({duration or 0} ثانية)؛ مقاطع نصية "
        "مفرّغة: 0."])
    return result


# ------------------------------------------------- 42: خصوصية من لقطة
_PRIVACY_ITEMS = [
    ("private_account", "حساب خاص", ["حساب خاص", "خصوصية الحساب",
     "private account", "account privacy"], True,
     "الحساب الخاص يجعل منشوراتك للمتابعين المعتمدين فقط."),
    ("two_factor", "التحقق بخطوتين", ["التحقق بخطوتين", "المصادقة الثنائية",
     "التحقق الثنائي", "two-factor", "two factor", "2fa"], True,
     "فعّله بتطبيق مصادقة لا برسائل SMS إن أمكن."),
    ("login_activity", "نشاط/أجهزة تسجيل الدخول",
     ["نشاط تسجيل الدخول", "أجهزة تسجيل الدخول", "login activity",
      "where you're logged in", "الجلسات النشطة"], True,
     "راجعه دورياً واخرج من أي جهاز لا تعرفه."),
    ("close_friends", "الأصدقاء المقربون", ["الأصدقاء المقربون",
     "الاصدقاء المقربون", "close friends"], False,
     "قصصك الحساسة للمقربين فقط."),
    ("hide_story", "إخفاء القصة عن أشخاص", ["إخفاء القصة", "اخفاء القصة",
     "hide story"], False, "اخفِ قصتك عمّن لا تثق به."),
    ("mentions", "الإشارات والمنشن", ["الإشارات", "الاشارات", "mentions",
     "المنشن"], False, "قيّد من يستطيع الإشارة إليك."),
    ("tags", "الوسوم/التاغ", ["الوسوم", "tags", "tagging", "وضع علامة"],
     False, "فعّل الموافقة اليدوية على الوسوم."),
    ("comments", "التعليقات", ["التعليقات", "comments"], False,
     "قيّد التعليقات وفعّل فلتر الكلمات المسيئة."),
    ("message_requests", "طلبات الرسائل", ["طلبات الرسائل",
     "message requests"], False, "لا تفتح روابط من طلبات غرباء."),
    ("blocked", "المحظورون", ["المحظورون", "المحظورين", "blocked"], False,
     "راجع قائمة الحظر عند الحاجة."),
    ("apps_websites", "التطبيقات والمواقع المرتبطة",
     ["التطبيقات والمواقع", "apps and websites", "التطبيقات المرتبطة"],
     True, "أزل أي تطبيق لا تعرفه أو لم تعد تستخدمه."),
    ("data_download", "تنزيل بياناتك", ["تنزيل بياناتك", "تنزيل معلوماتك",
     "download your information", "download your data"], False,
     "نسخة من بياناتك تكشف ما جمعه عنك التطبيق."),
    ("location", "الموقع/خدمات الموقع", ["خدمات الموقع", "location services",
     "الموقع الجغرافي"], False, "أوقف مشاركة الموقع الدقيق إلا لضرورة."),
    ("search_engines", "ظهور في محركات البحث", ["محركات البحث",
     "search engines"], False, "أوقفه إن لا تريد ظهور ملفك في غوغل."),
]
_STATE_OFF = ["غير مفعل", "غير مفعّل", "إيقاف", "ايقاف", "معطل", "off",
              "عام", "public", "الجميع", "everyone"]
_STATE_ON = ["مفعل", "مفعّل", "تشغيل", "on", "خاص", "private",
             "المتابعون فقط", "followers only"]


def privacy_settings_from_ocr(text):
    """42: بنود خصوصية معروفة ظاهرة في نص اللقطة + درجة تغطية فحص."""
    norm = _normalize_text(text)
    lines = [ln.strip() for ln in norm.splitlines() if ln.strip()]
    lower = [ln.lower() for ln in lines]
    items = []
    for key, label, patterns, critical, advice in _PRIVACY_ITEMS:
        found_line = next((lines[i] for i, low in enumerate(lower)
                           if any(p in low for p in patterns)), None)
        state = None
        if found_line is not None:
            low = found_line.lower()
            if any(w in low for w in _STATE_OFF):
                state = "يبدو غير مفعّل/عام"
            elif any(w in low for w in _STATE_ON):
                state = "يبدو مفعّلاً/خاصاً"
            else:
                state = "ظاهر في اللقطة، حالته غير مقروءة"
        items.append({"key": key, "label": label,
                      "found": found_line is not None, "state": state,
                      "critical": critical, "advice": advice,
                      "line": found_line})
    found_n = sum(1 for i in items if i["found"])
    coverage = round(100 * found_n / len(items)) if items else 0
    missing_critical = [i["label"] for i in items
                        if i["critical"] and not i["found"]]
    lines_out = ["🔒 فحص إعدادات الخصوصية من اللقطة (42)",
                 f"بنود ظاهرة: {found_n}/{len(items)} · درجة تغطية "
                 f"الفحص: {coverage}/100"]
    for item in items:
        if item["found"]:
            lines_out.append(f"✅ {item['label']} — {item['state']}")
    absent = [i for i in items if not i["found"]]
    if absent:
        lines_out.append("غير ظاهر في هذه اللقطة (قد يكون في شاشة أخرى):")
        for item in absent:
            mark = "🚨" if item["critical"] else "•"
            lines_out.append(f"{mark} {item['label']} — {item['advice']}")
    if missing_critical:
        lines_out.append("الأهم أن تتحقق منه بنفسك: " +
                         "، ".join(missing_critical))
    lines_out.append(f"بنود حرجة غائبة من اللقطة: "
                     f"{len(missing_critical)} من "
                     f"{sum(1 for i in items if i['critical'])}")
    lines_out.append(f"المصدر والحد: نص OCR اللقطة المُدخل "
                     f"({len(lines)} سطرًا)؛ الدرجة تغطية فحص "
                     f"لا أمان فعلي ({found_n}/{len(items)})، "
                     "ووجود البند لا يثبت تفعيله.")
    return {"ok": found_n > 0, "items": items, "found": found_n,
            "total": len(items), "coverage_score": coverage,
            "missing_critical": missing_critical,
            "card": "\n".join(lines_out)}


# ------------------------------------------------- 43: تنبيه دخول
_DEVICE_PATTERNS = [
    r"iPhone\s*\d*\s*(?:Pro|Max|Plus|mini)?", r"iPad[^\n,،]*",
    r"Samsung[^\n,،]*", r"Galaxy\s*[A-Za-z0-9 ]+", r"Xiaomi[^\n,،]*",
    r"Redmi[^\n,،]*", r"Huawei[^\n,،]*", r"Pixel\s*\d*[^\n,،]*",
    r"Android[^\n,،]*", r"Windows[^\n,،]*", r"Mac(?:Book)?[^\n,،]*",
    r"Linux[^\n,،]*", r"آيفون[^\n,،]*", r"سامسونج[^\n,،]*",
    r"أندرويد[^\n,،]*", r"ويندوز[^\n,،]*",
]
_BROWSER_PATTERNS = [r"Chrome", r"Safari", r"Firefox", r"Edge", r"Opera",
                     r"Instagram", r"Facebook", r"كروم", r"سفاري"]


def login_alert_from_ocr(text):
    """43: استخراج جهاز/موقع/وقت من إشعار دخول؛ الحكم للمالك دائماً."""
    norm = _normalize_text(text)
    lines = [ln.strip() for ln in norm.splitlines() if ln.strip()]
    joined = "\n".join(lines)
    low = joined.lower()

    def first_match(patterns):
        for pat in patterns:
            m = re.search(pat, joined, re.IGNORECASE)
            if m:
                return m.group(0).strip(" .،,")[:80]
        return None

    device = first_match(_DEVICE_PATTERNS)
    browser = first_match(_BROWSER_PATTERNS)
    location = None
    m = re.search(r"(?:الموقع|المكان|location|near|قرب)\s*[:：]?\s*"
                  r"([^\n]{2,60})", joined, re.IGNORECASE)
    if m:
        location = m.group(1).strip(" .،,")[:60]
    ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)
    ip = ip_m.group(0) if ip_m else None
    time_text = None
    for pat in (r"\d{4}[-/]\d{1,2}[-/]\d{1,2}[^\n]{0,20}",
                r"\d{1,2}[-/]\d{1,2}[-/]\d{2,4}[^\n]{0,20}",
                r"(?:قبل|منذ)\s*[^\n]{1,30}",
                r"\d{1,2}:\d{2}\s*(?:ص|م|AM|PM|صباحاً|مساءً)?",
                r"(?:اليوم|أمس|امس|yesterday|today)[^\n]{0,25}"):
        m = re.search(pat, joined, re.IGNORECASE)
        if m:
            time_text = m.group(0).strip()[:60]
            break
    new_device = any(p in low for p in (
        "جهاز جديد", "new device", "تسجيل دخول جديد", "new login",
        "محاولة تسجيل دخول", "unrecognized", "غير معروف", "suspicious",
        "مشبوه", "لم نتعرف"))
    flags = []
    if new_device:
        flags.append("الإشعار نفسه يصفه بدخول/جهاز جديد أو غير معروف")
    if location:
        flags.append(f"موقع مذكور في الإشعار: {location}")
    if device:
        flags.append(f"جهاز مذكور في الإشعار: {device}")
    if ip:
        flags.append(f"عنوان IP مذكور: {ip}")
    if not flags:
        flags.append("تفاصيل مستخرجة من النص: 0 من 5 "
                     "(جهاز/متصفح/موقع/IP/وقت)")
    extracted = sum(1 for v in (device, browser, location, ip,
                                time_text) if v)
    lines_out = [f"🚨 تحليل إشعار تسجيل دخول (43) — حقول "
                 f"مستخرجة: {extracted}/5 · علامات: "
                 f"{len(flags)} · جهاز جديد معلن: "
                 f"{1 if new_device else 0}"]
    lines_out.append(f"الجهاز: {device or 'غير مستخرج'}"
                     + (f" · المتصفح/التطبيق: {browser}" if browser else ""))
    lines_out.append(f"الموقع: {location or 'غير مستخرج'}"
                     + (f" · IP: {ip}" if ip else ""))
    lines_out.append(f"الوقت: {time_text or 'غير مستخرج'}")
    lines_out.append("نقاط التحقق:")
    lines_out += [f"• {f}" for f in flags]
    lines_out.append(f"⚖️ الحكم يحتاج تأكيدك أنت (حقول "
                     f"مستخرجة {extracted}/5): إجراء الأمان "
                     "عند عدم التعرف على "
                     "الدخول: تغيير كلمة المرور من داخل التطبيق "
                     "الرسمي، تفعيل التحقق بخطوتين، والخروج من "
                     "كل الجلسات.")
    lines_out.append(f"المصدر والحد: نص OCR إشعار الدخول "
                     f"المُدخل ({len(lines)} سطرًا · حقول "
                     f"مستخرجة {extracted}/5)؛ الاستخراج قد "
                     "يخطئ ومواقع IP تقريبية.")
    return {"ok": bool(device or location or time_text or ip),
            "device": device, "browser": browser, "location": location,
            "ip": ip, "time_text": time_text, "new_device": new_device,
            "flags": flags, "needs_owner_confirmation": True,
            "card": "\n".join(lines_out)}
