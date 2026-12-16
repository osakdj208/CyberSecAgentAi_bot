"""castle_core.py — منطق الدرجة والتقارير والمحتوى الزمني من قسم «قلعة هاريس الرقمية».

الأدوات المغطاة هنا (منطق فقط، بلا شبكة وبلا لمس bot.py):
  31 heatmap            خريطة حرارة النشر (أيام × ساعات من توقيتات حقيقية)
  32 hashtag_history    تاريخ الهاشتاغات (تكرار/تنوع/أقوى هاشتاغات)
  36 content_calendar   تقويم محتوى من أفضل أوقات المستخدم وهاشتاغاته وكلماته
  41 fortress_score     درجة الحصن /100 بقواعد معلنة وخطة إصلاح مرتبة
  44 recovery_inventory جرد وسائل الاسترداد (مقنّعة) وتنبيهاتها
  45 leak_radar_card    عرض نتيجة فحص تسريب محقونة + موعد فحص تالٍ كسول
  46 revoke_plan        خطة إلغاء جلسات/تطبيقات مرتبة بالأخطر
  47 backup_bundle      حزمة نسخ احتياطي ZIP في الذاكرة (بلا محتوى رسائل)
  48 pdf_report         تقرير PDF عربي إن توفرت المكتبات وإلا None
  49 compare_scores     مقارنة درجتين بين فحصين
  50 dashboard_card     بطاقة «لوحة حسابي»
     tools_catalog      كتالوج الأدوات الخمسين (مرجع وحيد للقوائم والاختبارات)

المدخل الأساسي ``facts`` dict من محلل أرشيف، مفاتيحه تقريبية:
  username, platform, is_private,
  posts[{ts, caption, hashtags, url, location?}],
  logins[{ts, device, unknown?, foreign?}], devices[...],
  sessions[{device, last_active_ts, current?, unknown?}],
  apps[{name, permissions?, last_used_ts?}],
  followers, following,
  recovery{emails_masked[], phones_masked[], updated_ts?}
غياب أي مفتاح يُعامل بصدق: البند بلا بيانات مُدخلة وعددها 0 — لا خصم وهمي ولا منح وهمي.

قاعدة الدرجة (41) — مصممة وموثقة هنا وفي النتيجة نفسها:
  كل بند له حد أقصى معلن (مجموع الحدود = 100). البند المقاس فقط يدخل الحساب:
  الدرجة = (مجموع المكتسب من البنود المقاسة / مجموع حدود البنود المقاسة) × 100.
  «تغطية القياس» = مجموع حدود المقاس / 100 وتُعرض دائماً بجانب الدرجة، فلا
  تُقرأ درجة 90 بتغطية 30% كأنها حكم كامل. إن لم يُقَس أي بند فالدرجة None.
  البنود غير المقاسة تظهر في خطة «لقياسها» لا في خطة الإصلاح.

الشبكة: لا شيء هنا يتصل بالشبكة. فحص التسريب الفعلي (XposedOrNot) عند المنسق؛
هنا عرض النتيجة المحقونة وحساب موعد الفحص التالي كسولاً (30 يوماً) فقط.

PDF (48): reportlab + arabic_reshaper + python-bidi باستيراد كسول محمي، وخط
عربي من assets/؛ وإن غابت المكتبات يُرسم التقرير العربي بـPillow والخط نفسه
داخل PDF فعلي، فلا بطاقة اعتذار بدل الملف.

كل دالة «dict + card» تعيد dict فيه مفتاح ``card`` نص عربي جاهز للإرسال،
وcontent_calendar تعيد {"days": [...], "card": ...} وrevoke_plan تعيد
{"plan": [...], "card": ...}. التوقيتات: epoch أو ISO أو datetime؛ الحرارة
بتوقيت UTC ما لم يُمرَّر tz_offset_hours، ويُذكر ذلك في البطاقة.
"""

from __future__ import annotations

import csv
import io
import re
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone

__all__ = [
    "heatmap", "hashtag_history", "content_calendar", "fortress_score",
    "recovery_inventory", "leak_radar_card", "revoke_plan", "backup_bundle",
    "pdf_report", "compare_scores", "dashboard_card", "tools_catalog",
    "SCORE_RULES", "LEAK_RECHECK_DAYS",
]

LEAK_RECHECK_DAYS = 30
_WEEKDAYS_AR = ["الاثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت", "الأحد"]
_STOPWORDS = {
    "في", "من", "إلى", "على", "عن", "أن", "إن", "ما", "لا", "هو", "هي", "مع",
    "هذا", "هذه", "كان", "بعد", "قبل", "عند", "لدى", "بين", "غير", "أي", "كل",
    "the", "and", "for", "with", "this", "that", "from", "your", "you", "are",
}


# --------------------------------------------------------------------------
# أدوات داخلية
# --------------------------------------------------------------------------

def _parse_ts(value):
    """epoch / ISO / datetime -> datetime واعٍ بـUTC، أو None عند التعذر."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            # ميلي ثانية إن كان الرقم ضخماً
            secs = value / 1000.0 if abs(value) > 1e11 else float(value)
            return datetime.fromtimestamp(secs, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.replace(".", "", 1).isdigit():
            return _parse_ts(float(text))
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _posts(facts_or_posts):
    if isinstance(facts_or_posts, dict):
        posts = facts_or_posts.get("posts")
    else:
        posts = facts_or_posts
    return [p for p in posts if isinstance(p, dict)] if isinstance(posts, list) else []


def _mask_email(value):
    """تقنيع دفاعي: إن وصل بريد غير مقنّع لا نعرضه كاملاً."""
    text = str(value).strip()
    if "@" not in text or "*" in text:
        return text
    local, _, domain = text.partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def _mask_phone(value):
    text = str(value).strip()
    digits = re.sub(r"\D", "", text)
    if "*" in text or len(digits) <= 4:
        return text
    return digits[:2] + "***" + digits[-2:]


def _bar(n, top, width=10):
    if top <= 0:
        return "·" * width
    filled = max(1, round(width * n / top)) if n else 0
    return "█" * filled + "·" * (width - filled)


def _source(text):
    return f"المصدر والحد: {text}"


# --------------------------------------------------------------------------
# 31 — خريطة حرارة النشر
# --------------------------------------------------------------------------

def heatmap(posts, tz_offset_hours=0):
    """أيام×ساعات من توقيتات المنشورات الحقيقية + أفضل أوقات النشر."""
    rows = _posts(posts)
    grid = [[0] * 24 for _ in range(7)]
    used = skipped = 0
    for post in rows:
        dt = _parse_ts(post.get("ts") or post.get("timestamp") or post.get("date"))
        if dt is None:
            skipped += 1
            continue
        dt = dt + timedelta(hours=tz_offset_hours)
        grid[dt.weekday()][dt.hour] += 1
        used += 1

    slots = sorted(
        ((grid[d][h], d, h) for d in range(7) for h in range(24) if grid[d][h]),
        reverse=True,
    )
    best_slots = [
        {"weekday": d, "weekday_ar": _WEEKDAYS_AR[d], "hour": h, "count": c}
        for c, d, h in slots[:5]
    ]
    hour_totals = [sum(grid[d][h] for d in range(7)) for h in range(24)]
    best_hours = [
        {"hour": h, "count": c}
        for h, c in sorted(enumerate(hour_totals), key=lambda x: -x[1])[:3] if c
    ]
    day_totals = [sum(grid[d]) for d in range(7)]

    tz_label = "UTC" if not tz_offset_hours else f"UTC{tz_offset_hours:+g}"
    lines = ["🗓️ خريطة حرارة النشر (31)", f"التوقيت: {tz_label} — من توقيتات منشوراتك الحقيقية"]
    if not used:
        lines.append(f"منشورات محسوبة: 0 — لا خريطة تُختلق · "
                     f"منشورات بلا توقيت "
                     f"صالح: {skipped} · خانات يوم×ساعة ممتلئة: 0 "
                     f"من 168")
        lines += [f"{_WEEKDAYS_AR[d]}: {_bar(0, 0)} 0"
                  for d in range(7)]
    else:
        lines.append(f"منشورات محسوبة: {used}" + (f" (تُجوهل {skipped} بلا توقيت صالح)" if skipped else ""))
        top_day = max(day_totals)
        for d in range(7):
            peak_h = max(range(24), key=lambda h: grid[d][h])
            peak = f" — ذروة {peak_h:02d}:00 ({grid[d][peak_h]})" if grid[d][peak_h] else ""
            lines.append(f"{_WEEKDAYS_AR[d]}: {_bar(day_totals[d], top_day)} {day_totals[d]}{peak}")
        lines.append("⭐ أفضل أوقاتك تاريخياً:")
        for s in best_slots:
            lines.append(f"• {s['weekday_ar']} {s['hour']:02d}:00 — {s['count']} منشور")
    lines.append(_source(
        f"توقيتات {used} منشورًا مُدخلًا ({tz_label})؛ "
        f"المُهمل بلا توقيت صالح: {skipped}"))
    return {
        "grid": grid, "day_totals": day_totals, "hour_totals": hour_totals,
        "best_slots": best_slots, "best_hours": best_hours,
        "total": used, "skipped": skipped, "tz_offset_hours": tz_offset_hours,
        "card": "\n".join(lines),
    }


# --------------------------------------------------------------------------
# 32 — تاريخ الهاشتاغات
# --------------------------------------------------------------------------

def _post_tags(post):
    tags = []
    raw = post.get("hashtags")
    if isinstance(raw, list):
        tags += [str(t).strip().lstrip("#").lower() for t in raw if str(t).strip()]
    caption = post.get("caption") or ""
    tags += [t.lower() for t in re.findall(r"#([^\s#]+)", str(caption))]
    return [t for t in tags if t]


def hashtag_history(posts):
    """تكرار الهاشتاغات وتنوعها وأقواها، من قوائمها وكابشناتها معاً."""
    rows = _posts(posts)
    counter = Counter()
    posts_with = 0
    for post in rows:
        tags = _post_tags(post)
        if tags:
            posts_with += 1
        # مرة واحدة لكل منشور: المحلل قد يضع الهاشتاغ في القائمة والكابشن معاً
        counter.update(set(tags))
    total_tags = sum(counter.values())
    unique = len(counter)
    top = [{"tag": t, "count": c} for t, c in counter.most_common(10)]
    diversity = round(unique / total_tags, 3) if total_tags else None
    dominant = top[0] if top and rows and top[0]["count"] > 0.6 * len(rows) else None

    lines = ["#️⃣ تاريخ الهاشتاغات (32)"]
    if not rows:
        lines.append("منشورات مقاسة: 0 · هاشتاغات: 0 · فريدة: 0 "
                     "· تنوع: 0")
    elif not total_tags:
        lines.append(f"{len(rows)} منشور بلا أي هاشتاغ. الهاشتاغات باب اكتشاف — جرّب 3–5 دقيقة لكل منشور.")
    else:
        lines.append(f"منشورات: {len(rows)} (فيها هاشتاغ: {posts_with})")
        lines.append(f"مجموع الهاشتاغات: {total_tags} — فريدة: {unique} — تنوع: {diversity}")
        lines.append("🏆 أقوى هاشتاغاتك:")
        for item in top:
            lines.append(f"• #{item['tag']} — {item['count']} مرة")
        if dominant:
            lines.append(f"⚠️ #{dominant['tag']} يهيمن على أكثر من 60% من منشوراتك — نوّع حتى لا تُقرأ كسبام.")
    lines.append(_source(
        f"هاشتاغات {len(rows)} منشورًا مُدخلًا، منها "
        f"{posts_with} فيها هاشتاغ"))
    return {
        "total_posts": len(rows), "posts_with_hashtags": posts_with,
        "total_tags": total_tags, "unique_tags": unique,
        "avg_per_post": round(total_tags / len(rows), 2) if rows else None,
        "diversity": diversity, "top": top,
        "dominant": dominant, "card": "\n".join(lines),
    }


# --------------------------------------------------------------------------
# 36 — تقويم المحتوى
# --------------------------------------------------------------------------

_IDEA_TEMPLATES = [
    "منشور تعليمي قصير حول «{kw}»: خطأ شائع وتصحيحه في 3 نقاط",
    "منشور تجارب الجمهور حول «{kw}»: 3 تجارب وردود عليها",
    "قصة/تجربة شخصية مرتبطة بـ«{kw}» وخاتمتها درس واحد",
    "قائمة سريعة: 5 أشياء يجب معرفتها عن «{kw}»",
    "مقارنة أو تفنيد خرافة منتشرة عن «{kw}»",
    "إعادة تدوير أفضل منشور قديم عن «{kw}» بصياغة جديدة",
    "تحدي/تمرين صغير للمتابعين حول «{kw}»",
]
_GENERIC_IDEAS = [
    "عرّف بموضوع حسابك في منشور تعليمي قصير",
    "منشور أهم 3 موضوعات يريد جمهورك تعلّمها",
    "نصيحة عملية واحدة من خبرتك، بمثال",
    "تفنيد خرافة شائعة في مجالك",
    "قائمة 5 أدوات/مصادر تثق بها",
    "قصة قصيرة من تجربتك وخاتمتها درس",
    "ملخص أسبوعي: أهم ما نشرته ولماذا",
]


def _caption_keywords(rows, limit=12):
    counter = Counter()
    for post in rows:
        text = re.sub(r"#\S+|https?://\S+|@\S+", " ", str(post.get("caption") or ""))
        for word in re.findall(r"[^\W\d_]{4,}", text.lower(), flags=re.UNICODE):
            if word not in _STOPWORDS:
                counter[word] += 1
    return [w for w, _ in counter.most_common(limit)]


def content_calendar(facts, days=30, start=None, tz_offset_hours=0):
    """تقويم أيام من أفضل أوقات المستخدم وهاشتاغاته وكلمات كابشناته.

    كل يوم: تاريخ، يوم الأسبوع، ساعة مقترحة (من نشاطه الفعلي إن وُجد، وإلا
    19:00 موسومة صراحة كافتراضية)، فكرة مبنية على كلماته، و3 هاشتاغات دوّارة
    من أقواها. بلا بيانات: أفكار عامة موسومة «عامة» — لا تخصيص مُدّعى.
    """
    facts = facts if isinstance(facts, dict) else {}
    rows = _posts(facts)
    heat = heatmap(rows, tz_offset_hours=tz_offset_hours)
    tags = [t["tag"] for t in hashtag_history(rows)["top"]]
    keywords = _caption_keywords(rows)
    personalized = bool(heat["total"] or tags or keywords)

    if isinstance(start, datetime):
        first = start.date()
    elif start is not None:
        parsed = _parse_ts(start)
        first = parsed.date() if parsed else datetime.now(timezone.utc).date()
    else:
        first = datetime.now(timezone.utc).date()

    # أفضل ساعة لكل يوم أسبوع من الشبكة، وإلا أفضل ساعة عامة
    best_hour_by_day = {}
    for d in range(7):
        peak = max(range(24), key=lambda h: heat["grid"][d][h])
        if heat["grid"][d][peak]:
            best_hour_by_day[d] = peak
    overall_hour = heat["best_hours"][0]["hour"] if heat["best_hours"] else None

    entries = []
    for i in range(max(0, int(days))):
        date = first + timedelta(days=i)
        weekday = date.weekday()
        if weekday in best_hour_by_day:
            hour, time_basis = best_hour_by_day[weekday], "من نشاطك في هذا اليوم"
        elif overall_hour is not None:
            hour, time_basis = overall_hour, "من أفضل ساعاتك عموماً"
        else:
            hour, time_basis = 19, "افتراضي — لا بيانات نشاط بعد"
        if keywords:
            idea = _IDEA_TEMPLATES[i % len(_IDEA_TEMPLATES)].format(
                kw=keywords[i % len(keywords)])
            idea_basis = "من كلمات كابشناتك"
        else:
            idea = _GENERIC_IDEAS[i % len(_GENERIC_IDEAS)]
            idea_basis = "عامة — لا كابشنات لتحليلها"
        day_tags = [tags[(i * 3 + j) % len(tags)] for j in range(min(3, len(tags)))] if tags else []
        entries.append({
            "date": date.isoformat(), "weekday": weekday,
            "weekday_ar": _WEEKDAYS_AR[weekday], "time": f"{hour:02d}:00",
            "time_basis": time_basis, "idea": idea, "idea_basis": idea_basis,
            "hashtags": day_tags,
        })

    lines = [f"📅 تقويم المحتوى (36) — {len(entries)} يوم · "
             f"منشورات مصدر: {len(rows)} · كلمات مفتاحية: "
             f"{len(keywords)} · هاشتاغات مصدر: {len(tags)}"]
    lines.append("مبني على أوقاتك وهاشتاغاتك وكلماتك الفعلية." if personalized
                 else "⚠️ لا بيانات نشاط/كابشنات — أفكار وأوقات عامة موسومة كذلك، لا تخصيص مُدّعى.")
    for e in entries[:7]:
        tag_text = " ".join("#" + t for t in e["hashtags"])
        lines.append(f"• {e['date']} {e['weekday_ar']} {e['time']} — {e['idea']}"
                     + (f" {tag_text}" if tag_text else ""))
    if len(entries) > 7:
        lines.append(f"… و{len(entries) - 7} يوماً آخر في القائمة الكاملة.")
    lines.append(_source(
        f"{len(rows)} منشورًا مُدخلًا و{len(keywords)} كلمة "
        f"مفتاحية و{len(tags)} هاشتاغًا؛ الأيام المعروضة "
        f"{min(7, len(entries))} من {len(entries)}"))
    return {"days": entries, "personalized": personalized, "card": "\n".join(lines)}


# --------------------------------------------------------------------------
# 41 — درجة الحصن
# --------------------------------------------------------------------------

# جدول القواعد المعلن: (مفتاح، اسم، حد أقصى، قاعدة الحساب نصاً، إجراء الإصلاح)
SCORE_RULES = [
    ("two_factor", "التحقق بخطوتين", 15,
     "مُعلن مفعّلاً=15، مُعلن معطّلاً=0، بلا إعلان=خارج التغطية",
     "فعّل التحقق بخطوتين من إعدادات الأمان الرسمية واحفظ أكواد الاسترداد خارج الهاتف"),
    ("recovery", "وسائل الاسترداد", 15,
     "بريد+هاتف=15، نوع واحد=10، قائمتان فارغتان صراحة=0، غياب المفتاح=خارج التغطية",
     "أضف بريداً وهاتف استرداد حديثين تملكهما فعلاً وحدّثهما"),
    ("sessions", "الجلسات النشطة", 15,
     "1–2=15، 3–5=11، 6–10=7، أكثر=3؛ جلسة مجهولة الجهاز −2 (حتى −6)",
     "أنهِ الجلسات التي لا تعرفها من إعدادات الأمان (أداة 46)"),
    ("apps", "التطبيقات المرتبطة", 10,
     "0=10، 1–3=8، 4–7=5، أكثر=2؛ تطبيق بصلاحيات واسعة −2 (حتى −4)",
     "افصل التطبيقات التي لا تستخدمها أو لا تعرفها (أداة 46)"),
    ("login_anomalies", "شذوذ تسجيلات الدخول", 10,
     "لا شذوذ=10، كل دخول مجهول/أجنبي −3 حتى 0؛ غياب سجل الدخول=خارج التغطية",
     "راجع الدخولات المجهولة: غيّر كلمة المرور وأنهِ كل الجلسات إن لم تكن لك"),
    ("exposed_contacts", "جهات اتصال مكشوفة", 10,
     "0=10، 1=6، 2 فأكثر=2؛ بلا فحص مُدخل=خارج التغطية",
     "أخفِ بريدك/هاتفك من الواجهة العامة واستخدم قناة تواصل منفصلة"),
    ("leak", "تسريب البريد", 10,
     "لا تسريب=10، تسريب موجود=0؛ بلا فحص مُدخل=خارج التغطية",
     "غيّر كلمة مرور البريد وكل حساب يشاركها، وفعّل التحقق بخطوتين"),
    ("bio", "قوة النبذة", 5,
     "درجة نبذة 0–100 تُحوّل تناسبياً إلى 0–5؛ بلا تقييم مُدخل=خارج التغطية",
     "حسّن النبذة: من أنت، ماذا تقدم، ولمن — بلا بيانات اتصال حساسة"),
    ("privacy", "خصوصية الحساب", 5,
     "خاص=5، عام=2 (العام اختيار مشروع لكنه سطح أوسع)؛ بلا قيمة مُدخلة=خارج التغطية",
     "إن لم يكن النشر العام مقصوداً، اجعل الحساب خاصاً وراجع المتابعين"),
    ("location_posts", "مواقع في المنشورات", 5,
     "لا منشور بموقع=5، نسبة بموقع حتى 10%=3، أكثر=0؛ بيانات موقع 0=خارج التغطية",
     "احذف وسوم المواقع من المنشورات القديمة وعطّل إضافتها تلقائياً"),
]
_BROAD_PERMS = {"messages", "contacts", "email", "admin", "full_access",
                "رسائل", "جهات اتصال", "بريد", "تحكم كامل"}


def _score_item(key, measured, earned, reason):
    rule = next(r for r in SCORE_RULES if r[0] == key)
    return {
        "key": key, "name": rule[1], "max": rule[2], "rule": rule[3],
        "measured": measured,
        "earned": earned if measured else None,
        "lost": (rule[2] - earned) if measured else None,
        "reason": reason, "fix": rule[4],
    }


def fortress_score(facts, extras=None):
    """درجة الحصن /100. extras: exposed_contacts, bio_score, leak_found,
    two_factor_declared — غيابها يعني بيانات مُدخلة عددها 0 لذلك البند، لا صفر درجة ولا كمال."""
    facts = facts if isinstance(facts, dict) else {}
    extras = extras if isinstance(extras, dict) else {}
    items = []

    tfa = extras.get("two_factor_declared")
    items.append(_score_item(
        "two_factor", tfa is not None, 15 if tfa else 0,
        "أعلنتَ تفعيله" if tfa else "أعلنتَ أنه معطّل" if tfa is not None
        else "إعلان التحقق بخطوتين في البيانات المُدخلة: 0"))

    recovery = facts.get("recovery")
    if isinstance(recovery, dict):
        emails = recovery.get("emails_masked") or []
        phones = recovery.get("phones_masked") or []
        earned = 15 if emails and phones else 10 if emails or phones else 0
        items.append(_score_item("recovery", True, earned,
                                 f"بريد استرداد: {len(emails)}، هاتف: {len(phones)}"))
    else:
        items.append(_score_item("recovery", False, 0, "لا بيانات استرداد في الأرشيف"))

    sessions = facts.get("sessions")
    if isinstance(sessions, list):
        n = len(sessions)
        earned = 15 if n <= 2 else 11 if n <= 5 else 7 if n <= 10 else 3
        unknown = sum(1 for s in sessions if isinstance(s, dict) and s.get("unknown"))
        earned = max(0, earned - min(6, 2 * unknown))
        items.append(_score_item("sessions", True, earned,
                                 f"{n} جلسة نشطة، منها مجهولة: {unknown}"))
    else:
        items.append(_score_item("sessions", False, 0, "لا قائمة جلسات في الأرشيف"))

    apps = facts.get("apps")
    if isinstance(apps, list):
        n = len(apps)
        earned = 10 if n == 0 else 8 if n <= 3 else 5 if n <= 7 else 2
        broad = sum(
            1 for a in apps if isinstance(a, dict) and
            {str(p).lower() for p in (a.get("permissions") or [])} & _BROAD_PERMS)
        earned = max(0, earned - min(4, 2 * broad))
        items.append(_score_item("apps", True, earned,
                                 f"{n} تطبيق مرتبط، بصلاحيات واسعة: {broad}"))
    else:
        items.append(_score_item("apps", False, 0, "لا قائمة تطبيقات في الأرشيف"))

    logins = facts.get("logins")
    if isinstance(logins, list):
        anomalies = sum(1 for entry in logins if isinstance(entry, dict)
                        and (entry.get("unknown") or entry.get("foreign")))
        items.append(_score_item("login_anomalies", True,
                                 max(0, 10 - 3 * anomalies),
                                 f"{len(logins)} دخول مسجل، شاذ منها: {anomalies}"))
    else:
        items.append(_score_item("login_anomalies", False, 0, "لا سجل دخول في الأرشيف"))

    exposed = extras.get("exposed_contacts")
    if isinstance(exposed, (int, float)):
        earned = 10 if exposed <= 0 else 6 if exposed == 1 else 2
        items.append(_score_item("exposed_contacts", True, earned,
                                 f"وسائل اتصال مكشوفة علناً: {int(exposed)}"))
    else:
        items.append(_score_item("exposed_contacts", False, 0, "لم يُفحص الانكشاف العام بعد"))

    leak = extras.get("leak_found")
    items.append(_score_item(
        "leak", leak is not None, 0 if leak else 10,
        "وُجد البريد في تسريب معروف" if leak else "لا تسريب في آخر فحص"
        if leak is not None else "لم يُفحص التسريب بعد (أداة 45)"))

    bio = extras.get("bio_score")
    if isinstance(bio, (int, float)):
        clamped = max(0, min(100, bio))
        items.append(_score_item("bio", True, round(5 * clamped / 100),
                                 f"درجة النبذة {clamped:g}/100"))
    else:
        items.append(_score_item("bio", False, 0, "النبذة غير مقيّمة بعد"))

    private = facts.get("is_private")
    items.append(_score_item(
        "privacy", isinstance(private, bool), 5 if private else 2,
        "الحساب خاص" if private else "الحساب عام" if isinstance(private, bool)
        else "خصوصية الحساب غير معروفة من البيانات"))

    rows = _posts(facts)
    loc_count = facts.get("location_posts")
    if isinstance(loc_count, (int, float)) and rows:
        ratio = loc_count / len(rows)
        earned = 5 if loc_count == 0 else 3 if ratio <= 0.10 else 0
        items.append(_score_item("location_posts", True, earned,
                                 f"{int(loc_count)} من {len(rows)} منشوراً بموقع"))
    elif any("location" in p for p in rows):
        with_loc = sum(1 for p in rows if p.get("location"))
        ratio = with_loc / len(rows)
        earned = 5 if with_loc == 0 else 3 if ratio <= 0.10 else 0
        items.append(_score_item("location_posts", True, earned,
                                 f"{with_loc} من {len(rows)} منشوراً بموقع"))
    else:
        items.append(_score_item("location_posts", False, 0,
                                 "الأرشيف لا يحمل بيانات موقع للمنشورات"))

    measured = [i for i in items if i["measured"]]
    measured_max = sum(i["max"] for i in measured)
    earned_total = sum(i["earned"] for i in measured)
    score = round(100 * earned_total / measured_max) if measured_max else None
    coverage = round(measured_max / 100, 2)
    grade = (None if score is None else
             "حصن منيع 🏰" if score >= 90 else "حصن قوي 🛡️" if score >= 75 else
             "أسوار تحتاج ترميماً 🧱" if score >= 55 else
             "ثغرات مفتوحة ⚠️" if score >= 35 else "بوابة مفتوحة 🚨")

    fix_plan = [
        {"key": i["key"], "name": i["name"], "lost": i["lost"],
         "reason": i["reason"], "fix": i["fix"]}
        for i in sorted((i for i in measured if i["lost"] > 0),
                        key=lambda i: -i["lost"])
    ]
    unmeasured = [{"key": i["key"], "name": i["name"], "max": i["max"],
                   "reason": i["reason"]}
                  for i in items if not i["measured"]]

    lines = ["🏰 درجة الحصن (41)"]
    if score is None:
        lines.append(f"الدرجة المحسوبة من البيانات المُدخلة: "
                     f"0/100 · بنود ببيانات: 0 من {len(items)} · "
                     f"تغطية القياس: 0% (0 من 100 نقطة)")
    else:
        lines.append(f"الدرجة: {score}/100 — {grade}")
        lines.append(f"تغطية القياس: {int(coverage * 100)}% من بنود الجدول "
                     f"({earned_total} من {measured_max} نقطة مقاسة)")
        if coverage < 0.5:
            lines.append("⚠️ التغطية منخفضة: الدرجة حكم جزئي، لا نهائي.")
    lines.append("📋 البنود (المكتسب/الحد — القاعدة معلنة):")
    for i in items:
        mark = (f"{i['earned']}/{i['max']}" if i["measured"]
                else f"0/{i['max']} (بيانات مُدخلة: 0)")
        lines.append(f"• {i['name']}: {mark} — {i['reason']}")
    if fix_plan:
        lines.append("🔧 خطة الإصلاح مرتبة بالأثر:")
        for n, step in enumerate(fix_plan, 1):
            lines.append(f"{n}. {step['name']} (−{step['lost']}): {step['fix']}")
    if unmeasured:
        lines.append(f"🔍 بنود غير مقاسة (بيانات مُدخلة 0) "
                     f"({len(unmeasured)} من {len(items)}، "
                     f"خارج التغطية بلا خصم ولا منح): "
                     + "، ".join(u["name"] for u in unmeasured))
    lines.append(_source(
        f"بنود ببيانات {len(measured)} من {len(items)} · "
        f"نقاط مكتسبة {earned_total} من {measured_max} مقاسة · "
        f"قواعد الجدول المعلنة أعلاه"))

    return {
        "score": score, "grade": grade, "coverage": coverage,
        "earned": earned_total, "measured_max": measured_max,
        "items": items, "fix_plan": fix_plan, "unmeasured": unmeasured,
        "rules": [{"key": k, "name": n, "max": m, "rule": r}
                  for k, n, m, r, _ in SCORE_RULES],
        "card": "\n".join(lines),
    }


# --------------------------------------------------------------------------
# 44 — جرد وسائل الاسترداد
# --------------------------------------------------------------------------

def recovery_inventory(facts, now=None):
    """وسائل الاسترداد مقنّعة دائماً + تنبيه مفقود/قديم. لا فك تقنيع أبداً."""
    facts = facts if isinstance(facts, dict) else {}
    recovery = facts.get("recovery")
    known = isinstance(recovery, dict)
    emails = [_mask_email(e) for e in (recovery.get("emails_masked") or [])] if known else []
    phones = [_mask_phone(p) for p in (recovery.get("phones_masked") or [])] if known else []

    warnings = []
    if not known:
        warnings.append("الأرشيف لا يحمل بيانات استرداد — الحالة مجهولة، لا «سليمة».")
    elif not emails and not phones:
        warnings.append("🚨 لا بريد ولا هاتف استرداد — فقدان كلمة المرور يعني فقدان الحساب.")
    elif not emails:
        warnings.append("⚠️ لا بريد استرداد — أضف بريداً تملكه.")
    elif not phones:
        warnings.append("⚠️ لا هاتف استرداد — أضف رقماً حديثاً تملكه.")
    updated = _parse_ts(recovery.get("updated_ts")) if known else None
    stale = False
    if updated is not None:
        now_dt = _parse_ts(now) or datetime.now(timezone.utc)
        stale = (now_dt - updated).days > 730
        if stale:
            warnings.append(f"⚠️ آخر تحديث لوسائل الاسترداد قبل {(now_dt - updated).days} يوماً — "
                            "تأكد أنها ما زالت بيدك.")

    lines = ["🔑 جرد وسائل الاسترداد (44)"]
    lines.append(f"بريد استرداد: {len(emails)}"
                 + ((" — " + "، ".join(emails)) if emails else ""))
    lines.append(f"هاتف استرداد: {len(phones)}"
                 + ((" — " + "، ".join(phones)) if phones else ""))
    lines += warnings
    if known and emails and phones and not stale:
        lines.append("✅ بريد وهاتف موجودان — جرّب مسار الاسترداد مرة لتتأكد أنه يعمل فعلاً.")
    lines.append(_source(
        f"بيانات استرداد مُدخلة: بريد {len(emails)} وهاتف "
        f"{len(phones)}، تُعرض مقنّعة دائماً؛ لا نطلب كلمة "
        f"مرور ولا كود تحقق أبداً"))
    return {
        "known": known, "emails_masked": emails, "phones_masked": phones,
        "has_email": bool(emails), "has_phone": bool(phones),
        "stale": stale, "warnings": warnings, "card": "\n".join(lines),
    }


# --------------------------------------------------------------------------
# 45 — رادار التسريب (عرض وجدولة كسولة فقط؛ الفحص الشبكي عند المنسق)
# --------------------------------------------------------------------------

def leak_radar_card(email_masked, result, last_check_ts, now=None):
    """عرض نتيجة XposedOrNot المحقونة + موعد الفحص التالي (كل 30 يوماً).

    result: {"found": bool, "breaches": [{"name","date","data_classes"}]} أو None.
    لا يدّعي فحصاً لم يحدث: result=None يعني «لم يُفحص بعد» صراحة.
    """
    now_dt = _parse_ts(now) or datetime.now(timezone.utc)
    last_dt = _parse_ts(last_check_ts)
    next_dt = (last_dt + timedelta(days=LEAK_RECHECK_DAYS)) if last_dt else None
    due = next_dt is None or now_dt >= next_dt

    lines = ["📡 رادار التسريب (45)", f"البريد: {_mask_email(email_masked or 'غير معروف')}"]
    if result is None:
        lines.append("لم يُفحص بعد — تسريبات مقاسة في هذا "
                     "الفحص: 0 · نتيجة XposedOrNot مُدخلة: 0")
    elif result.get("found"):
        breaches = result.get("breaches") or []
        lines.append(f"🚨 وُجد في {len(breaches)} تسريب معروف:")
        for breach in breaches[:10]:
            if isinstance(breach, dict):
                classes = breach.get("data_classes") or []
                suffix = f" — بيانات: {', '.join(map(str, classes))}" if classes else ""
                lines.append(f"• {breach.get('name', 'تسريب')} "
                             f"({breach.get('date') or '0'}){suffix}")
            else:
                lines.append(f"• {breach}")
        lines.append("الإجراء: غيّر كلمة مرور هذا البريد وكل حساب يشاركها، وفعّل التحقق بخطوتين.")
    else:
        lines.append("✅ تسريبات معروفة عند آخر فحص: 0. "
                     "هذا لا يعني استحالة تسريب غير مُعلن.")
    if last_dt:
        lines.append(f"آخر فحص: {last_dt.date().isoformat()}")
    if due:
        lines.append("⏰ حان موعد الفحص التالي — يُجرى عند فتحك القسم (جدولة كسولة، بلا مراقبة خفية).")
    else:
        lines.append(f"الفحص التالي: {next_dt.date().isoformat()} "
                     f"(كل {LEAK_RECHECK_DAYS} يوماً، عند فتحك القسم).")
    breaches_n = len((result or {}).get("breaches") or []) \
        if isinstance(result, dict) else 0
    lines.append(_source(
        f"نتيجة XposedOrNot المُدخلة لهذا البريد المقنّع · "
        f"تسريبات معروضة {min(10, breaches_n)} من "
        f"{breaches_n} · دورة إعادة الفحص {LEAK_RECHECK_DAYS} يومًا"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# 46 — خطة الإلغاء
# --------------------------------------------------------------------------

_PLATFORM_STEPS = {
    "instagram": "إنستغرام: الإعدادات ← مركز الحسابات ← كلمة المرور والأمان ← "
                 "أماكن تسجيل الدخول ← اختر الجهاز ← تسجيل الخروج. "
                 "التطبيقات: الإعدادات ← الأمان ← التطبيقات ومواقع الويب ← إزالة.",
    "facebook": "فيسبوك: الإعدادات ← الأمان وتسجيل الدخول ← أماكن تسجيل الدخول ← "
                "تسجيل الخروج من الجلسة. التطبيقات: الإعدادات ← التطبيقات ومواقع الويب ← إزالة.",
    "telegram": "تيليجرام: الإعدادات ← الخصوصية والأمان ← الجلسات النشطة ← إنهاء الجلسة.",
    "x": "X: الإعدادات ← الأمان والوصول إلى الحساب ← الجلسات ← تسجيل الخروج من الجلسة. "
         "التطبيقات: التطبيقات المتصلة ← إلغاء الوصول.",
    "twitter": "X: الإعدادات ← الأمان والوصول إلى الحساب ← الجلسات ← تسجيل الخروج من الجلسة.",
    "tiktok": "تيك توك: الإعدادات ← الأمان ← الأجهزة ← حذف الجهاز.",
}
_GENERIC_STEPS = ("من إعدادات الأمان الرسمية في المنصة: قسم الجلسات/الأجهزة النشطة "
                  "لإنهاء الجلسة، وقسم التطبيقات المرتبطة لفصل التطبيق. "
                  "لا تستخدم روابط من رسائل أو مواقع وسيطة.")


def revoke_plan(facts, now=None):
    """جلسات وتطبيقات مرتبة بالأخطر: مجهول، ثم واسع الصلاحيات، ثم خامل قديم."""
    facts = facts if isinstance(facts, dict) else {}
    platform = str(facts.get("platform") or "").lower()
    steps = _PLATFORM_STEPS.get(platform, _GENERIC_STEPS)
    now_dt = _parse_ts(now) or datetime.now(timezone.utc)
    plan = []

    for session in facts.get("sessions") or []:
        if not isinstance(session, dict):
            continue
        last = _parse_ts(session.get("last_active_ts"))
        idle_days = (now_dt - last).days if last else None
        reasons, risk_score = [], 0
        if session.get("unknown"):
            reasons.append("جهاز/موقع مجهول"); risk_score += 50
        if idle_days is not None and idle_days > 180:
            reasons.append(f"خاملة منذ {idle_days} يوماً"); risk_score += 20
        elif idle_days is not None and idle_days > 90:
            reasons.append(f"خاملة منذ {idle_days} يوماً"); risk_score += 10
        if session.get("current"):
            reasons.append("جلستك الحالية — أبقِها أخيراً"); risk_score -= 100
        plan.append({
            "kind": "session",
            "name": str(session.get("device") or session.get("name") or "جلسة بلا اسم"),
            "risk_score": risk_score,
            "risk": "عالية" if risk_score >= 50 else "متوسطة" if risk_score >= 10 else "منخفضة",
            "reasons": reasons or ["جلسة معروفة وحديثة"],
            "current": bool(session.get("current")), "steps": steps,
        })

    for app in facts.get("apps") or []:
        if not isinstance(app, dict):
            continue
        perms = {str(p).lower() for p in (app.get("permissions") or [])}
        broad = perms & _BROAD_PERMS
        last = _parse_ts(app.get("last_used_ts"))
        idle_days = (now_dt - last).days if last else None
        reasons, risk_score = [], 0
        if broad:
            reasons.append("صلاحيات واسعة: " + "، ".join(sorted(broad))); risk_score += 40
        if app.get("unknown"):
            reasons.append("تطبيق لا تعرفه"); risk_score += 50
        if idle_days is not None and idle_days > 365:
            reasons.append(f"غير مستخدم منذ {idle_days} يوماً"); risk_score += 15
        plan.append({
            "kind": "app",
            "name": str(app.get("name") or "تطبيق بلا اسم"),
            "risk_score": risk_score,
            "risk": "عالية" if risk_score >= 50 else "متوسطة" if risk_score >= 15 else "منخفضة",
            "reasons": reasons or ["صلاحيات محدودة ومستخدم حديثاً"],
            "current": False, "steps": steps,
        })

    plan.sort(key=lambda item: -item["risk_score"])
    lines = ["🧹 خطة الإلغاء (46) — مرتبة بالأخطر"]
    if not plan:
        lines.append("جلسات مقاسة: 0 · تطبيقات مقاسة: 0 · "
                     "عناصر خطة: 0 — لا خطة تُختلق · "
                     "خطوات رسمية: 1")
        lines.append("📍 الخطوات الرسمية: " + steps)
    else:
        icons = {"عالية": "🔴", "متوسطة": "🟠", "منخفضة": "🟢"}
        for n, item in enumerate(plan[:15], 1):
            kind_ar = "جلسة" if item["kind"] == "session" else "تطبيق"
            lines.append(f"{n}. {icons[item['risk']]} {kind_ar}: {item['name']} "
                         f"— {'، '.join(item['reasons'])}")
        if len(plan) > 15:
            lines.append(f"… و{len(plan) - 15} عنصراً آخر في الخطة الكاملة.")
        lines.append("📍 الخطوات الرسمية: " + steps)
        lines.append("ابدأ من الأعلى، ولا تنهِ جلستك الحالية قبل تأمين وسائل الاسترداد.")
    lines.append(_source(
        f"جلسات وتطبيقات مُدخلة: {len(plan)} عنصرًا، المعروض "
        f"{min(15, len(plan))}، مرتبة بدرجة خطر محسوبة من "
        f"البيانات نفسها"))
    return {"plan": plan, "steps": steps, "card": "\n".join(lines)}


# --------------------------------------------------------------------------
# 47 — حزمة النسخ الاحتياطي
# --------------------------------------------------------------------------

def backup_bundle(facts):
    """ZIP في الذاكرة: ملخص حساب + فهرس منشورات CSV + كابشنات + روابط.

    حد صارم: لا محتوى رسائل أبداً — حتى لو حمل facts مفتاح messages يُتجاهل.
    وسائل الاسترداد مقنّعة كما هي، لا تُفك.
    """
    facts = facts if isinstance(facts, dict) else {}
    rows = _posts(facts)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        summary = [
            "حزمة نسخ احتياطي — قلعة هاريس الرقمية (47)",
            f"الحساب: {facts.get('username') or 'غير معروف'}",
            f"المنصة: {facts.get('platform') or 'غير معروفة'}",
            f"المتابِعون: {facts.get('followers', 'غير معروف')} — "
            f"يتابَع: {facts.get('following', 'غير معروف')}",
            f"منشورات في الفهرس: {len(rows)}",
            "الحد: فهرس وكابشنات وروابط فقط — لا محتوى رسائل في هذه الحزمة.",
        ]
        recovery = recovery_inventory(facts)
        if recovery["known"]:
            summary.append("استرداد (مقنّع): "
                           + "، ".join(recovery["emails_masked"] + recovery["phones_masked"]))
        zf.writestr("summary.txt", "\n".join(summary) + "\n")

        csv_buffer = io.StringIO()
        writer = csv.writer(csv_buffer)
        writer.writerow(["date", "caption", "hashtags", "url"])
        for post in rows:
            dt = _parse_ts(post.get("ts") or post.get("timestamp") or post.get("date"))
            writer.writerow([
                dt.date().isoformat() if dt else "",
                str(post.get("caption") or ""),
                " ".join("#" + t for t in _post_tags(post)),
                str(post.get("url") or post.get("link") or ""),
            ])
        zf.writestr("posts.csv", csv_buffer.getvalue())

        captions = []
        for n, post in enumerate(rows, 1):
            dt = _parse_ts(post.get("ts") or post.get("timestamp") or post.get("date"))
            captions.append(f"[{n}] {dt.date().isoformat() if dt else 'بلا تاريخ'}\n"
                            f"{post.get('caption') or '(بلا كابشن)'}\n")
        zf.writestr("captions.txt", "\n".join(captions) or "لا منشورات في البيانات.\n")

        links = [str(p.get("url") or p.get("link")) for p in rows
                 if p.get("url") or p.get("link")]
        zf.writestr("links.txt", "\n".join(links) + ("\n" if links else "لا روابط في البيانات.\n"))
    return buffer.getvalue()


# --------------------------------------------------------------------------
# 48 — تقرير PDF عربي
# --------------------------------------------------------------------------

def _pdf_libs():
    """(reportlab canvas, reshaper, get_display) أو None إن غاب أيٌّ منها."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas
        import arabic_reshaper
        from bidi.algorithm import get_display
    except ImportError:
        return None
    return A4, pdfmetrics, TTFont, canvas, arabic_reshaper, get_display


def pdf_report(facts, score, sections):
    """PDF عربي فعلي (bytes) دائمًا: reportlab إن توفرت، وإلا
    رسم Pillow بالخط العربي المدمج داخل PDF، وإلا PDF نصي
    بسيط بالحقائق الرقمية. sections عناصر {title,body} أو
    (عنوان، نص) أو نصوص بطاقات؛ score ناتج fortress_score.
    """
    facts = facts if isinstance(facts, dict) else {}
    rows = _posts(facts)
    lines = ["تقرير قلعة هاريس الرقمية (48)",
             f"الحساب: @{facts.get('username') or '0'}"
             f" — المنصة: {facts.get('platform') or '0'}"
             f" — منشورات مُدخلة: {len(rows)}"
             f" — أقسام تقرير: {len(sections or [])}", ""]
    if isinstance(score, dict) and score.get("score") is not None:
        lines.append(f"درجة الحصن: {score['score']}/100 — {score.get('grade') or ''}"
                     f" (تغطية القياس {int(score.get('coverage', 0) * 100)}%"
                     f" · مكتسب {score.get('earned', 0)} من "
                     f"{score.get('measured_max', 0)})")
        for item in score.get("items", []):
            mark = (f"{item['earned']}/{item['max']}"
                    if item.get("measured")
                    else f"0/{item['max']} (بيانات مُدخلة: 0)")
            lines.append(f"• {item.get('name')}: {mark} — {item.get('reason', '')}")
        if score.get("fix_plan"):
            lines.append("خطة الإصلاح مرتبة بالأثر:")
            for n, step in enumerate(score["fix_plan"], 1):
                lines.append(f"{n}. {step['name']} (−{step['lost']}): {step['fix']}")
        lines.append("")
    else:
        lines.append("درجة حصن مسجلة في هذا التقرير: 0/100 · "
                     "تغطية: 0% · بنود ببيانات: 0")
        lines.append("")
    for section in sections or []:
        if isinstance(section, dict):
            lines.append(str(section.get("title") or "قسم"))
            lines += str(section.get("body") or section.get("card") or "").splitlines()
        elif isinstance(section, (tuple, list)) and len(section) == 2:
            lines.append(str(section[0]))
            lines += str(section[1]).splitlines()
        else:
            lines += str(section).splitlines()
        lines.append("")
    lines.append(_source(
        f"بيانات حساب مُدخلة ({len(rows)} منشورًا) و"
        f"{len(sections or [])} قسمًا ودرجة محسوبة بقواعد "
        f"معلنة؛ أسطر التقرير {len(lines)}"))

    libs = _pdf_libs()
    if libs is not None:
        import os
        A4, pdfmetrics, TTFont, canvas, arabic_reshaper, get_display = libs
        font_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "assets", "IBMPlexSansArabic-Regular.ttf")
        if os.path.exists(font_path):
            try:
                pdfmetrics.registerFont(
                    TTFont("CastleArabic", font_path))
                buffer = io.BytesIO()
                page_w, page_h = A4
                pdf = canvas.Canvas(buffer, pagesize=A4)
                pdf.setTitle("Haris Castle Report")
                y = page_h - 50
                for raw in lines:
                    chunks = [raw[i:i + 95]
                              for i in range(0, len(raw), 95)] or [""]
                    for chunk in chunks:
                        if y < 50:
                            pdf.showPage()
                            y = page_h - 50
                        pdf.setFont("CastleArabic", 12)
                        shaped = get_display(
                            arabic_reshaper.reshape(chunk)) \
                            if chunk else ""
                        pdf.drawRightString(page_w - 45, y, shaped)
                        y -= 20
                pdf.showPage()
                pdf.save()
                return buffer.getvalue()
            except Exception:
                pass
    try:
        from investigator import _pdf_minimal, _pdf_via_image
        return _pdf_via_image(lines) or _pdf_minimal(lines)
    except Exception:
        return None


# --------------------------------------------------------------------------
# 49 — مقارنة درجتين
# --------------------------------------------------------------------------

def compare_scores(old, new):
    """فروق الدرجة والبنود بين فحصين (ناتجا fortress_score)."""
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    old_score, new_score = old.get("score"), new.get("score")
    delta = (new_score - old_score) if isinstance(old_score, int) \
        and isinstance(new_score, int) else None

    old_items = {i["key"]: i for i in old.get("items", []) if isinstance(i, dict)}
    changes = []
    for item in new.get("items", []):
        if not isinstance(item, dict):
            continue
        before = old_items.get(item["key"], {})
        if item.get("measured") and before.get("measured"):
            diff = item["earned"] - before["earned"]
            status = "تحسّن" if diff > 0 else "تراجع" if diff < 0 else "ثابت"
        elif item.get("measured"):
            diff, status = None, "قِيس حديثاً"
        elif before.get("measured"):
            diff, status = None, "لم يعد مقاساً"
        else:
            diff, status = None, "بيانات 0 في الفحصين"
        changes.append({"key": item["key"], "name": item.get("name"),
                        "old_earned": before.get("earned"),
                        "new_earned": item.get("earned"),
                        "max": item.get("max"), "diff": diff, "status": status})

    lines = ["📈 مقارنة الفحصين (49)"]
    if delta is None:
        lines.append(f"درجة سابقة مسجلة: "
                     f"{old_score if isinstance(old_score, int) else 0}"
                     f"/100 · درجة حالية مسجلة: "
                     f"{new_score if isinstance(new_score, int) else 0}"
                     f"/100 · فرق محسوب: 0 (درجتان مكتملتان "
                     f"للمقارنة: {int(isinstance(old_score, int)) + int(isinstance(new_score, int))} من 2 — لا فرق يُختلق)")
    else:
        arrow = "⬆️" if delta > 0 else "⬇️" if delta < 0 else "➡️"
        lines.append(f"{arrow} الدرجة: {old_score} ← {new_score} "
                     f"({delta:+d})" if delta else
                     f"➡️ الدرجة ثابتة: {new_score}/100")
        lines.append(f"تغطية القياس: {int(old.get('coverage', 0) * 100)}% ← "
                     f"{int(new.get('coverage', 0) * 100)}%")
        if old.get("coverage") != new.get("coverage"):
            lines.append("⚠️ التغطية تغيّرت — جزء من الفرق قد يكون قياساً أوسع لا تحسّناً فعلياً.")
    for change in changes:
        if change["status"] in ("تحسّن", "تراجع"):
            lines.append(f"• {change['name']}: {change['old_earned']} ← "
                         f"{change['new_earned']} ({change['diff']:+d}) {change['status']}")
        elif change["status"] in ("قِيس حديثاً", "لم يعد مقاساً"):
            lines.append(f"• {change['name']}: {change['status']}")
    lines.append(f"بنود مقارنة: {len(changes)} · تغيّرت: "
                 f"{sum(1 for c in changes if c['diff'])}")
    lines.append(_source(
        f"فحصان مُدخلان بدرجتيهما وبنودهما ({len(changes)} "
        f"بندًا)؛ الفرق حسابي من القيمتين المسجلتين"))
    return {"old_score": old_score, "new_score": new_score, "delta": delta,
            "changes": changes, "card": "\n".join(lines)}


# --------------------------------------------------------------------------
# 50 — لوحة حسابي
# --------------------------------------------------------------------------

def dashboard_card(account, latest, alerts):
    """بطاقة لوحة: حساب، آخر درجة وتغطيتها، تنبيهات مفتوحة، خطوة تالية واحدة."""
    account = account if isinstance(account, dict) else {}
    latest = latest if isinstance(latest, dict) else None
    alert_list = []
    for alert in alerts or []:
        if isinstance(alert, dict):
            alert_list.append(str(alert.get("text") or alert.get("title") or "تنبيه"))
        elif alert:
            alert_list.append(str(alert))

    username = account.get("username") or "حسابي"
    platform = account.get("platform")
    lines = [f"🏰 لوحة حسابي (50) — @{str(username).lstrip('@')}"
             + (f" ({platform})" if platform else "")]
    if latest and latest.get("score") is not None:
        lines.append(f"درجة الحصن: {latest['score']}/100 — {latest.get('grade') or ''}"
                     f" (تغطية {int(latest.get('coverage', 0) * 100)}%)")
        checked = _parse_ts(latest.get("checked_ts") or account.get("last_check_ts"))
        if checked:
            lines.append(f"آخر فحص: {checked.date().isoformat()}")
        fix_plan = latest.get("fix_plan") or []
        if fix_plan:
            lines.append(f"🎯 خطوتك التالية: {fix_plan[0]['fix']}")
        elif latest.get("unmeasured"):
            names = "، ".join(u["name"] for u in latest["unmeasured"][:3])
            lines.append(f"🎯 بنود ببيانات 0: "
                         f"{len(latest['unmeasured'])} "
                         f"({names}) — درجتك الحالية من "
                         f"التغطية المعلنة أعلاه.")
        else:
            lines.append("🎯 لا إصلاحات مفتوحة — أعد الفحص دورياً.")
    else:
        lines.append(f"لا فحص بعد — درجات حصن مسجلة: 0 · "
                     f"درجة حالية "
                     f"محسوبة: 0/100 · تغطية: 0% · تنبيهات "
                     f"مفتوحة: {len(alert_list)}")
    if alert_list:
        lines.append(f"🔔 تنبيهات مفتوحة ({len(alert_list)}):")
        lines += [f"• {a}" for a in alert_list[:5]]
        if len(alert_list) > 5:
            lines.append(f"… و{len(alert_list) - 5} تنبيهاً آخر.")
    else:
        lines.append("🔔 تنبيهات مفتوحة: 0.")
    lines.append(_source(
        f"حساب مسجل @{str(username).lstrip('@')} · آخر درجة "
        f"مسجلة {latest.get('score') if latest else 0}/100 · "
        f"تنبيهات {len(alert_list)}"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# كتالوج الأدوات الخمسين — مرجع وحيد
# --------------------------------------------------------------------------

_CATALOG_ROWS = [
    # (رقم، اسم، مجموعة، مصدر) — الخمسون كما عُرضت على المالك
    (1, "الخط الزمني الكامل للحساب", "🗂️ أرشيف ميتا", "أرشيف"),
    (2, "كاشف تسجيلات الدخول الشاذة", "🗂️ أرشيف ميتا", "أرشيف"),
    (3, "بصمة الأجهزة وآخر ظهور", "🗂️ أرشيف ميتا", "أرشيف"),
    (4, "جرد الجلسات النشطة والقديمة", "🗂️ أرشيف ميتا", "أرشيف"),
    (5, "التطبيقات والمواقع المرتبطة", "🗂️ أرشيف ميتا", "أرشيف"),
    (6, "المعلنون الذين رفعوا بياناتك", "🗂️ أرشيف ميتا", "أرشيف"),
    (7, "اهتماماتك الإعلانية عند ميتا", "🗂️ أرشيف ميتا", "أرشيف"),
    (8, "من لا يردّ المتابعة والعكس", "🗂️ أرشيف ميتا", "أرشيف"),
    (9, "طلبات معلّقة وقائمة المحظورين", "🗂️ أرشيف ميتا", "أرشيف"),
    (10, "صفحات ومجموعات أنت أدمن فيها", "🗂️ أرشيف ميتا", "أرشيف"),
    (11, "أماكن تسجيل الوصول والمواقع", "🕵️ الخصوصية والموقع", "أرشيف"),
    (12, "كاشف GPS في صورك + نسخة نظيفة", "🕵️ الخصوصية والموقع", "ملف"),
    (13, "بحث في تعليقاتك القديمة", "🕵️ الخصوصية والموقع", "أرشيف"),
    (14, "سمعة النطاقات التي شاركتها", "🕵️ الخصوصية والموقع", "أرشيف/عام"),
    (15, "إحصاء المحادثات (أعداد فقط)", "🕵️ الخصوصية والموقع", "أرشيف"),
    (16, "تحليل سجل البحث", "🕵️ الخصوصية والموقع", "أرشيف"),
    (17, "منشورات موسومة بأشخاص/أماكن", "🕵️ الخصوصية والموقع", "أرشيف"),
    (18, "صور وُسمت فيها", "🕵️ الخصوصية والموقع", "أرشيف"),
    (19, "فهرس القصص والهايلايت", "🕵️ الخصوصية والموقع", "أرشيف"),
    (20, "بريدك وأرقامك التاريخية", "🕵️ الخصوصية والموقع", "أرشيف (مقنّع)"),
    (21, "محلّل البايو الرقمي", "🌐 الحساب العام والبايو", "نص"),
    (22, "مولّد بايو عربي/إنجليزي", "🌐 الحساب العام والبايو", "نص"),
    (23, "خريطة حجز اسم علامتك", "🌐 الحساب العام والبايو", "عام"),
    (24, "مدقّق صورة البروفايل", "🌐 الحساب العام والبايو", "ملف"),
    (25, "حزمة مقاسات الصورة", "🌐 الحساب العام والبايو", "ملف"),
    (26, "سلسلة تحويل روابط البايو", "🌐 الحساب العام والبايو", "عام"),
    (27, "كاشف جهات مكشوفة في نصك", "🌐 الحساب العام والبايو", "نص"),
    (28, "منشنات وهاشتاغات منشوراتك", "🌐 الحساب العام والبايو", "أرشيف/نص"),
    (29, "فهرس منشوراتك العامة", "🌐 الحساب العام والبايو", "أرشيف/نص"),
    (30, "رادار تغيير الاسم/الصورة/البايو", "🌐 الحساب العام والبايو", "عام"),
    (31, "خريطة حرارة النشر", "🎬 المحتوى وصنّاعه", "أرشيف"),
    (32, "هاشتاغاتك الأقوى تاريخيًا", "🎬 المحتوى وصنّاعه", "أرشيف"),
    (33, "كاشف الهاشتاغات المحظورة/المكررة", "🎬 المحتوى وصنّاعه", "نص"),
    (34, "مولّد هاشتاغات من كابشن", "🎬 المحتوى وصنّاعه", "نص"),
    (35, "محلّل لقطة Insights", "🎬 المحتوى وصنّاعه", "لقطة"),
    (36, "تقويم محتوى 30 يومًا", "🎬 المحتوى وصنّاعه", "أرشيف"),
    (37, "مدقّق مواصفات فيديو قبل النشر", "🎬 المحتوى وصنّاعه", "ملف"),
    (38, "مدقّق صورة قبل النشر", "🎬 المحتوى وصنّاعه", "ملف"),
    (39, "صيّاد أفضل غلاف (9 لقطات)", "🎬 المحتوى وصنّاعه", "ملف"),
    (40, "تفريغ صوت الفيديو نصًا", "🎬 المحتوى وصنّاعه", "ملف"),
    (41, "درجة حصانة الحساب /100", "🛡️ الحماية والتقارير", "محسوب بقواعد معلنة"),
    (42, "مدقّق إعدادات الخصوصية (لقطة)", "🛡️ الحماية والتقارير", "لقطة"),
    (43, "محلّل إشعار تسجيل دخول (لقطة)", "🛡️ الحماية والتقارير", "لقطة"),
    (44, "جرد وسائل الاسترداد", "🛡️ الحماية والتقارير", "أرشيف (مقنّع)"),
    (45, "رادار تسريب بريد الحساب", "🛡️ الحماية والتقارير", "XposedOrNot"),
    (46, "خطة إلغاء الجلسات والتطبيقات", "🛡️ الحماية والتقارير", "أرشيف"),
    (47, "نسخة احتياطية لمحتواك", "🛡️ الحماية والتقارير", "أرشيف"),
    (48, "تقرير PDF الشامل", "🛡️ الحماية والتقارير", "محسوب"),
    (49, "مقارنة قبل/بعد الإصلاح", "🛡️ الحماية والتقارير", "محسوب"),
    (50, "لوحة «حسابي»", "🛡️ الحماية والتقارير", "محسوب"),
]


def tools_catalog():
    """الخمسون: رقم/اسم/مجموعة/مصدر — نسخ جديدة كل مرة حتى لا تُعدَّل الأصلية."""
    return [{"number": n, "name": name, "group": group, "source": source}
            for n, name, group, source in _CATALOG_ROWS]
