#!/usr/bin/env python3
"""
🏰 قلعة هاريس الرقمية — محلل أرشيف ميتا (إنستغرام/فيسبوك «تنزيل معلوماتك»).

يخدم الأدوات 1-11 و13-20 من قسم «قلعة هاريس الرقمية»
(الأداة 12 EXIF عند وحدة أخرى). مدخل: ZIP الأرشيف كما نزّله المستخدم،
أو ملف JSON واحد من داخله. البحث بالمحتوى/المفاتيح وأسماء الملفات
الجزئية معا، لا بمسار واحد هش، لأن ميتا تغيّر الصيغ باستمرار.

API (يستدعيها bot.py):
    class ArchiveError(Exception)          # خطأ عربي جاهز للعرض
    def load_archive(data: bytes, filename: str = "") -> dict
        # يرجع facts dict (انظر المفاتيح أدناه). لا يكتب على القرص أبدا.
    def tool_card(facts: dict, tool_no: int, query: str = "") -> str
        # بطاقة عربية للأدوات 1-11, 13-20. عند غياب البيانات تعلن ذلك
        # صراحة مع إرشاد أي قسم يختار عند التصدير. لا اختلاق.
    def archive_username(facts: dict) -> str | None
    def summary_counts(facts: dict) -> dict

مفاتيح facts (إنجليزية، قابلة لإعادة الاستخدام من وحدات أخرى):
    platform ("instagram"|"facebook"|"meta"), username, display_name,
    created_ts (epoch|None), profile_changes[] {ts, field, old, new},
    logins[] {ts, ip_masked, device, location, country},
    devices[] {name, last_seen_ts, id_masked},
    sessions[] {ts, device, location, ip_masked, current},
    apps[] {name, added_ts}, advertisers[] str, ad_interests[] str,
    followers[] str, following[] str, pending_requests[] str,
    blocked[] str, pages_groups_admin[] {name, kind, role},
    checkins[] {ts, place},
    comments[] {ts, text, owner}   # داخليا فقط لبحث الأداة 13،
                                   # يعيش في ذاكرة الجلسة فقط ولا يُخزَّن
    shared_domains Counter,        # نطاقات شاركها (منشورات/تعليقات/رسائل)
    message_stats {conversations, messages, domains Counter,
                   first_ts, last_ts, sent_by_me},
    searches[] {ts, query},        # ذاكرة الجلسة فقط، لا تُخزَّن
    tagged_posts[] {ts, title, by}, tagged_photos[] {ts, title, by},
    stories[] {ts, title}, highlights[] {ts, title},
    contacts_history[] {kind, masked},
    posts[] {ts, caption, hashtags, mentions, location},
    recovery {emails_masked[], phones_masked[]},
    warnings[] str, files_seen int, json_files_parsed int

قواعد ثابتة:
- stdlib فقط، لا شبكة، لا استخراج على القرص (قراءة من BytesIO).
- أمان ZIP: رفض zip-slip (مسارات مطلقة/..)، حدود عدد ملفات وحجم
  مفكوك إجمالي ولكل JSON ونسبة ضغط مشبوهة — ثوابت قابلة للضبط أدناه.
- إصلاح mojibake ميتا الشهير (UTF-8 مخزن كـ latin-1) عند الاستخراج.
- البريد/الهاتف مقنّع دائما في facts وفي البطاقات؛ لا محتوى رسائل
  (أعداد ونطاقات روابط فقط)؛ لا كلمات مرور إطلاقا.
"""
import io
import json
import re
import zipfile
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

# ── حدود قابلة للضبط ──────────────────────────────────────────────
MAX_FILES = 2000                      # أقصى عدد ملفات داخل ZIP
MAX_TOTAL_UNCOMPRESSED = 200 * 1024 * 1024   # 200MB مفكوكة إجمالا
MAX_JSON_FILE = 20 * 1024 * 1024      # 20MB لكل ملف JSON واحد
MAX_COMPRESSION_RATIO = 100           # نسبة ضغط مشبوهة (قنبلة)
RATIO_MIN_SIZE = 1024 * 1024          # لا نفحص النسبة لملفات أصغر من 1MB
MAX_WALK_DEPTH = 40                   # عمق تجوال JSON
DISPLAY_LIMIT = 30                    # حد عرض القوائم في البطاقات

TOOLS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20)


class ArchiveError(Exception):
    """خطأ أرشيف برسالة عربية جاهزة للعرض على المستخدم."""


# ── ترميز ميتا وتقنيع ─────────────────────────────────────────────

def fix_mojibake(s):
    """إصلاح نص UTF-8 خزّنته ميتا كأحرف latin-1 (مثل \\u00d8\\u00a7...)."""
    if not isinstance(s, str) or not s:
        return s
    out = s
    for _ in range(2):  # أحيانا الترميز مزدوج
        if any(ord(c) > 255 for c in out):
            break
        try:
            fixed = out.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            break
        if fixed == out or not any(ord(c) > 127 for c in fixed):
            break
        out = fixed
    return out


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


def mask_email(email):
    email = fix_mojibake(str(email or "")).strip()
    if "@" not in email:
        return "***"
    local, _, domain = email.partition("@")
    head = local[:2] if len(local) > 2 else local[:1]
    return f"{head}***@{domain}"


def mask_phone(phone):
    digits = re.sub(r"\D", "", str(phone or ""))
    if len(digits) < 5:
        return "***"
    return f"+{digits[:3]}***{digits[-2:]}" if len(digits) > 7 else f"***{digits[-2:]}"


def mask_ip(ip):
    parts = str(ip or "").strip().split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.***.***.{parts[3]}"
    return "***" if ip else ""


def scrub_text(text):
    """شبكة أمان أخيرة: تقنيع أي بريد/هاتف/IP كامل يظهر في نص معروض."""
    if not text:
        return text or ""
    text = _EMAIL_RE.sub(lambda m: mask_email(m.group(0)), str(text))
    text = _IP_RE.sub(lambda m: mask_ip(m.group(0)), text)

    def _phone(m):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        # تواريخ وأرقام قصيرة ليست هواتف
        if len(digits) < 9 or re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw.strip()):
            return raw
        return mask_phone(raw)
    return _PHONE_RE.sub(_phone, text)


def _clean(v, limit=500):
    """نص نظيف: إصلاح ترميز + تقنيع + قصّ."""
    if v is None:
        return ""
    return scrub_text(fix_mojibake(str(v)).strip())[:limit]


# ── وقت ───────────────────────────────────────────────────────────

def _ts(v):
    """تطبيع طابع زمني: epoch ثوانٍ/مللي ثانية أو نص تاريخ -> epoch|None."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        n = float(v)
        if n > 1e12:
            n /= 1000.0
        return int(n) if 0 < n < 4102444800 else None  # قبل 2100
    s = str(v).strip()
    if s.isdigit():
        return _ts(int(s))
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
                "%d %B %Y", "%B %d, %Y", "%d/%m/%Y"):
        try:
            return int(datetime.strptime(s[:len(fmt) + 6].strip(), fmt)
                       .replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    return None


def _fmt_ts(ts):
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _fmt_date(ts):
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


# ── سجلات عامة من أشكال ميتا ──────────────────────────────────────
# سجل = dict: label_lower -> {"value":..., "timestamp":..., "href":...}
# زائد مفاتيح خاصة: _title, _ts, _href

def _records(obj, depth=0):
    """استخراج سجلات من string_map_data / label_values أينما وُجدت."""
    if depth > MAX_WALK_DEPTH:
        return
    if isinstance(obj, dict):
        smd = obj.get("string_map_data")
        if isinstance(smd, dict) and smd:
            rec = {}
            for label, cell in smd.items():
                if isinstance(cell, dict):
                    rec[str(label).lower()] = {
                        "value": fix_mojibake(str(cell.get("value", "") or "")),
                        "timestamp": _ts(cell.get("timestamp")),
                        "href": str(cell.get("href", "") or "")}
                else:
                    rec[str(label).lower()] = {
                        "value": fix_mojibake(str(cell or "")),
                        "timestamp": None, "href": ""}
            rec["_title"] = fix_mojibake(str(obj.get("title", "") or ""))
            rec["_ts"] = _ts(obj.get("timestamp") or obj.get("creation_timestamp"))
            yield rec
        lv = obj.get("label_values")
        if isinstance(lv, list) and lv:
            rec = {}
            for cell in lv:
                if isinstance(cell, dict) and cell.get("label") is not None:
                    rec[str(cell["label"]).lower()] = {
                        "value": fix_mojibake(str(cell.get("value", "") or "")),
                        "timestamp": _ts(cell.get("timestamp")),
                        "href": str(cell.get("href", "") or "")}
            if rec:
                rec["_title"] = fix_mojibake(str(obj.get("title", "") or ""))
                rec["_ts"] = _ts(obj.get("timestamp") or obj.get("creation_timestamp"))
                yield rec
        for v in obj.values():
            yield from _records(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from _records(item, depth + 1)


def _get(rec, *keywords):
    """أول قيمة يطابق عنوانها كلمة مفتاحية: مطابقة تامة أولا ثم جزئية
    (حتى لا يبتلع «username» بحثَ «name»)."""
    for kw in keywords:
        cell = rec.get(kw)
        if cell and cell.get("value"):
            return cell["value"]
    for kw in keywords:
        for label, cell in rec.items():
            if label.startswith("_"):
                continue
            if kw in label and cell.get("value"):
                return cell["value"]
    return ""


def _get_ts(rec, *keywords):
    for kw in keywords:
        for label, cell in rec.items():
            if label.startswith("_"):
                continue
            if kw in label and cell.get("timestamp"):
                return cell["timestamp"]
    return rec.get("_ts")


def _walk_dicts(obj, depth=0):
    if depth > MAX_WALK_DEPTH:
        return
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_dicts(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_dicts(item, depth + 1)


def _username_from_href(href):
    m = re.search(r"(?:instagram\.com|facebook\.com)/([A-Za-z0-9._]+)",
                  str(href or ""))
    if m and m.group(1).lower() not in ("p", "reel", "stories", "profile.php"):
        return m.group(1)
    return ""


def _usernames(obj):
    """أسماء مستخدمين من string_list_data / title / href أينما وُجدت."""
    out, seen = [], set()

    def add(name):
        name = fix_mojibake(str(name or "")).strip().lstrip("@")
        if (name and " " not in name and len(name) <= 60
                and name.lower() not in seen
                and not _EMAIL_RE.fullmatch(name)):
            seen.add(name.lower())
            out.append(name)

    for d in _walk_dicts(obj):
        sld = d.get("string_list_data")
        if isinstance(sld, list):
            for cell in sld:
                if isinstance(cell, dict):
                    add(cell.get("value") or _username_from_href(cell.get("href")))
        # شكل فيسبوك: {"name": "..."} داخل قوائم أصدقاء/محظورين
    if not out:
        for d in _walk_dicts(obj):
            if isinstance(d.get("name"), str) and _ts(d.get("timestamp")):
                add(d["name"].replace(" ", "."))
    return out


def _domains_in(text):
    out = []
    for url in _URL_RE.findall(str(text or "")):
        host = (urlparse(url).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if host and "." in host:
            out.append(host)
    return out


def _dedupe_strs(items):
    out, seen = [], set()
    for it in items:
        key = str(it).strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(str(it).strip())
    return out


# ── facts ─────────────────────────────────────────────────────────

def _empty_facts():
    return {
        "platform": "meta", "username": None, "display_name": "",
        "created_ts": None, "profile_changes": [], "logins": [],
        "devices": [], "sessions": [], "apps": [], "advertisers": [],
        "ad_interests": [], "followers": [], "following": [],
        "pending_requests": [], "blocked": [], "pages_groups_admin": [],
        "checkins": [], "comments": [], "shared_domains": Counter(),
        "message_stats": {"conversations": 0, "messages": 0,
                          "domains": Counter(), "first_ts": None,
                          "last_ts": None, "sent_by_me": 0},
        "searches": [], "tagged_posts": [], "tagged_photos": [],
        "stories": [], "highlights": [], "contacts_history": [],
        "posts": [], "recovery": {"emails_masked": [], "phones_masked": []},
        "warnings": [], "files_seen": 0, "json_files_parsed": 0,
    }


def _add_recovery(facts, value):
    v = fix_mojibake(str(value or "")).strip()
    for email in _EMAIL_RE.findall(v):
        masked = mask_email(email)
        if masked not in facts["recovery"]["emails_masked"]:
            facts["recovery"]["emails_masked"].append(masked)
    digits = re.sub(r"\D", "", v)
    if ("@" not in v and len(digits) >= 9
            and re.fullmatch(r"\+?[\d\s\-()]+", v)):
        masked = mask_phone(v)
        if masked not in facts["recovery"]["phones_masked"]:
            facts["recovery"]["phones_masked"].append(masked)


def _country_of(location):
    loc = str(location or "").strip()
    if not loc:
        return ""
    return loc.rsplit(",", 1)[-1].strip() if "," in loc else loc


# ── معالجات الأقسام (متسامحة مع تغير الصيغ) ───────────────────────

def _h_profile(facts, obj):
    for rec in _records(obj):
        if not facts["username"]:
            u = _get(rec, "username", "user name", "اسم المستخدم")
            if u and " " not in u.strip():
                facts["username"] = u.strip().lstrip("@")
        if not facts["display_name"]:
            facts["display_name"] = _clean(
                _get(rec, "full name", "name", "الاسم"), 80)
        if not facts["created_ts"]:
            facts["created_ts"] = _get_ts(
                rec, "creation", "created", "registration", "joined",
                "date joined", "إنشاء", "انضمام")
        for label, cell in rec.items():
            if label.startswith("_") or "password" in label:
                continue
            if any(k in label for k in ("email", "phone", "بريد", "هاتف")):
                _add_recovery(facts, cell["value"])
    # شكل فيسبوك profile_v2
    for d in _walk_dicts(obj):
        if not facts["created_ts"]:
            facts["created_ts"] = _ts(d.get("registration_timestamp")
                                      or d.get("creation_timestamp"))
        if not facts["username"] and isinstance(d.get("username"), str):
            facts["username"] = d["username"].strip().lstrip("@") or None
        name = d.get("name")
        if not facts["display_name"] and isinstance(name, dict):
            facts["display_name"] = _clean(name.get("full_name"), 80)
        emails = d.get("emails")
        if isinstance(emails, dict):
            for e in emails.get("emails", []) or []:
                _add_recovery(facts, e)
        for key in ("email", "phone_number", "phone"):
            if isinstance(d.get(key), str):
                _add_recovery(facts, d[key])


def _h_profile_changes(facts, obj):
    for rec in _records(obj):
        field = _clean(_get(rec, "changed", "field", "type", "تغيير")
                       or rec.get("_title"), 80)
        new = _clean(_get(rec, "new value", "new", "value", "الجديد"), 120)
        old = _clean(_get(rec, "old value", "previous", "old", "القديم"), 120)
        ts = _get_ts(rec, "change", "date", "time", "تاريخ")
        if field or new or old:
            # تغيير بريد/هاتف: قيم مقنعة فقط وتدخل سجل الاسترداد
            for v in (old, new):
                _add_recovery(facts, v)
            facts["profile_changes"].append(
                {"ts": ts, "field": field or "تغيير ملف",
                 "old": old, "new": new})


def _login_like(rec):
    ip = _get(rec, "ip address", "ip", "عنوان ip")
    device = _clean(_get(rec, "device", "browser", "user agent",
                         "الجهاز", "المتصفح"), 120)
    location = _clean(_get(rec, "location", "city", "country",
                           "الموقع", "المدينة", "الدولة"), 120)
    ts = _get_ts(rec, "time", "date", "login", "الوقت", "التاريخ")
    return ip, device, location, ts


def _h_logins(facts, obj):
    seen = {(l["ts"], l["ip_masked"], l["device"]) for l in facts["logins"]}
    for rec in _records(obj):
        ip, device, location, ts = _login_like(rec)
        if not (ip or device or location):
            continue
        item = {"ts": ts, "ip_masked": mask_ip(ip) if ip else "",
                "device": device, "location": location,
                "country": _country_of(location)}
        key = (item["ts"], item["ip_masked"], item["device"])
        if key not in seen:
            seen.add(key)
            facts["logins"].append(item)


def _h_devices(facts, obj):
    for rec in _records(obj):
        name = _clean(_get(rec, "device model", "device name", "device",
                           "model", "الجهاز") or rec.get("_title"), 120)
        if not name:
            continue
        dev_id = _get(rec, "device id", "id")
        facts["devices"].append({
            "name": name,
            "last_seen_ts": _get_ts(rec, "last login", "last seen",
                                    "last active", "time", "date"),
            "id_masked": ("***" + dev_id[-4:]) if len(dev_id) > 4 else ""})


def _h_sessions(facts, obj):
    for rec in _records(obj):
        ip, device, location, ts = _login_like(rec)
        if not (ip or device or location):
            continue
        current = _get(rec, "current", "active", "الحالية").lower()
        facts["sessions"].append({
            "ts": ts, "device": device, "location": location,
            "ip_masked": mask_ip(ip) if ip else "",
            "current": current in ("true", "yes", "نعم", "1")})


def _h_apps(facts, obj):
    for rec in _records(obj):
        name = _clean(_get(rec, "app name", "application", "app", "name",
                           "التطبيق") or rec.get("_title"), 120)
        if name:
            facts["apps"].append({
                "name": name,
                "added_ts": _get_ts(rec, "added", "connected", "date",
                                    "time", "إضافة")})
    if not facts["apps"]:  # قائمة نصوص بسيطة
        for d in _walk_dicts(obj):
            for v in d.values():
                if isinstance(v, list) and v and all(
                        isinstance(x, str) for x in v):
                    facts["apps"] += [{"name": _clean(x, 120), "added_ts": None}
                                       for x in v]


def _h_advertisers(facts, obj):
    names = []
    for rec in _records(obj):
        name = _clean(_get(rec, "advertiser name", "advertiser",
                           "company", "name", "المعلن")
                      or rec.get("_title"), 120)
        if name:
            names.append(name)
    if not names:
        for d in _walk_dicts(obj):
            for v in d.values():
                if isinstance(v, list):
                    names += [_clean(x, 120) for x in v if isinstance(x, str)]
    facts["advertisers"] = _dedupe_strs(facts["advertisers"] + names)


def _h_ad_interests(facts, obj):
    items = []
    for rec in _records(obj):
        v = _clean(_get(rec, "interest", "topic", "category", "name",
                        "اهتمام") or rec.get("_title"), 120)
        if v:
            items.append(v)
    for d in _walk_dicts(obj):
        for key, v in d.items():
            if isinstance(v, list) and any(
                    k in key.lower() for k in ("topic", "interest", "categor")):
                items += [_clean(x, 120) for x in v if isinstance(x, str)]
    facts["ad_interests"] = _dedupe_strs(facts["ad_interests"] + items)


def _h_pages_groups(facts, obj, path):
    kind = "مجموعة" if "group" in path else "صفحة"
    for rec in _records(obj):
        name = _clean(_get(rec, "page name", "group name", "name",
                           "الاسم") or rec.get("_title"), 120)
        if name:
            facts["pages_groups_admin"].append({
                "name": name, "kind": kind,
                "role": _clean(_get(rec, "role", "admin", "الدور"), 60)})


def _h_checkins(facts, obj):
    for rec in _records(obj):
        place = _clean(_get(rec, "place", "location", "name", "المكان")
                       or rec.get("_title"), 160)
        if place:
            facts["checkins"].append(
                {"ts": _get_ts(rec, "time", "date", "timestamp"), "place": place})
    if not facts["checkins"]:  # شكل فيسبوك checkins_v2
        for d in _walk_dicts(obj):
            place = d.get("place")
            if isinstance(place, dict) and place.get("name"):
                facts["checkins"].append(
                    {"ts": _ts(d.get("timestamp")),
                     "place": _clean(place["name"], 160)})


def _h_comments(facts, obj):
    for rec in _records(obj):
        text = _clean(_get(rec, "comment", "text", "التعليق"), 1000)
        if text:
            facts["comments"].append({
                "ts": _get_ts(rec, "comment", "time", "date"),
                "text": text,
                "owner": _clean(_get(rec, "media owner", "owner"), 80)})
            for dom in _domains_in(text):
                facts["shared_domains"][dom] += 1
    if not facts["comments"]:  # شكل فيسبوك comments_v2
        for d in _walk_dicts(obj):
            data = d.get("data")
            if isinstance(data, list):
                for cell in data:
                    comment = cell.get("comment") if isinstance(cell, dict) else None
                    if isinstance(comment, dict) and comment.get("comment"):
                        text = _clean(comment["comment"], 1000)
                        facts["comments"].append(
                            {"ts": _ts(d.get("timestamp")), "text": text,
                             "owner": ""})
                        for dom in _domains_in(text):
                            facts["shared_domains"][dom] += 1


def _h_searches(facts, obj):
    for rec in _records(obj):
        q = _clean(_get(rec, "search", "query", "keyword", "بحث")
                   or rec.get("_title"), 200)
        if q:
            facts["searches"].append(
                {"ts": _get_ts(rec, "search", "time", "date"), "query": q})


def _media_items(obj):
    """عناصر وسائط/منشورات: dicts فيها creation_timestamp أو uri+title."""
    out = []
    for d in _walk_dicts(obj):
        ts = _ts(d.get("creation_timestamp") or d.get("timestamp"))
        title = d.get("title")
        if ts and (title or d.get("uri")):
            out.append((ts, fix_mojibake(title or ""), d))
    return out


def _h_posts(facts, obj):
    seen = {(p["ts"], p["caption"][:60]) for p in facts["posts"]}
    for ts, caption, d in _media_items(obj):
        caption = _clean(caption, 1000)
        key = (ts, caption[:60])
        if key in seen:
            continue
        seen.add(key)
        location = ""
        for rec in _records(d):
            location = _clean(_get(rec, "location", "place", "الموقع"), 120)
            if location:
                break
        facts["posts"].append({
            "ts": ts, "caption": caption,
            "hashtags": re.findall(r"#(\S+)", caption),
            "mentions": re.findall(r"@([A-Za-z0-9._]+)", caption),
            "location": location})
        for dom in _domains_in(caption):
            facts["shared_domains"][dom] += 1


def _h_tagged(facts, obj, bucket):
    for ts, title, d in _media_items(obj):
        facts[bucket].append({"ts": ts, "title": _clean(title, 300), "by": ""})
    if not facts[bucket]:
        for rec in _records(obj):
            title = _clean(rec.get("_title") or _get(rec, "name", "title"), 300)
            if title:
                facts[bucket].append(
                    {"ts": rec.get("_ts"), "title": title,
                     "by": _clean(_get(rec, "owner", "by", "from"), 80)})


def _h_stories(facts, obj, bucket):
    for ts, title, d in _media_items(obj):
        facts[bucket].append({"ts": ts, "title": _clean(title, 200)})


def _h_contacts(facts, obj):
    for rec in _records(obj):
        for label, cell in rec.items():
            if label.startswith("_"):
                continue
            v = cell["value"]
            if _EMAIL_RE.search(v):
                item = {"kind": "بريد", "masked": mask_email(
                    _EMAIL_RE.search(v).group(0))}
            elif len(re.sub(r"\D", "", v)) >= 9 and re.fullmatch(
                    r"\+?[\d\s\-()]+", v.strip()):
                item = {"kind": "هاتف", "masked": mask_phone(v)}
            else:
                continue
            if item not in facts["contacts_history"]:
                facts["contacts_history"].append(item)
            _add_recovery(facts, v)


def _h_messages(facts, obj):
    """إحصاء فقط: لا يُحفظ أي محتوى رسالة ولا أسماء مشاركين."""
    if not isinstance(obj, dict):
        return
    messages = obj.get("messages")
    if not isinstance(messages, list):
        return
    st = facts["message_stats"]
    st["conversations"] += 1
    me = {facts["display_name"].lower(), (facts["username"] or "").lower()}
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        st["messages"] += 1
        ts = _ts(msg.get("timestamp_ms") or msg.get("timestamp"))
        if ts:
            st["first_ts"] = ts if st["first_ts"] is None else min(st["first_ts"], ts)
            st["last_ts"] = ts if st["last_ts"] is None else max(st["last_ts"], ts)
        sender = fix_mojibake(str(msg.get("sender_name", "") or "")).lower()
        if sender and sender in me:
            st["sent_by_me"] += 1
        urls = []
        share = msg.get("share")
        if isinstance(share, dict) and share.get("link"):
            urls.append(str(share["link"]))
        if isinstance(msg.get("content"), str):
            urls += _URL_RE.findall(msg["content"])
        for url in urls:
            for dom in _domains_in(url):
                st["domains"][dom] += 1
                facts["shared_domains"][dom] += 1


def _dispatch(facts, path, obj):
    """توجيه بالاسم الجزئي أولا، ثم بمفاتيح المحتوى."""
    p = path.lower().replace("\\", "/")
    base = p.rsplit("/", 1)[-1]

    def has(*subs):
        return any(s in p for s in subs)

    # رسائل: محددة جدا، قبل كل شيء
    if has("messages/inbox", "messages/archived", "message_") or (
            isinstance(obj, dict) and isinstance(obj.get("messages"), list)
            and isinstance(obj.get("participants"), list)):
        _h_messages(facts, obj)
        return
    # العلاقات باسم الملف فقط: مجلد followers_and_following يخدع المسار
    if "pending" in base or "follow_requests" in base:
        facts["pending_requests"] = _dedupe_strs(
            facts["pending_requests"] + _usernames(obj))
    elif "blocked" in base:
        facts["blocked"] = _dedupe_strs(facts["blocked"] + _usernames(obj))
    elif "followers" in base:
        facts["followers"] = _dedupe_strs(facts["followers"] + _usernames(obj))
    elif "following" in base:
        facts["following"] = _dedupe_strs(facts["following"] + _usernames(obj))
    elif has("advertisers_using", "advertisers", "custom_audiences"):
        _h_advertisers(facts, obj)
    elif has("ad_interests", "interest_categories", "inferred"):
        _h_ad_interests(facts, obj)
    elif has("login_activity", "login_information", "logins",
             "account_history", "where_you"):
        # where_you're_logged_in جلسات، وباقيها سجل دخول
        if has("where_you", "active_sessions", "sessions"):
            _h_sessions(facts, obj)
        else:
            _h_logins(facts, obj)
    elif has("active_sessions", "sessions"):
        _h_sessions(facts, obj)
    elif has("devices", "device_information"):
        _h_devices(facts, obj)
    elif has("apps_and_websites", "connected_apps", "installed_apps",
             "applications", "apps"):
        _h_apps(facts, obj)
    elif has("profile_changes", "profile_update", "account_changes",
             "username_changes", "information_changes"):
        _h_profile_changes(facts, obj)
    elif has("personal_information", "profile_information",
             "account_information", "about_you", "profile_user"):
        _h_profile(facts, obj)
    elif has("comments"):
        _h_comments(facts, obj)
    elif has("searches", "search_history", "recent_search"):
        _h_searches(facts, obj)
    elif has("highlights"):
        _h_stories(facts, obj, "highlights")
    elif has("stories"):
        _h_stories(facts, obj, "stories")
    elif has("photos_of_you", "tagged_photos", "photos_you"):
        _h_tagged(facts, obj, "tagged_photos")
    elif has("tagged", "posts_you"):
        _h_tagged(facts, obj, "tagged_posts")
    elif has("checkins", "check_ins", "places", "location_history"):
        _h_checkins(facts, obj)
    elif has("pages_you_admin", "admin_pages", "groups_you_admin",
             "admin_groups", "pages_admin", "groups_admin"):
        _h_pages_groups(facts, obj, p)
    elif has("synced_contacts", "contacts", "contact_info",
             "address_book"):
        _h_contacts(facts, obj)
    elif has("posts", "your_posts", "media.json", "photos_and_videos"):
        _h_posts(facts, obj)
    else:
        _sniff_content(facts, p, obj)


def _sniff_content(facts, path, obj):
    """ملف باسم غير معروف: نتعرف عليه من مفاتيحه العليا."""
    if not isinstance(obj, dict):
        return
    keys = " ".join(obj.keys()).lower()
    routes = [
        ("relationships_followers", lambda: facts.__setitem__(
            "followers", _dedupe_strs(facts["followers"] + _usernames(obj)))),
        ("relationships_following", lambda: facts.__setitem__(
            "following", _dedupe_strs(facts["following"] + _usernames(obj)))),
        ("relationships_blocked", lambda: facts.__setitem__(
            "blocked", _dedupe_strs(facts["blocked"] + _usernames(obj)))),
        ("custom_audiences", lambda: _h_advertisers(facts, obj)),
        ("topics_v2", lambda: _h_ad_interests(facts, obj)),
        ("profile_user", lambda: _h_profile(facts, obj)),
        ("profile_v2", lambda: _h_profile(facts, obj)),
        ("login_history", lambda: _h_logins(facts, obj)),
        ("installed_apps", lambda: _h_apps(facts, obj)),
        ("searches_", lambda: _h_searches(facts, obj)),
        ("ig_stories", lambda: _h_stories(facts, obj, "stories")),
        ("checkins", lambda: _h_checkins(facts, obj)),
    ]
    for marker, fn in routes:
        if marker in keys:
            fn()
            return


def _detect_platform(facts, paths, objs_text):
    joined = " ".join(paths).lower()
    if "instagram" in joined or "ig_" in objs_text:
        facts["platform"] = "instagram"
    elif "facebook" in joined or "profile_v2" in objs_text:
        facts["platform"] = "facebook"


# ── تحميل الأرشيف ─────────────────────────────────────────────────

def _check_zip_entry(info):
    name = info.filename.replace("\\", "/")
    parts = [seg for seg in name.split("/") if seg not in ("", ".")]
    if (name.startswith("/") or re.match(r"^[A-Za-z]:", name)
            or ".." in name.split("/")):
        raise ArchiveError(
            "رُفض الأرشيف: فيه مسار ملف خطير (zip-slip). "
            "نزّل نسخة جديدة من «تنزيل معلوماتك» وأرسلها كما هي.")
    # رابط رمزي داخل ZIP: مرفوض احتياطا رغم أننا لا نستخرج على القرص
    if (info.external_attr >> 16) & 0o170000 == 0o120000:
        raise ArchiveError("رُفض الأرشيف: فيه رابط رمزي داخل ZIP.")
    return "/".join(parts)


def _read_zip(data):
    """يرجع [(path, parsed_json)] + تحذيرات. قراءة من الذاكرة فقط."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except zipfile.BadZipFile:
        raise ArchiveError(
            "هذا الملف ليس ZIP صالحا. أرسل ملف الأرشيف كما نزّلته "
            "من إنستغرام/فيسبوك دون فكّه أو إعادة ضغطه.")
    if len(infos) > MAX_FILES:
        raise ArchiveError(
            f"رُفض الأرشيف: عدد الملفات ({len(infos)}) يتجاوز الحد "
            f"الآمن ({MAX_FILES}).")
    total = sum(i.file_size for i in infos)
    if total > MAX_TOTAL_UNCOMPRESSED:
        raise ArchiveError(
            "رُفض الأرشيف: حجمه المفكوك يتجاوز الحد الآمن "
            f"({MAX_TOTAL_UNCOMPRESSED // (1024 * 1024)}MB). "
            "صدّر أقسام أقل أو فترة أقصر.")
    compressed = sum(i.compress_size for i in infos)
    if (total > RATIO_MIN_SIZE and compressed > 0
            and total / compressed > MAX_COMPRESSION_RATIO):
        raise ArchiveError(
            "رُفض الأرشيف: نسبة ضغط مشبوهة (قنبلة ZIP محتملة).")
    out, warnings, html_seen = [], [], 0
    for info in infos:
        path = _check_zip_entry(info)
        if info.is_dir() or not path:
            continue
        low = path.lower()
        if low.endswith((".html", ".htm")):
            html_seen += 1
            continue
        if not low.endswith(".json"):
            continue
        if info.file_size > MAX_JSON_FILE:
            warnings.append(
                f"تُخطّي ملف JSON ضخم ({path}) فوق حد "
                f"{MAX_JSON_FILE // (1024 * 1024)}MB.")
            continue
        if (info.file_size > RATIO_MIN_SIZE and info.compress_size > 0
                and info.file_size / info.compress_size
                > MAX_COMPRESSION_RATIO):
            raise ArchiveError(
                "رُفض الأرشيف: ملف بنسبة ضغط مشبوهة (قنبلة ZIP محتملة).")
        try:
            with zf.open(info) as fh:
                raw = fh.read(MAX_JSON_FILE + 1)
        except (zipfile.BadZipFile, RuntimeError, OSError):
            warnings.append(f"تعذّرت قراءة {path} وتُخطّي.")
            continue
        if len(raw) > MAX_JSON_FILE:
            warnings.append(f"تُخطّي {path}: أكبر من الحد الآمن.")
            continue
        try:
            out.append((path, json.loads(raw.decode("utf-8", "replace"))))
        except (json.JSONDecodeError, UnicodeDecodeError):
            warnings.append(f"ملف JSON تالف تُخطّي: {path}")
    if html_seen and not out:
        warnings.append(
            "الأرشيف بصيغة HTML، وهذه الأدوات تقرأ JSON. عند التصدير "
            "اختر الصيغة JSON ثم أعد الإرسال.")
    return out, warnings, len(infos)


def load_archive(data, filename=""):
    """تحليل ZIP أرشيف ميتا أو JSON مفرد -> facts dict. بلا قرص/شبكة."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ArchiveError("لم يصل أي ملف. أرسل ZIP الأرشيف أو ملف JSON منه.")
    data = bytes(data)
    facts = _empty_facts()
    name = str(filename or "").lower()
    is_zip = data[:2] == b"PK" or name.endswith(".zip")
    if is_zip:
        entries, warnings, files_seen = _read_zip(data)
        facts["warnings"] += warnings
        facts["files_seen"] = files_seen
    else:
        try:
            obj = json.loads(data.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            raise ArchiveError(
                "هذا الملف ليس ZIP ولا JSON صالحا. أرسل أرشيف "
                "«تنزيل معلوماتك» كما نزّلته، بصيغة JSON.")
        entries = [(filename or "archive.json", obj)]
        facts["files_seen"] = 1
    # ملف الملف الشخصي أولا: اسم المستخدم يفيد إحصاء الرسائل
    entries.sort(key=lambda e: 0 if any(
        k in e[0].lower() for k in ("personal_information",
                                    "profile_information",
                                    "account_information")) else 1)
    keys_text = []
    for path, obj in entries:
        if isinstance(obj, dict):
            keys_text.append(" ".join(obj.keys()).lower())
        try:
            _dispatch(facts, path, obj)
        except Exception:
            facts["warnings"].append(f"تعذّر تحليل قسم {path} وتُخطّي.")
        facts["json_files_parsed"] += 1
    _detect_platform(facts, [p for p, _ in entries], " ".join(keys_text))
    # ترتيب زمني موحّد
    for key in ("logins", "profile_changes", "checkins", "comments",
                "searches", "posts", "stories", "highlights",
                "tagged_posts", "tagged_photos"):
        facts[key].sort(key=lambda x: x.get("ts") or 0)
    facts["devices"].sort(key=lambda x: x.get("last_seen_ts") or 0,
                          reverse=True)
    return facts


def archive_username(facts):
    """اسم مستخدم صاحب الأرشيف أو None."""
    if not isinstance(facts, dict):
        return None
    u = facts.get("username")
    return u.strip().lstrip("@") if isinstance(u, str) and u.strip() else None


def summary_counts(facts):
    """عدّادات سريعة لكل قسم (للقائمة/الملخص)."""
    f = facts or {}
    ms = f.get("message_stats") or {}
    return {
        "platform": f.get("platform", "meta"),
        "username": archive_username(f),
        "profile_changes": len(f.get("profile_changes") or []),
        "logins": len(f.get("logins") or []),
        "devices": len(f.get("devices") or []),
        "sessions": len(f.get("sessions") or []),
        "apps": len(f.get("apps") or []),
        "advertisers": len(f.get("advertisers") or []),
        "ad_interests": len(f.get("ad_interests") or []),
        "followers": len(f.get("followers") or []),
        "following": len(f.get("following") or []),
        "pending_requests": len(f.get("pending_requests") or []),
        "blocked": len(f.get("blocked") or []),
        "pages_groups_admin": len(f.get("pages_groups_admin") or []),
        "checkins": len(f.get("checkins") or []),
        "comments": len(f.get("comments") or []),
        "shared_domains": len(f.get("shared_domains") or []),
        "conversations": ms.get("conversations", 0),
        "messages": ms.get("messages", 0),
        "searches": len(f.get("searches") or []),
        "tagged_posts": len(f.get("tagged_posts") or []),
        "tagged_photos": len(f.get("tagged_photos") or []),
        "stories": len(f.get("stories") or []),
        "highlights": len(f.get("highlights") or []),
        "posts": len(f.get("posts") or []),
        "contacts_history": len(f.get("contacts_history") or []),
    }


# ── بطاقات الأدوات ────────────────────────────────────────────────

_TITLES = {
    1: "🕰️ الخط الزمني للحساب", 2: "🚨 شذوذ تسجيل الدخول",
    3: "📱 الأجهزة وآخر ظهور", 4: "🟢 الجلسات النشطة",
    5: "🔌 التطبيقات المرتبطة", 6: "📣 المعلنون الذين رفعوا بياناتك",
    7: "🎯 اهتماماتك الإعلانية", 8: "👥 فروق المتابِعين والمتابَعين",
    9: "⏳ الطلبات المعلقة والمحظورون", 10: "🛡️ صفحات ومجموعات تديرها",
    11: "📍 الأماكن وتسجيلات الحضور", 13: "💬 بحث في تعليقاتك",
    14: "🔗 النطاقات التي شاركتها", 15: "✉️ إحصاء المحادثات",
    16: "🔎 سجل البحث", 17: "🏷️ منشورات وُسمت فيها",
    18: "🖼️ صور وُسمت فيها", 19: "⭕ فهرس القصص والهايلايت",
    20: "📧 بريد وأرقام تاريخية",
}

# إرشاد التصدير عند غياب القسم (أسماء أقسام «تنزيل معلوماتك»)
_EXPORT_HINT = {
    1: "اختر قسم «المعلومات الشخصية» و«نشاط الحساب» عند التصدير.",
    2: "اختر قسم «الأمان وتسجيل الدخول» (نشاط تسجيل الدخول) عند التصدير.",
    3: "اختر قسم «الأمان وتسجيل الدخول» (معلومات الجهاز) عند التصدير.",
    4: "اختر قسم «الأمان وتسجيل الدخول» (أماكن تسجيل الدخول/الجلسات).",
    5: "اختر قسم «التطبيقات ومواقع الويب» عند التصدير.",
    6: "اختر قسم «المعلومات الإعلانية» (المعلنون) عند التصدير.",
    7: "اختر قسم «المعلومات الإعلانية» (الاهتمامات) عند التصدير.",
    8: "اختر قسم «المتابِعون والمتابَعون» عند التصدير.",
    9: "اختر قسم «المتابِعون والمتابَعون» و«الحسابات المحظورة» عند التصدير.",
    10: "اختر قسم «الصفحات» و«المجموعات» عند التصدير (فيسبوك).",
    11: "اختر قسم «الأماكن»/«تسجيلات الحضور» عند التصدير.",
    13: "اختر قسم «التعليقات» عند التصدير.",
    14: "اختر أقسام «المنشورات» و«الرسائل» و«التعليقات» عند التصدير.",
    15: "اختر قسم «الرسائل» عند التصدير.",
    16: "اختر قسم «عمليات البحث الأخيرة» عند التصدير.",
    17: "اختر قسم «المنشورات التي وُسمت فيها» عند التصدير.",
    18: "اختر قسم «الصور التي وُسمت فيها» عند التصدير.",
    19: "اختر قسم «القصص» و«الهايلايت» عند التصدير.",
    20: "اختر قسم «المعلومات الشخصية» و«جهات الاتصال» عند التصدير.",
}

_EMPTY_WHAT = {
    1: "بيانات إنشاء/تغييرات", 2: "سجل تسجيل دخول", 3: "بيانات أجهزة",
    4: "بيانات جلسات", 5: "تطبيقات مرتبطة", 6: "بيانات معلنين",
    7: "اهتمامات إعلانية", 8: "قوائم متابِعين/متابَعين",
    9: "طلبات معلقة أو محظورين", 10: "صفحات/مجموعات تديرها",
    11: "أماكن أو تسجيلات حضور", 13: "تعليقات",
    14: "روابط شاركتها", 15: "رسائل", 16: "سجل بحث",
    17: "منشورات موسومة", 18: "صور موسومة", 19: "قصص أو هايلايت",
    20: "بريد أو أرقام تاريخية",
}


_TOOL_COUNT_KEYS = {
    1: ("profile_changes", "logins", "posts"),
    2: ("logins",), 3: ("devices", "logins"),
    4: ("sessions",), 5: ("apps",), 6: ("advertisers",),
    7: ("ad_interests",), 8: ("followers", "following"),
    9: ("pending_requests", "blocked"),
    10: ("pages_groups_admin",), 11: ("checkins", "posts"),
    13: ("comments",), 14: ("shared_domains",),
    15: ("conversations", "messages"), 16: ("searches",),
    17: ("tagged_posts",), 18: ("tagged_photos",),
    19: ("stories", "highlights"),
    20: ("contacts_history",),
}
_COUNT_AR = {
    "profile_changes": "تغييرات ملف", "logins": "تسجيلات دخول",
    "posts": "منشورات", "devices": "أجهزة",
    "sessions": "جلسات", "apps": "تطبيقات",
    "advertisers": "معلنون", "ad_interests": "اهتمامات",
    "followers": "متابِعون", "following": "يتابع",
    "pending_requests": "طلبات معلقة", "blocked": "محظورون",
    "pages_groups_admin": "صفحات/مجموعات",
    "checkins": "تسجيلات حضور", "comments": "تعليقات",
    "shared_domains": "نطاقات مشتركة",
    "conversations": "محادثات", "messages": "رسائل",
    "searches": "عمليات بحث", "tagged_posts": "منشورات موسومة",
    "tagged_photos": "صور موسومة", "stories": "قصص",
    "highlights": "هايلايت", "contacts_history": "جهات تاريخية",
}


def _source_line(facts):
    f = facts if isinstance(facts, dict) else {}
    counts = summary_counts(f)
    total = sum(v for k, v in counts.items()
                if isinstance(v, int))
    who = archive_username(f) or "0"
    return (f"المصدر والحد: أرشيف ميتا المُدخل (@{who} · "
            f"{counts.get('platform') or 'meta'}) · ملفات "
            f"مفحوصة {f.get('files_seen') or 0} · ملفات JSON "
            f"مقروءة {f.get('json_files_parsed') or 0} · "
            f"عناصر مقاسة في كل الأقسام {total}")


def _empty_card(tool_no, facts=None):
    f = facts if isinstance(facts, dict) else {}
    counts = summary_counts(f)
    relevant = " · ".join(
        f"{_COUNT_AR.get(k, k)}: {counts.get(k, 0)}"
        for k in _TOOL_COUNT_KEYS.get(tool_no, ()))
    return (f"{_TITLES[tool_no]}\n"
            f"لا توجد بيانات {_EMPTY_WHAT[tool_no]} في هذا "
            f"الأرشيف — أعداد هذا القسم المقاسة: {relevant}\n"
            f"💡 {_EXPORT_HINT[tool_no]} الصيغة JSON.\n"
            f"{_source_line(f)}")


def _list_lines(items, limit=DISPLAY_LIMIT, prefix="• "):
    lines = [f"{prefix}{x}" for x in items[:limit]]
    if len(items) > limit:
        lines.append(f"… و{len(items) - limit} آخرون (المجموع {len(items)}).")
    return lines


def _head(facts, tool_no):
    who = archive_username(facts)
    plat = {"instagram": "إنستغرام", "facebook": "فيسبوك"}.get(
        facts.get("platform"), "ميتا")
    line = f"{_TITLES[tool_no]}"
    if who:
        line += f"\n👤 @{who} — {plat}"
    return line


def _card1(f):
    lines = [_head(f, 1)]
    if f.get("created_ts"):
        lines.append(f"🎂 إنشاء الحساب: {_fmt_date(f['created_ts'])}")
    if f.get("display_name"):
        lines.append(f"الاسم الظاهر: {f['display_name']}")
    changes = f.get("profile_changes") or []
    if changes:
        lines.append(f"\n🔄 تغييرات الملف ({len(changes)}):")
        for c in changes[-DISPLAY_LIMIT:]:
            arrow = ""
            if c.get("old") or c.get("new"):
                arrow = f": {c.get('old') or '—'} ← {c.get('new') or '—'}"
            lines.append(f"• {_fmt_date(c.get('ts'))} — {c.get('field')}{arrow}")
    logins = f.get("logins") or []
    if logins:
        lines.append(f"\n🔑 أول دخول مسجل: {_fmt_ts(logins[0].get('ts'))}")
        lines.append(f"🔑 آخر دخول مسجل: {_fmt_ts(logins[-1].get('ts'))}")
    posts = f.get("posts") or []
    if posts:
        lines.append(f"📝 أقدم منشور في الأرشيف: {_fmt_date(posts[0].get('ts'))}"
                     f" — وعدد المنشورات {len(posts)}")
    if len(lines) == 1:
        return _empty_card(1, f)
    return "\n".join(lines)


def _anomaly_scores(logins):
    """درجة شذوذ معلنة القاعدة: دولة غير معتادة 40، جهاز غير معتاد 30،
    ساعة نادرة/ليلية 20، شبكة IP جديدة 10. السقف 100."""
    n = len(logins)
    countries = Counter(l["country"] for l in logins if l.get("country"))
    devices = Counter(l["device"] for l in logins if l.get("device"))
    hours = Counter(datetime.fromtimestamp(l["ts"], tz=timezone.utc).hour
                    for l in logins if l.get("ts"))
    modal_country = countries.most_common(1)[0] if countries else ("", 0)
    modal_device = devices.most_common(1)[0] if devices else ("", 0)
    seen_nets = set()
    scored = []
    for login in logins:  # مرتب زمنيا: الشبكة «جديدة» عند أول ظهورها
        score, reasons = 0, []
        if (login.get("country") and modal_country[0]
                and login["country"] != modal_country[0]
                and modal_country[1] >= max(2, n // 2)):
            score += 40
            reasons.append(f"دولة غير معتادة ({login['country']})")
        if (login.get("device") and modal_device[0]
                and login["device"] != modal_device[0]
                and modal_device[1] >= max(2, n // 2)):
            score += 30
            reasons.append("جهاز غير معتاد")
        if login.get("ts"):
            hour = datetime.fromtimestamp(login["ts"], tz=timezone.utc).hour
            if 2 <= hour <= 5 or (n >= 10 and hours[hour] / n < 0.05):
                score += 20
                reasons.append(f"ساعة غير معتادة ({hour:02d}:00 UTC)")
        net = (login.get("ip_masked") or "").split(".")[0]
        if net and net != "***":
            if seen_nets and net not in seen_nets:
                score += 10
                reasons.append("شبكة IP جديدة")
            seen_nets.add(net)
        scored.append((min(score, 100), reasons, login))
    return scored


def _card2(f):
    logins = f.get("logins") or []
    if not logins:
        return _empty_card(2, f)
    lines = [_head(f, 2),
             f"فحصت {len(logins)} تسجيل دخول. القاعدة المعلنة: دولة غير "
             "معتادة +40، جهاز غير معتاد +30، ساعة نادرة/ليلية +20، "
             "شبكة IP جديدة +10 (السقف 100)."]
    if len(logins) < 5:
        lines.append("⚠️ السجل قصير، فالخط الأساسي «المعتاد» ضعيف؛ "
                     "عامل الدرجات كإشارة لا حكم.")
    scored = sorted(_anomaly_scores(logins), key=lambda x: -x[0])
    flagged = [s for s in scored if s[0] > 0]
    if not flagged:
        lines.append("✅ لا شذوذ: كل الدخول من الدولة والجهاز والساعات المعتادة.")
        return "\n".join(lines)
    lines.append(f"\n🚩 دخولات تستحق النظر ({len(flagged)}):")
    for score, reasons, login in flagged[:15]:
        level = "عالية" if score >= 60 else "متوسطة" if score >= 30 else "منخفضة"
        where = login.get("location") or login.get("country") or "مكان غير معروف"
        lines.append(
            f"• [{score}/100 {level}] {_fmt_ts(login.get('ts'))} — {where}"
            f" — {login.get('device') or 'جهاز غير معروف'}"
            f" — IP {login.get('ip_masked') or '—'}")
        lines.append(f"  السبب: {'، '.join(reasons)}")
    if len(flagged) > 15:
        lines.append(f"… و{len(flagged) - 15} دخولا آخر بدرجة أقل.")
    lines.append("\nإن لم تعرف دخولا عالي الدرجة: غيّر كلمة المرور وفعّل "
                 "التحقق بخطوتين وأنهِ الجلسات الأخرى فورا.")
    return "\n".join(lines)


def _card3(f):
    devices = f.get("devices") or []
    lines = [_head(f, 3)]
    if devices:
        lines.append(f"أجهزة مسجلة ({len(devices)})، الأحدث ظهورا أولا:")
        for d in devices[:DISPLAY_LIMIT]:
            lines.append(f"• {d['name']} — آخر ظهور: "
                         f"{_fmt_ts(d.get('last_seen_ts'))}"
                         + (f" — معرّف {d['id_masked']}" if d.get("id_masked") else ""))
        return "\n".join(lines)
    # استنتاج صادق من سجل الدخول
    by_device = {}
    for login in f.get("logins") or []:
        if login.get("device"):
            prev = by_device.get(login["device"])
            if not prev or (login.get("ts") or 0) > prev:
                by_device[login["device"]] = login.get("ts")
    if by_device:
        lines.append("لا قسم أجهزة في الأرشيف؛ هذه مستنتجة من سجل الدخول:")
        for name, ts in sorted(by_device.items(),
                               key=lambda kv: kv[1] or 0, reverse=True):
            lines.append(f"• {name} — آخر دخول: {_fmt_ts(ts)}")
        return "\n".join(lines)
    return _empty_card(3, f)


def _card4(f):
    sessions = f.get("sessions") or []
    if not sessions:
        return _empty_card(4, f)
    lines = [_head(f, 4), f"جلسات في الأرشيف ({len(sessions)}):"]
    for s in sessions[:DISPLAY_LIMIT]:
        mark = " 🟢 الحالية" if s.get("current") else ""
        lines.append(f"• {s.get('device') or 'جهاز غير معروف'} — "
                     f"{s.get('location') or 'مكان غير معروف'} — "
                     f"{_fmt_ts(s.get('ts'))} — IP {s.get('ip_masked') or '—'}{mark}")
    lines.append(f"\nجلسات معروضة: {min(len(sessions), DISPLAY_LIMIT)} "
                 f"من {len(sessions)} · الحالية منها: "
                 f"{sum(1 for x in sessions if x.get('current'))}. "
                 "إنهاء الجلسات من إعدادات الأمان الرسمية.")
    return "\n".join(lines)


def _card5(f):
    apps = f.get("apps") or []
    if not apps:
        return _empty_card(5, f)
    now = datetime.now(tz=timezone.utc).timestamp()
    lines = [_head(f, 5), f"تطبيقات مرتبطة ({len(apps)})، الأقدم ربطا أولا:"]
    for app in sorted(apps, key=lambda a: a.get("added_ts") or now):
        age = ""
        if app.get("added_ts"):
            days = max(0, int((now - app["added_ts"]) // 86400))
            age = (f" — منذ {days // 365} سنة" if days >= 365
                   else f" — منذ {days} يوم")
        lines.append(f"• {app['name']} — رُبط {_fmt_date(app.get('added_ts'))}{age}")
    lines.append(f"\nتطبيقات معروضة: {len(apps)} · أقدمها "
                 f"ربطًا في أول القائمة. إلغاء الوصول من "
                 "«التطبيقات ومواقع الويب» الرسمية.")
    return "\n".join(lines)


def _card6(f):
    adv = f.get("advertisers") or []
    if not adv:
        return _empty_card(6, f)
    return "\n".join(
        [_head(f, 6),
         f"معلنون رفعوا بياناتك (بريد/هاتف/نشاط) إلى ميتا ({len(adv)}):"]
        + _list_lines(adv, 50)
        + ["\nوجود اسم هنا يعني أن الشركة تملك بيانات تواصل عنك ورفعتها "
           "لاستهدافك؛ يمكنك إخفاء إعلاناتها من تفضيلات الإعلانات."])


def _card7(f):
    interests = f.get("ad_interests") or []
    if not interests:
        return _empty_card(7, f)
    return "\n".join(
        [_head(f, 7),
         f"اهتمامات استنتجتها ميتا عنك للإعلانات ({len(interests)}):"]
        + _list_lines(interests, 50)
        + ["\nيمكنك حذف ما لا يمثّلك من «تفضيلات الإعلانات» في حسابك."])


def _card8(f):
    followers = f.get("followers") or []
    following = f.get("following") or []
    if not followers and not following:
        return _empty_card(8, f)
    fl = {u.lower(): u for u in followers}
    fg = {u.lower(): u for u in following}
    mutual = sorted(fl[k] for k in fl.keys() & fg.keys())
    not_back = sorted(fg[k] for k in fg.keys() - fl.keys())
    fans = sorted(fl[k] for k in fl.keys() - fg.keys())
    lines = [_head(f, 8),
             f"يتابعونك: {len(followers)} — تتابعهم: {len(following)} "
             f"— متبادل: {len(mutual)}",
             f"\n🚶 تتابعهم ولا يتابعونك ({len(not_back)}):"]
    lines += _list_lines([f"@{u}" for u in not_back]) or ["• لا أحد"]
    lines.append(f"\n⭐ يتابعونك ولا تردّ المتابعة ({len(fans)}):")
    lines += _list_lines([f"@{u}" for u in fans]) or ["• لا أحد"]
    return "\n".join(lines)


def _card9(f):
    pending = f.get("pending_requests") or []
    blocked = f.get("blocked") or []
    if not pending and not blocked:
        return _empty_card(9, f)
    lines = [_head(f, 9), f"⏳ طلبات معلقة ({len(pending)}):"]
    lines += _list_lines([f"@{u}" for u in pending]) or ["• لا شيء"]
    lines.append(f"\n🚫 محظورون ({len(blocked)}):")
    lines += _list_lines([f"@{u}" for u in blocked]) or ["• لا أحد"]
    return "\n".join(lines)


def _card10(f):
    items = f.get("pages_groups_admin") or []
    if not items:
        return _empty_card(10, f)
    lines = [_head(f, 10), f"صفحات/مجموعات تديرها ({len(items)}):"]
    for it in items[:DISPLAY_LIMIT]:
        role = f" — دورك: {it['role']}" if it.get("role") else ""
        lines.append(f"• [{it.get('kind', 'صفحة')}] {it['name']}{role}")
    lines.append("\nراجع الأدمن الآخرين دوريا؛ حساب أدمن مخترق يسرق الصفحة كلها.")
    return "\n".join(lines)


def _card11(f):
    checkins = f.get("checkins") or []
    post_locs = [(p.get("ts"), p["location"]) for p in f.get("posts") or []
                 if p.get("location")]
    if not checkins and not post_locs:
        return _empty_card(11, f)
    lines = [_head(f, 11)]
    if checkins:
        lines.append(f"📍 تسجيلات حضور ({len(checkins)})، الأحدث أولا:")
        for c in reversed(checkins[-DISPLAY_LIMIT:]):
            lines.append(f"• {_fmt_date(c.get('ts'))} — {c['place']}")
    if post_locs:
        lines.append(f"\n🏷️ أماكن موسومة في منشوراتك ({len(post_locs)}):")
        for ts, loc in list(reversed(post_locs))[:DISPLAY_LIMIT]:
            lines.append(f"• {_fmt_date(ts)} — {loc}")
    lines.append("\nأماكن متكررة تكشف بيتك وعملك؛ فكّر قبل وسم المكان لحظيا.")
    return "\n".join(lines)


def _card13(f, query):
    comments = f.get("comments") or []
    if not comments:
        return _empty_card(13, f)
    q = fix_mojibake(str(query or "")).strip()
    if not q:
        return "\n".join([
            _head(f, 13),
            f"في الأرشيف {len(comments)} تعليقا لك "
            f"(من {_fmt_date(comments[0].get('ts'))} إلى "
            f"{_fmt_date(comments[-1].get('ts'))}).",
            f"كلمة البحث المُدخلة: 0 حرفًا · تعليقات قابلة "
            f"للبحث: {len(comments)} · نتائج: 0. التعليقات "
            "تعيش في ذاكرة الجلسة ولا تُخزَّن."])
    hits = [c for c in comments if q.lower() in c["text"].lower()]
    lines = [_head(f, 13),
             f"نتائج «{q}» في تعليقاتك: {len(hits)} من {len(comments)}"]
    for c in hits[:10]:
        text = c["text"]
        idx = text.lower().find(q.lower())
        start = max(0, idx - 60)
        snippet = ("…" if start else "") + text[start:idx + len(q) + 60] + "…"
        owner = f" عند @{c['owner']}" if c.get("owner") else ""
        lines.append(f"• {_fmt_date(c.get('ts'))}{owner}: {snippet}")
    if len(hits) > 10:
        lines.append(f"… و{len(hits) - 10} نتيجة أخرى؛ ضيّق كلمة البحث.")
    if not hits:
        lines.append("لا تعليق يحوي هذه الكلمة في هذا الأرشيف.")
    return "\n".join(lines)


def _card14(f):
    domains = f.get("shared_domains") or Counter()
    if not domains:
        return _empty_card(14, f)
    total = sum(domains.values())
    lines = [_head(f, 14),
             f"نطاقات روابط شاركتها ({len(domains)} نطاقا، {total} رابطا)، "
             "الأكثر تكرارا أولا:"]
    for dom, count in domains.most_common(50):
        lines.append(f"• {dom} ×{count}")
    if len(domains) > 50:
        lines.append(f"… و{len(domains) - 50} نطاقا آخر.")
    lines.append("\nهذه القائمة من أرشيفك فقط؛ فحص سمعة أي نطاق يتم "
                 "بأداة فحص الروابط قبل أن تثق به أو تعيد نشره.")
    return "\n".join(lines)


def _card15(f):
    st = f.get("message_stats") or {}
    if not st.get("conversations"):
        return _empty_card(15, f)
    lines = [_head(f, 15),
             f"💬 محادثات: {st['conversations']}",
             f"✉️ رسائل إجمالا: {st['messages']}"]
    if st.get("sent_by_me"):
        lines.append(f"📤 منها أرسلتها أنت: {st['sent_by_me']}")
    if st.get("first_ts"):
        lines.append(f"🕰️ من {_fmt_date(st['first_ts'])} "
                     f"إلى {_fmt_date(st.get('last_ts'))}")
    domains = st.get("domains") or Counter()
    if domains:
        lines.append(f"\n🔗 نطاقات روابط داخل الرسائل ({len(domains)}):")
        for dom, count in domains.most_common(20):
            lines.append(f"• {dom} ×{count}")
    lines.append("\nإحصاء فقط: لم يُحفظ أي محتوى رسالة ولا اسم مشارك.")
    return "\n".join(lines)


def _card16(f):
    searches = f.get("searches") or []
    if not searches:
        return _empty_card(16, f)
    lines = [_head(f, 16),
             f"عمليات بحث محفوظة ({len(searches)})، الأحدث أولا:"]
    for s in reversed(searches[-DISPLAY_LIMIT:]):
        lines.append(f"• {_fmt_date(s.get('ts'))} — {s['query']}")
    lines.append("\nسجل البحث يكشف اهتماماتك؛ امسحه دوريا من إعدادات النشاط.")
    return "\n".join(lines)


def _card17(f):
    items = f.get("tagged_posts") or []
    if not items:
        return _empty_card(17, f)
    lines = [_head(f, 17), f"منشورات وُسمت فيها ({len(items)})، الأحدث أولا:"]
    for it in reversed(items[-DISPLAY_LIMIT:]):
        title = f" — {it['title'][:120]}" if it.get("title") else ""
        by = f" (من {it['by']})" if it.get("by") else ""
        lines.append(f"• {_fmt_date(it.get('ts'))}{title}{by}")
    lines.append("\nفعّل مراجعة الوسوم قبل ظهورها في ملفك.")
    return "\n".join(lines)


def _card18(f):
    items = f.get("tagged_photos") or []
    if not items:
        return _empty_card(18, f)
    lines = [_head(f, 18), f"صور وُسمت فيها ({len(items)})، الأحدث أولا:"]
    for it in reversed(items[-DISPLAY_LIMIT:]):
        title = f" — {it['title'][:120]}" if it.get("title") else ""
        by = f" (من {it['by']})" if it.get("by") else ""
        lines.append(f"• {_fmt_date(it.get('ts'))}{title}{by}")
    lines.append("\nفعّل مراجعة الوسوم قبل ظهورها في ملفك.")
    return "\n".join(lines)


def _card19(f):
    stories = f.get("stories") or []
    highlights = f.get("highlights") or []
    if not stories and not highlights:
        return _empty_card(19, f)
    lines = [_head(f, 19),
             f"⭕ قصص مؤرشفة: {len(stories)} — هايلايت: {len(highlights)}"]
    for label, items in (("القصص", stories), ("الهايلايت", highlights)):
        if not items:
            continue
        months = Counter(
            datetime.fromtimestamp(i["ts"], tz=timezone.utc).strftime("%Y-%m")
            for i in items if i.get("ts"))
        if months:
            lines.append(f"\n📅 {label} حسب الشهر:")
            for month in sorted(months, reverse=True)[:12]:
                lines.append(f"• {month}: {months[month]}")
        lines.append(f"أحدث {label}:")
        for it in reversed(items[-10:]):
            title = f" — {it['title'][:100]}" if it.get("title") else ""
            lines.append(f"• {_fmt_date(it.get('ts'))}{title}")
    return "\n".join(lines)


def _card20(f):
    rec = f.get("recovery") or {}
    emails = rec.get("emails_masked") or []
    phones = rec.get("phones_masked") or []
    contacts = f.get("contacts_history") or []
    if not emails and not phones and not contacts:
        return _empty_card(20, f)
    lines = [_head(f, 20), "كل القيم مقنّعة دائما:"]
    if emails:
        lines.append(f"\n📧 بريد ظهر في الأرشيف ({len(emails)}):")
        lines += _list_lines(emails)
    if phones:
        lines.append(f"\n📱 أرقام ظهرت في الأرشيف ({len(phones)}):")
        lines += _list_lines(phones)
    if contacts:
        lines.append(f"\n👥 جهات اتصال متزامنة مقنّعة ({len(contacts)}):")
        lines += _list_lines([f"{c['kind']}: {c['masked']}" for c in contacts])
    if len(emails) + len(phones) > 2:
        lines.append("\n⚠️ أكثر من وسيلة استرداد ظهرت عبر تاريخ الحساب: "
                     "تأكد أن القديم منها لم يعد مفتاح استرداد، فبريد أو "
                     "رقم مهجور باب خلفي لحسابك.")
    else:
        lines.append("\n⚠️ تأكد أن هذه الوسائل ما زالت بيدك؛ وسيلة استرداد "
                     "مهجورة باب خلفي لحسابك.")
    return "\n".join(lines)


_CARDS = {1: _card1, 2: _card2, 3: _card3, 4: _card4, 5: _card5,
          6: _card6, 7: _card7, 8: _card8, 9: _card9, 10: _card10,
          11: _card11, 14: _card14, 15: _card15, 16: _card16,
          17: _card17, 18: _card18, 19: _card19, 20: _card20}


def tool_card(facts, tool_no, query=""):
    """بطاقة عربية لأداة من 1-11,13-20. query لبحث التعليقات (13).

    كل بطاقة تحمل أعدادًا مقاسة من الأرشيف المُدخل وسطر مصدر
    بعدد الملفات والعناصر، حتى عند صفر هذا القسم.
    """
    f = facts if isinstance(facts, dict) else _empty_facts()
    if tool_no == 12:
        return scrub_text(
            "🧭 الأداة 12 (EXIF الصور) عند وحدة أخرى؛ هذه "
            f"الوحدة تخدم {len(TOOLS)} أداة (1-11 و13-20) · "
            f"عناصر أرشيف مقاسة: "
            f"{sum(v for v in summary_counts(f).values() if isinstance(v, int))}\n"
            + _source_line(f))
    if tool_no not in TOOLS:
        return scrub_text(
            f"رقم أداة غير معروف ({tool_no}). الأدوات "
            f"المتاحة: {len(TOOLS)} أداة (1-11 و13-20).\n"
            + _source_line(f))
    try:
        card = _card13(f, query) if tool_no == 13 else _CARDS[tool_no](f)
    except Exception:
        return scrub_text(_empty_card(tool_no, f))
    if "المصدر" not in card:
        card = card + "\n" + _source_line(f)
    return scrub_text(card)
