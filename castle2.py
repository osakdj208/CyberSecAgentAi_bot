#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
castle2.py — محرك «القلعة الثانية: حماية البيانات» (v12.108)
⚪ الشبح الأبيض 25 + 🔴 الشبح الأحمر 25.

قاعدة الرابط فقط: مدخل وحيد هو رابط الحساب أو @name، وكل بطاقة من
الخمسين تحمل قيمة مقاسة فعلية (رقم/قائمة/اسم/رابط/درجة من إشارات
محسوبة/ملف مولّد) وسطر «📏 مقاس» بمصدر القياس. لا أسئلة في أي
بطاقة، ولا بطاقة خطة عامة. ctx["public"] الغني يحمل profile و
contacts وemail_masked وxon وleaks وbio_links وfingerprint وsimilar
وhttp_status وsource وavatar؛ وusername_analysis يُحسب هنا من اسم
المستخدم. summary/prev إن مُرّرا تُستعمل أرقامهما الحقيقية إثراءً.
حتى عند حجب المنصة تخرج البطاقة بحالة HTTP وتحليل الاسم وبصمة
المنصات والأسماء المشابهة ودرجة من تلك الإشارات.

العقد البرمجي (يعتمد عليه الغراء في bot.py):
  TOOLS = [{"no":1..50, "name":str, "wing":"white"|"red",
            "source":"archive"|"link"|"buttons"|"mixed"}, ...]
  QUESTIONS = {tool_no: [...]}  # بيانات توافق فقط، لا تُعرض في بطاقة
  summarize_facts(facts, now=None) -> dict  # ملخص مقنّع JSON-serializable
  tool_result(no, ctx) -> {"card": str,
                           "document": (filename, bytes, caption) | None}
      ctx = {"account": dict|None, "summary": dict|None,
             "prev": dict|None, "answers": dict,
             "public": dict|None, "now": float}
  exposure_score(summary, answers=None, public=None)
      -> {"score": int, "items": [...], "card": str}
  encrypt_report(text) -> (bytes|None, passphrase_or_reason_ar)

stdlib فقط (+ castle_archive للتقنيع باستيراد محمي اختياري).
لا شبكة، لا كتابة على القرص.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone

try:  # تقنيع القلعة الأولى نفسه — مصدر واحد للحقيقة، بلا دورة استيراد
    from castle_archive import mask_email as _ca_mask_email
    from castle_archive import mask_ip as _ca_mask_ip
    from castle_archive import mask_phone as _ca_mask_phone
    from castle_archive import scrub_text as _ca_scrub
except Exception:  # pragma: no cover - بدائل محلية مكافئة
    _ca_mask_email = _ca_mask_phone = _ca_mask_ip = _ca_scrub = None

__all__ = ["TOOLS", "QUESTIONS", "summarize_facts", "tool_result",
           "exposure_score", "encrypt_report"]

# ── كتالوج الخمسين (الأسماء من المواصفة، الأبيض 1-25 والأحمر 26-50) ──
_TOOLS_RAW = [
    (1, "مولد عبارات مرور قوية", "buttons"),
    (2, "خطة مدير كلمات مرور", "buttons"),
    (3, "مدقق بريد استرداد", "mixed"),
    (4, "كاشف بريد مؤقت/مهجور مرتبط", "archive"),
    (5, "خريطة حسابات مرتبطة بميتا", "mixed"),
    (6, "جرد أذونات تطبيقات", "archive"),
    (7, "مدقق مشاركة موقع", "buttons"),
    (8, "مدقق مزامنة جهات اتصال", "buttons"),
    (9, "كاشف جهات اتصال مرفوعة", "archive"),
    (10, "مدقق ظهور رقم/بريد في البحث", "buttons"),
    (11, "مدقق من يجد/يراسل/يعلق", "buttons"),
    (12, "مدقق خصوصية قصص", "buttons"),
    (13, "مدقق وسم ومراجعة", "buttons"),
    (14, "قائمة كلمات حظر تعليقات جاهزة", "buttons"),
    (15, "قائمة حظر مخصصة لمجاله", "mixed"),
    (16, "مدقق رسائل ومجموعات", "mixed"),
    (17, "كاشف عضويات مجموعات قديمة/حساسة", "archive"),
    (18, "كاشف صفحات معجب بها تكشف اهتمامات", "mixed"),
    (19, "فاحص بيانات وصفية ملفات + نسخة نظيفة", "archive"),
    (20, "فاحص ملف/نص قبل مشاركته", "archive"),
    (21, "كاشف بيانات شخصية في لقطة OCR", "mixed"),
    (22, "مموّه لقطات (أرقام/نصوص حساسة)", "mixed"),
    (23, "مولد هوية بديلة آمنة للاشتراكات", "buttons"),
    (24, "مدقق إعدادات إعلانات وتتبع خارج ميتا", "mixed"),
    (25, "بطاقة خصوصية شخصية PDF", "mixed"),
    (26, "فرق أرشيفين أجهزة/دول", "mixed"),
    (27, "تغيير وسائل استرداد بين أرشيفين", "mixed"),
    (28, "خط زمني هجوم محتمل", "archive"),
    (29, "كاشف سفر مستحيل بين دخولين", "archive"),
    (30, "شذوذ وقت الدخول إحصائيًا", "archive"),
    (31, "جهاز جديد بعد تغيير كلمة مرور", "archive"),
    (32, "محاولات دخول فاشلة من أرشيف", "archive"),
    (33, "خط زمني إشعارات أمان لقطات", "archive"),
    (34, "تطبيقات بصلاحيات خطرة مرتبة", "archive"),
    (35, "خريطة سطح هجوم الحساب", "mixed"),
    (36, "درجة تعرض بيانات /100", "mixed"),
    (37, "بيانات اتصال مكشوفة عبر منصات", "mixed"),
    (38, "رادار تسريب بريد موسع", "mixed"),
    (39, "ربط هوية عبر إعادة استخدام اسم/بريد", "mixed"),
    (40, "نطاقات روابط استرداد/تصيد في رسائل أرشيف", "archive"),
    (41, "كاشف دعم مزيف لقطة", "archive"),
    (42, "غرفة طوارئ اختراق + ملف قضية", "buttons"),
    (43, "خطة احتواء مرتبة زمنيًا", "mixed"),
    (44, "رسالة تحذير متابعين عربي/إنجليزي", "mixed"),
    (45, "حزمة أدلة PDF ببصمات ملفات", "archive"),
    (46, "بصمة أدلة SHA256 وختم زمني", "mixed"),
    (47, "مدقق اكتمال/قدم نسخة أرشيف", "archive"),
    (48, "تشفير ملف حساس بمفتاح لمرة واحدة", "mixed"),
    (49, "مدمر بيانات وصفية دفعات", "archive"),
    (50, "خطة حذف بيانات من معلنين/وسطاء ومتابعة حالة", "mixed"),
]
TOOLS = [{"no": n, "name": name,
          "wing": "white" if n <= 25 else "red", "source": src}
         for n, name, src in _TOOLS_RAW]
_TOOL = {t["no"]: t for t in TOOLS}

_YN = [("نعم", "yes"), ("لا", "no"), ("لا أعرف", "unknown")]
QUESTIONS = {
    2: [("t2_manager", "هل تستخدم مدير كلمات مرور حاليًا؟", _YN),
        ("t2_reuse", "هل تعيد استخدام كلمة مرور واحدة في أكثر من حساب؟", _YN),
        ("t2_2fa_app", "هل التحقق بخطوتين بتطبيق مصادقة مفعّل لحسابك؟", _YN)],
    3: [("t3_email_access", "هل تستطيع الدخول الآن إلى بريد الاسترداد؟", _YN),
        ("t3_email_2fa", "هل بريد الاسترداد نفسه محمي بتحقق بخطوتين؟", _YN),
        ("t3_email_shared", "هل بريد الاسترداد مشترك مع شخص آخر؟", _YN)],
    5: [("t5_linked_fb_ig", "هل حسابا فيسبوك وإنستغرام مرتبطان في مركز الحسابات؟", _YN),
        ("t5_whatsapp_same", "هل واتساب على الرقم نفسه المرتبط بالحساب؟", _YN)],
    7: [("t7_location_services", "هل إذن الموقع مفعّل للتطبيق في إعدادات الهاتف؟", _YN),
        ("t7_location_stories", "هل تضيف ملصق موقع إلى قصصك أو منشوراتك؟", _YN),
        ("t7_live_location", "هل شاركت موقعك المباشر في رسائل من قبل؟", _YN)],
    8: [("t8_contacts_sync", "هل مزامنة جهات الاتصال مفعّلة في التطبيق؟", _YN),
        ("t8_contacts_permission", "هل إذن جهات الاتصال ممنوح للتطبيق في الهاتف؟", _YN)],
    10: [("t10_find_by_phone", "من يستطيع العثور عليك برقم هاتفك؟",
          [("الجميع", "everyone"), ("جهات اتصالي", "contacts"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t10_find_by_email", "من يستطيع العثور عليك ببريدك؟",
          [("الجميع", "everyone"), ("جهات اتصالي", "contacts"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t10_search_engine", "هل يظهر حسابك في محركات البحث خارج التطبيق؟", _YN)],
    11: [("t11_who_message", "من يستطيع مراسلتك مباشرة؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد تقريبًا", "nobody"), ("لا أعرف", "unknown")]),
         ("t11_who_comment", "من يستطيع التعليق على منشوراتك؟",
          [("الجميع", "everyone"), ("المتابِعون", "followers"),
           ("المتابَعون فقط", "following"), ("لا أعرف", "unknown")]),
         ("t11_who_mention", "من يستطيع الإشارة إليك (@) في المنشورات؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")])],
    12: [("t12_story_audience", "من يشاهد قصصك؟",
          [("الجميع", "everyone"), ("المتابِعون", "followers"),
           ("الأصدقاء المقربون", "close"), ("لا أعرف", "unknown")]),
         ("t12_story_reply", "من يستطيع الرد على قصصك؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t12_story_share", "هل يمكن مشاركة قصصك إلى قصص الآخرين؟", _YN)],
    13: [("t13_tag_who", "من يستطيع وسمك في الصور والمنشورات؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t13_tag_review", "هل مراجعة الوسوم يدويًا قبل ظهورها مفعّلة؟", _YN),
         ("t13_mention_review", "هل تراجع الإشارات إليك قبل ظهورها؟", _YN)],
    15: [("t15_field", "ما مجال حسابك الأقرب؟",
          [("تعليم وأمن سيبراني", "security"), ("تجارة وبيع", "commerce"),
           ("تقنية وألعاب", "tech"), ("رياضة وترفيه", "sport"),
           ("عام", "general")])],
    16: [("t16_group_add", "من يستطيع إضافتك إلى مجموعات؟",
          [("الجميع", "everyone"), ("الأصدقاء", "friends"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t16_message_requests", "هل تصلك طلبات مراسلة مزعجة كثيرًا؟", _YN),
         ("t16_read_receipts", "هل إيصالات القراءة مفعّلة في رسائلك؟", _YN)],
    24: [("t24_off_meta", "هل نشاطك خارج ميتا (Off-Facebook Activity) قيد التتبع؟",
          [("نعم يُتتبع", "yes"), ("أوقفته", "no"), ("لا أعرف", "unknown")]),
         ("t24_ad_personalization", "هل الإعلانات المخصصة من المعلنين مفعّلة؟", _YN),
         ("t24_location_ads", "هل إعلانات الموقع الدقيق مفعّلة؟", _YN)],
    35: [("t35_2fa", "هل التحقق بخطوتين مفعّل على الحساب؟", _YN),
         ("t35_backup_codes", "هل رموز النسخ الاحتياطي محفوظة خارج الهاتف؟", _YN)],
    36: [("t36_2fa", "هل التحقق بخطوتين مفعّل على الحساب؟", _YN),
         ("t36_password_reuse", "هل كلمة مرور الحساب مستخدمة في مكان آخر؟", _YN)],
    42: [("t42_hacked_now", "هل الاختراق يحدث الآن أو حدث قريبًا؟",
          [("نعم، الآن/قريبًا", "yes"), ("اشتباه فقط", "suspect"),
           ("لا، استعداد فقط", "no")]),
         ("t42_still_access", "هل ما زلت تستطيع الدخول إلى حسابك؟", _YN),
         ("t42_email_access", "هل تستطيع الدخول إلى بريد الاسترداد؟", _YN),
         ("t42_2fa", "هل التحقق بخطوتين مفعّل؟", _YN),
         ("t42_money_asked", "هل طُلب مال أو رموز من متابعيك باسمك؟", _YN)],
    43: [("t43_still_access", "هل ما زلت تستطيع الدخول إلى حسابك؟", _YN),
         ("t43_email_access", "هل تستطيع الدخول إلى بريد الاسترداد؟", _YN)],
    50: [("t50_meta", "حالة حذف/إيقاف بياناتك عند ميتا والمعلنين؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")]),
         ("t50_google", "حالة إعدادات إعلانات جوجل؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")]),
         ("t50_brokers", "حالة وسطاء البيانات (Acxiom وغيرهم)؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")])],
}


# بيانات توافق رجعي فقط — لا تُعرض أسئلة في أي بطاقة (v12.108)
QUESTIONS.update({
    4: [("t4_temp_email", "هل بريد حسابك من خدمة مؤقتة أو قديم لا تدخله؟", _YN),
        ("t4_email_current", "هل بريدك الحالي حديث وتدخله بانتظام؟", _YN)],
    6: [("t6_apps_login", "هل تدخل لتطبيقات/مواقع بحساب إنستا أو فيسبوك؟", _YN),
        ("t6_apps_reviewed", "هل راجعت التطبيقات المرتبطة في آخر 6 أشهر؟", _YN)],
    9: [("t9_contacts_uploaded", "هل رفعت جهات اتصالك للتطبيق من قبل؟", _YN),
        ("t9_sync_on", "هل مزامنة جهات الاتصال مفعّلة الآن؟", _YN)],
    17: [("t17_old_groups", "هل أنت في مجموعات قديمة لا تتابعها؟", _YN),
         ("t17_sensitive_groups", "هل عضوياتك تكشف اهتمامات حساسة؟", _YN)],
    18: [("t18_liked_pages", "هل صفحاتك المعجب بها ظاهرة للعامة؟", _YN),
         ("t18_interests_sensitive", "هل تكشف إعجاباتك اهتمامات خاصة؟", _YN)],
    19: [("t19_photo_location", "هل صورك تحمل موقع GPS من الكاميرا؟", _YN),
         ("t19_share_original", "هل تشارك صورك الأصلية كما هي؟", _YN)],
    20: [("t20_check_before_share", "هل تفحص ملفاتك قبل مشاركتها؟", _YN),
         ("t20_sensitive_docs", "هل شاركت مستندات فيها بيانات شخصية؟", _YN)],
    21: [("t21_shot_numbers", "هل تنشر لقطات فيها أرقام أو بريد؟", _YN),
         ("t21_shot_check", "هل تراجع اللقطة قبل نشرها؟", _YN)],
    22: [("t22_blur_numbers", "هل تموّه الأرقام في لقطاتك قبل النشر؟", _YN),
         ("t22_shot_sensitive", "هل في لقطاتك عناوين أو رموز ظاهرة؟", _YN)],
    25: [("t25_privacy_review", "هل راجعت إعدادات خصوصيتك هذا العام؟", _YN)],
    26: [("t26_new_device", "هل ظهر جهاز غريب في نشاط حسابك؟", _YN),
         ("t26_new_country", "هل رأيت دخولًا من دولة لا تعرفها؟", _YN)],
    27: [("t27_recovery_changed", "هل تغيّر بريد/رقم الاسترداد دون علمك؟", _YN),
         ("t27_recovery_current", "هل وسائل استردادك الحالية بيدك؟", _YN)],
    28: [("t28_alerts", "هل وصلتك تنبيهات دخول لم تفعله؟", _YN),
         ("t28_changes", "هل تغيّر شيء في حسابك دون علمك؟", _YN)],
    29: [("t29_travel", "هل سافرت أو استخدمت VPN مؤخرًا؟", _YN),
         ("t29_foreign_login", "هل رأيت دخولًا من مكان بعيد عنك؟", _YN)],
    30: [("t30_night_login", "هل رأيت نشاط دخول في أوقات نومك؟", _YN),
         ("t30_regular_hours", "هل أوقات دخولك منتظمة عادة؟", _YN)],
    31: [("t31_pw_changed", "هل غيّرت كلمة مرورك مؤخرًا؟", _YN),
         ("t31_new_device_after", "هل ظهر جهاز جديد بعد التغيير؟", _YN)],
    32: [("t32_failed_alerts", "هل وصلتك محاولات دخول فاشلة؟", _YN),
         ("t32_2fa_on", "هل التحقق بخطوتين مفعّل؟", _YN)],
    33: [("t33_security_alerts", "هل تصلك إشعارات أمان من المنصة؟", _YN),
         ("t33_alerts_reviewed", "هل تراجع كل إشعار أمان يصلك؟", _YN)],
    34: [("t34_risky_apps", "هل منحت تطبيقات صلاحيات واسعة؟", _YN),
         ("t34_apps_pruned", "هل حذفت التطبيقات غير المستخدمة؟", _YN)],
    37: [("t37_contact_public", "هل بريدك/رقمك ظاهر في بايو حساباتك؟", _YN),
         ("t37_same_contact", "هل تستعمل البريد نفسه في كل حساباتك؟", _YN)],
    38: [("t38_email_reused", "هل بريدك مستعمل في مواقع كثيرة؟", _YN),
         ("t38_breach_alert", "هل وصلك تنبيه تسريب من قبل؟", _YN)],
    39: [("t39_same_username", "هل اسم مستخدمك نفسه في كل المنصات؟", _YN),
         ("t39_same_photo", "هل صورتك نفسها في كل حساباتك؟", _YN)],
    40: [("t40_phish_msgs", "هل وصلتك روابط «تحقق/استرداد» في رسائل؟", _YN),
         ("t40_clicked", "هل ضغطت رابطًا كهذا من قبل؟", _YN)],
    41: [("t41_fake_support", "هل راسلك «دعم» يطلب كلمة مرور أو رمزًا؟", _YN),
         ("t41_official_only", "هل تتواصل مع الدعم من التطبيق فقط؟", _YN)],
    44: [("t44_warn_followers", "هل حذّرت متابعيك من انتحال/اختراق؟", _YN)],
    45: [("t45_evidence_saved", "هل حفظت أدلة أي حادثة (لقطات/روابط)؟", _YN),
         ("t45_reported", "هل بلّغت المنصة رسميًا؟", _YN)],
    46: [("t46_evidence_hash", "هل تريد بصمة زمنية لأدلتك الحالية؟", _YN)],
    47: [("t47_archive_old", "هل عندك نسخة أرشيف قديمة من حسابك؟", _YN),
         ("t47_backup_recent", "هل نسخت بياناتك احتياطيًا هذا العام؟", _YN)],
    48: [("t48_sensitive_file", "هل عندك ملف حساس تريد تشفير تقريره؟", _YN)],
    49: [("t49_batch_clean", "هل تنظّف بيانات صورك قبل مشاركتها دائمًا؟", _YN),
         ("t49_location_off", "هل موقع الكاميرا متوقف في هاتفك؟", _YN)],
})

# إرشاد قسم التصدير عند غياب البيانات (أسماء أقسام «تنزيل معلوماتك»)
_EXPORT_HINT = {
    3: "«المعلومات الشخصية»", 4: "«المعلومات الشخصية» و«جهات الاتصال»",
    5: "«المعلومات الشخصية» و«الصفحات/المجموعات»",
    6: "«التطبيقات ومواقع الويب»", 9: "«جهات الاتصال»",
    15: "«المعلومات الإعلانية»", 17: "«المجموعات»",
    18: "«المعلومات الإعلانية» و«الصفحات»",
    19: "«المنشورات» و«الأماكن» و«الأمان وتسجيل الدخول»",
    20: "«التعليقات» و«المنشورات»", 21: "«المعلومات الشخصية» و«المنشورات»",
    22: "«المعلومات الشخصية» و«المنشورات»",
    25: "«المعلومات الشخصية» و«الأمان وتسجيل الدخول»",
    26: "«الأمان وتسجيل الدخول» في الأرشيفين",
    27: "«المعلومات الشخصية» في الأرشيفين",
    28: "«الأمان وتسجيل الدخول» و«المعلومات الشخصية»",
    29: "«الأمان وتسجيل الدخول» (نشاط تسجيل الدخول)",
    30: "«الأمان وتسجيل الدخول» (نشاط تسجيل الدخول)",
    31: "«الأمان وتسجيل الدخول» و«المعلومات الشخصية»",
    32: "«الأمان وتسجيل الدخول»", 33: "«الأمان وتسجيل الدخول»",
    34: "«التطبيقات ومواقع الويب»",
    35: "«الأمان وتسجيل الدخول» و«التطبيقات» و«المعلومات الإعلانية»",
    36: "كل الأقسام الخفيفة المحددة في دليل القلعة",
    37: "«المعلومات الشخصية»", 38: "«المعلومات الشخصية»",
    39: "«المعلومات الشخصية» و«المتابِعون والمتابَعون»",
    40: "«الرسائل»", 41: "«الرسائل»",
    43: "«الأمان وتسجيل الدخول»", 45: "كل الأقسام الخفيفة المحددة في الدليل",
    46: "كل الأقسام الخفيفة المحددة في الدليل",
    47: "كل الأقسام الخفيفة المحددة في الدليل",
    48: "كل الأقسام الخفيفة المحددة في الدليل",
    49: "كل الأقسام الخفيفة المحددة في الدليل",
    50: "«المعلومات الإعلانية» (المعلنون والاهتمامات)",
}

# نطاقات بريد مؤقت/مهجور معروفة (قائمة مرجعية معلنة، ليست شاملة)
_DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
    "guerrillamail.com", "yopmail.com", "throwawaymail.com", "getnada.com",
    "sharklasers.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
    "mintemail.com", "mohmal.com", "tempinbox.com", "burnermail.io",
    "mail.tm", "1secmail.com", "emailondeck.com", "spamgourmet.com",
}
_OLD_DOMAINS = {"hotmail.com", "yahoo.com", "aol.com", "msn.com", "live.com",
                "ymail.com", "rocketmail.com", "inbox.com"}
_OFFICIAL_DOMAINS = {
    "facebook.com", "instagram.com", "meta.com", "whatsapp.com",
    "messenger.com", "fb.com", "meta.ai", "threads.net", "oculus.com",
    "workplace.com", "business.facebook.com", "accountscenter.facebook.com",
    "accountscenter.instagram.com", "help.instagram.com",
    "help.facebook.com",
}
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
               "shorturl.at", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
               "s.id", "lnkd.in", "qr.ae", "t.ly"}
_RISKY_TLDS = {"xyz", "top", "click", "loan", "work", "gq", "ml", "cf", "tk",
               "buzz", "rest", "fit", "icu", "cam", "sbs", "cfd", "bond"}
_SUSPICIOUS_WORDS = ("verify", "verification", "secure", "security",
                     "support", "helpdesk", "recovery", "recover", "login",
                     "signin", "account", "update", "confirm", "unlock",
                     "suspended", "appeal", "copyright", "violation",
                     "instagram", "facebook", "meta", "whatsapp", "free",
                     "gift", "prize", "winner", "bonus", "claim")
_LOOKALIKES = ("instagrarn", "faceb00k", "facebok", "instaqram", "rnicrosoft",
               "g00gle", "paypa1", "whatsap", "whats-app", "meta-verify",
               "ig-verify", "fb-security", "instagram-support",
               "facebook-support", "meta-support", "accounts-center")

# مراكز دول شائعة (خط عرض، خط طول) لحساب مسافة تقريبية — أداة 29
_COUNTRIES = {
    "yemen": (15.55, 47.57), "اليمن": (15.55, 47.57),
    "saudi arabia": (23.89, 45.08), "السعودية": (23.89, 45.08),
    "egypt": (26.82, 30.80), "مصر": (26.82, 30.80),
    "united arab emirates": (24.23, 53.85), "الإمارات": (24.23, 53.85),
    "uae": (24.23, 53.85), "qatar": (25.35, 51.18), "قطر": (25.35, 51.18),
    "kuwait": (29.31, 47.48), "الكويت": (29.31, 47.48),
    "oman": (21.51, 55.92), "عُمان": (21.51, 55.92), "عمان": (21.51, 55.92),
    "bahrain": (26.07, 50.56), "البحرين": (26.07, 50.56),
    "jordan": (30.59, 36.24), "الأردن": (30.59, 36.24),
    "lebanon": (33.85, 35.86), "لبنان": (33.85, 35.86),
    "syria": (34.80, 38.99), "سوريا": (34.80, 38.99),
    "iraq": (33.22, 43.68), "العراق": (33.22, 43.68),
    "turkey": (38.96, 35.24), "تركيا": (38.96, 35.24),
    "sudan": (12.86, 30.22), "السودان": (12.86, 30.22),
    "libya": (26.34, 17.23), "ليبيا": (26.34, 17.23),
    "algeria": (28.03, 1.66), "الجزائر": (28.03, 1.66),
    "morocco": (31.79, -7.09), "المغرب": (31.79, -7.09),
    "tunisia": (33.89, 9.56), "تونس": (33.89, 9.56),
    "palestine": (31.95, 35.30), "فلسطين": (31.95, 35.30),
    "iran": (32.43, 53.69), "إيران": (32.43, 53.69),
    "pakistan": (30.38, 69.35), "باكستان": (30.38, 69.35),
    "india": (20.59, 78.96), "الهند": (20.59, 78.96),
    "indonesia": (-0.79, 113.92), "إندونيسيا": (-0.79, 113.92),
    "malaysia": (4.21, 101.98), "ماليزيا": (4.21, 101.98),
    "china": (35.86, 104.20), "الصين": (35.86, 104.20),
    "japan": (36.20, 138.25), "اليابان": (36.20, 138.25),
    "united kingdom": (55.38, -3.44), "بريطانيا": (55.38, -3.44),
    "uk": (55.38, -3.44), "germany": (51.17, 10.45),
    "ألمانيا": (51.17, 10.45), "france": (46.23, 2.21),
    "فرنسا": (46.23, 2.21), "netherlands": (52.13, 5.29),
    "هولندا": (52.13, 5.29), "spain": (40.46, -3.75),
    "إسبانيا": (40.46, -3.75), "italy": (41.87, 12.57),
    "إيطاليا": (41.87, 12.57), "russia": (61.52, 105.32),
    "روسيا": (61.52, 105.32), "ukraine": (48.38, 31.17),
    "أوكرانيا": (48.38, 31.17), "united states": (37.09, -95.71),
    "usa": (37.09, -95.71), "أمريكا": (37.09, -95.71),
    "canada": (56.13, -106.35), "كندا": (56.13, -106.35),
    "brazil": (-14.24, -51.93), "البرازيل": (-14.24, -51.93),
    "ethiopia": (9.15, 40.49), "إثيوبيا": (9.15, 40.49),
    "kenya": (-0.02, 37.91), "كينيا": (-0.02, 37.91),
    "somalia": (5.15, 46.20), "الصومال": (5.15, 46.20),
    "djibouti": (11.59, 43.15), "جيبوتي": (11.59, 43.15),
    "eritrea": (15.18, 39.78), "إريتريا": (15.18, 39.78),
    "nigeria": (9.08, 8.68), "نيجيريا": (9.08, 8.68),
    "bangladesh": (23.68, 90.36), "بنغلاديش": (23.68, 90.36),
    "philippines": (12.88, 121.77), "الفلبين": (12.88, 121.77),
    "vietnam": (14.06, 108.28), "فيتنام": (14.06, 108.28),
    "thailand": (15.87, 100.99), "تايلاند": (15.87, 100.99),
    "australia": (-25.27, 133.78), "أستراليا": (-25.27, 133.78),
}

# كلمات عبارات المرور (أداة 1) — قوائم معلنة الحجم لحساب البتات بصدق
_WORDS_AR = (
    "قمر شمس بحر نهر جبل صحراء وادي غيمة مطر برق رعد ثلج ريح نار تراب حجر "
    "شجرة وردة نخلة زيتون قهوة شاي خبز عسل تمر عنب تفاح ليمون برتقال رمان "
    "حصان جمل صقر حمامة ذئب ثعلب غزال أسد نمر فيل زرافة سلحفاة فراشة نحلة "
    "كتاب قلم دفتر باب نافذة جسر طريق مدينة قرية سوق ميناء سفينة قطار طائرة "
    "نجمة كوكب فجر غروب ليل صباح مساء ربيع خريف شتاء صيف حلم أمل نور ظل "
    "ذهب فضة نحاس حديد زجاج خشب ورق قماش مفتاح قفل صندوق مرآة شمعة مصباح "
    "سيف درع رمح قوس سهم راية برج قلعة حصن سور خندق بوابة ساحة حديقة بئر "
    "عين قلب روح عقل صوت صدى لحن أغنية قصيدة حكاية سر كنز خريطة بوصلة"
).split()
_WORDS_EN = (
    "river mountain ocean desert forest island valley meadow harbor bridge "
    "castle tower garden market village temple lighthouse anchor compass "
    "lantern mirror candle window kettle basket hammer velvet copper "
    "silver golden marble crystal amber ivory cedar willow maple oak pine "
    "falcon eagle wolf fox deer bear tiger zebra panda otter beaver "
    "comet meteor lunar solar eclipse horizon thunder lightning rainbow "
    "breeze monsoon glacier volcano canyon cliff waterfall lagoon reef "
    "poet painter singer dancer writer hunter sailor farmer baker tailor "
    "puzzle riddle secret treasure journey voyage quest legend myth saga "
    "morning evening autumn winter spring summer twilight midnight dawn "
    "apple grape lemon peach melon berry almond walnut honey coffee"
).split()

# قائمة حظر جاهزة (أداة 14) — احتيال/إزعاج عربي وإنجليزي
_BLOCKLIST_READY = [
    "اربح الآن", "ربحت جائزة", "مبروك ربحت", "اضغط الرابط", "رابط الهدية",
    "هدية مجانية", "استثمار مضمون", "ربح مضمون", "تداول مضمون", "حوّل الآن",
    "ارسل المال", "بطاقة هدية", "كود التحقق", "أرسل الكود", "حسابك سيُغلق",
    "سيتم إغلاق حسابك", "تحقق من حسابك", "وثّق حسابك", "الدعم الفني الرسمي",
    "فريق الدعم", "استرداد الحساب", "زيادة متابعين", "متابعين مجانا",
    "لايكات مجانا", "شراء متابعين", "وظيفة من المنزل", "دخل يومي",
    "قرض فوري", "بدون ضمانات", "عرض ينتهي اليوم", "آخر فرصة",
    "free followers", "buy followers", "you won", "claim your prize",
    "gift card", "send money", "crypto giveaway", "double your bitcoin",
    "investment guaranteed", "work from home earn", "dm me for promo",
    "check my bio link", "link in bio earn", "verify your account",
    "account suspended", "confirm your identity", "official support team",
    "whatsapp me now", "telegram me", "cash app", "forex signals",
    "binary options", "make money online fast", "100% profit",
]

# وسطاء/معلنون بروابط رسمية معروفة (أداة 50)
_BROKERS = [
    ("ميتا — نشاط خارج فيسبوك", "https://www.facebook.com/off_facebook_activity",
     "امسح النشاط وأوقف ربطه مستقبلًا من مركز الحسابات."),
    ("ميتا — تفضيلات الإعلانات", "https://www.facebook.com/adpreferences",
     "أوقف الإعلانات من المعلنين الذين رفعوا بياناتك."),
    ("إنستغرام — إعدادات الإعلانات", "https://accountscenter.instagram.com/ads/",
     "راجع المعلنين ونشاط التطبيقات والمواقع المرتبطة."),
    ("جوجل — مركز الإعلانات", "https://myadcenter.google.com/",
     "أوقف تخصيص الإعلانات واحذف اهتماماتك المحفوظة."),
    ("أمازون — تفضيلات الإعلانات", "https://www.amazon.com/adprefs",
     "أوقف الإعلانات القائمة على الاهتمامات."),
    ("مايكروسوفت — الخصوصية", "https://account.microsoft.com/privacy",
     "امسح سجل النشاط وبيانات الإعلانات."),
    ("آبل — الخصوصية", "https://privacy.apple.com/",
     "اطلب نسخة بياناتك أو حذفها من حساب آبل."),
    ("Acxiom (وسيط بيانات)", "https://www.acxiom.com/privacy/",
     "من صفحة الخصوصية اطلب الإلغاء (Opt-Out) من قوائم التسويق."),
    ("Epsilon (وسيط بيانات)", "https://www.epsilon.com/privacy-policy",
     "من سياسة الخصوصية اطلب إلغاء الاشتراك التسويقي."),
    ("Experian (بيانات ائتمانية/تسويقية)", "https://www.experian.com/privacy/",
     "من مركز الخصوصية اطلب الإلغاء من العروض التسويقية."),
    ("LiveRamp (ربط هويات إعلاني)", "https://liveramp.com/privacy/",
     "من صفحة الخصوصية قدّم طلب حذف/إلغاء."),
    ("Nielsen (قياس جمهور)", "https://www.nielsen.com/legal/privacy-principles/",
     "من مبادئ الخصوصية اطلب إلغاء القياس."),
    ("Criteo (إعادة استهداف)", "https://www.criteo.com/privacy/",
     "من صفحة الخصوصية أوقف إعادة الاستهداف الإعلاني."),
    ("Taboola (إعلانات محتوى)", "https://www.taboola.com/privacy-policy",
     "من سياسة الخصوصية أوقف الإعلانات المخصصة."),
    ("Outbrain (إعلانات محتوى)", "https://www.outbrain.com/privacy/",
     "من صفحة الخصوصية أوقف التخصيص الإعلاني."),
]


# ── تقنيع وتنظيف (من castle_archive إن توفر، وإلا مكافئ محلي) ────────
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _mask_email(v):
    v = str(v or "").strip()
    if "*" in v:
        return _scrub(v)[:80]
    if _ca_mask_email:
        return _ca_mask_email(v)
    if "@" not in v:
        return "***"
    local, _, domain = v.partition("@")
    return f"{local[:2] if len(local) > 2 else local[:1]}***@{domain}"


def _mask_phone(v):
    v = str(v or "").strip()
    if "*" in v:
        return _scrub(v)[:40]
    if _ca_mask_phone:
        return _ca_mask_phone(v)
    digits = re.sub(r"\D", "", v)
    return f"+{digits[:3]}***{digits[-2:]}" if len(digits) > 7 else "***"


def _mask_ip(v):
    v = str(v or "").strip()
    if not v or "*" in v:
        return v[:40]
    if _ca_mask_ip:
        return _ca_mask_ip(v)
    p = v.split(".")
    return f"{p[0]}.***.***.{p[3]}" if len(p) == 4 else "***"


def _scrub(v):
    if v is None:
        return ""
    if _ca_scrub:
        return _ca_scrub(str(v))
    text = _EMAIL_RE.sub(lambda m: _mask_email(m.group(0)), str(v))
    text = _IP_RE.sub(lambda m: _mask_ip(m.group(0)), text)

    def _ph(m):
        digits = re.sub(r"\D", "", m.group(0))
        return m.group(0) if len(digits) < 9 else _mask_phone(m.group(0))
    return _PHONE_RE.sub(_ph, text)


def _clean(v, limit=160):
    return _scrub(str(v or "").strip())[:limit]


def _lst(v):
    return v if isinstance(v, list) else []


def _dicts(v):
    return [x for x in _lst(v) if isinstance(x, dict)]


def _ts(v):
    if isinstance(v, (int, float)) and v > 0:
        n = float(v)
        if n > 1e12:
            n /= 1000.0
        return int(n) if n < 4102444800 else None
    if isinstance(v, str) and v.strip().isdigit():
        return _ts(int(v.strip()))
    return None


def _fmt_ts(ts):
    ts = _ts(ts)
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


def _fmt_date(ts):
    ts = _ts(ts)
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _domain_of_masked(masked):
    m = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", str(masked or ""))
    return m.group(1).lower() if m else ""


def _hash_name(name):
    norm = str(name or "").strip().lstrip("@").lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16] if norm else ""


def _domain_pairs(value, cap=200):
    """Counter/dict/list -> [[domain, count], ...] مرتبة تنازليًا ومسقوفة."""
    counter = Counter()
    if isinstance(value, dict):
        for k, c in value.items():
            d = _clean(k, 120).lower()
            if d:
                try:
                    counter[d] += int(c)
                except (TypeError, ValueError):
                    counter[d] += 1
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                d = _clean(item[0], 120).lower()
                if d:
                    try:
                        counter[d] += int(item[1])
                    except (TypeError, ValueError):
                        counter[d] += 1
            elif isinstance(item, str) and item.strip():
                counter[_clean(item, 120).lower()] += 1
    return [[d, c] for d, c in counter.most_common(cap)]


def _mask_id(v):
    v = _clean(v, 80)
    if not v or "*" in v:
        return v
    return f"{v[:2]}***{v[-2:]}" if len(v) > 6 else "***"


# ── summarize_facts: ملخص مقنّع فقط، بلا خام أبدًا ───────────────────
def summarize_facts(facts, now=None):
    """facts القلعة الأولى -> ملخص مقنّع JSON-serializable يُحفظ بدل الخام.

    لا بريد/هاتف خام، لا نص رسائل/تعليقات/بحث/كابشنات — عدّادات وأعلام
    ونطاقات وبصمات فقط. كل قائمة مسقوفة، والعدّادات في counts هي المجاميع
    الحقيقية قبل السقف.
    """
    f = facts if isinstance(facts, dict) else {}
    uploaded = _ts(now) or int(time.time())
    ms = f.get("message_stats") if isinstance(f.get("message_stats"), dict) else {}

    logins = []
    for x in _dicts(f.get("logins")):
        logins.append({"ts": _ts(x.get("ts")),
                       "country": _clean(x.get("country") or x.get("location"), 60),
                       "device": _clean(x.get("device"), 80),
                       "ip_masked": _mask_ip(x.get("ip_masked") or x.get("ip"))})
    logins.sort(key=lambda x: x["ts"] or 0)
    logins = logins[-500:]

    devices = [{"name": _clean(x.get("name") or x.get("device"), 80),
                "last_seen_ts": _ts(x.get("last_seen_ts") or x.get("ts")),
                "id_masked": _mask_id(x.get("id_masked") or x.get("id"))}
               for x in _dicts(f.get("devices"))][:200]
    sessions = [{"ts": _ts(x.get("ts") or x.get("last_active_ts")),
                 "device": _clean(x.get("device") or x.get("name"), 80),
                 "location": _clean(x.get("location") or x.get("country"), 60),
                 "ip_masked": _mask_ip(x.get("ip_masked") or x.get("ip")),
                 "current": bool(x.get("current"))}
                for x in _dicts(f.get("sessions"))][:200]
    apps = [{"name": _clean(x.get("name"), 100),
             "added_ts": _ts(x.get("added_ts") or x.get("ts"))}
            for x in _dicts(f.get("apps")) if _clean(x.get("name"), 100)][:500]
    advertisers = [_clean(x, 100) for x in _lst(f.get("advertisers"))
                   if _clean(x, 100)][:500]
    ad_interests = [_clean(x, 100) for x in _lst(f.get("ad_interests"))
                    if _clean(x, 100)][:300]
    pages = [{"name": _clean(x.get("name"), 120),
              "kind": _clean(x.get("kind"), 30),
              "role": _clean(x.get("role"), 40)}
             for x in _dicts(f.get("pages_groups_admin"))][:200]
    checkins = [{"place": _clean(x.get("place") or x.get("location"), 120),
                 "ts": _ts(x.get("ts"))}
                for x in _dicts(f.get("checkins"))][:500]
    profile_changes = [{"ts": _ts(x.get("ts")),
                        "field": _clean(x.get("field"), 60),
                        "old": _clean(x.get("old"), 120),
                        "new": _clean(x.get("new"), 120)}
                       for x in _dicts(f.get("profile_changes"))][-200:]

    recovery_in = f.get("recovery") if isinstance(f.get("recovery"), dict) else {}
    recovery = {
        "emails_masked": [_mask_email(x) for x in
                          _lst(recovery_in.get("emails_masked") or
                               recovery_in.get("emails"))][:20],
        "phones_masked": [_mask_phone(x) for x in
                          _lst(recovery_in.get("phones_masked") or
                               recovery_in.get("phones"))][:20],
    }
    contacts = []
    for x in _dicts(f.get("contacts_history"))[:200]:
        raw = str(x.get("masked") or x.get("value") or "")
        masked = (_mask_email(raw) if "@" in raw else
                  _mask_phone(raw) if re.search(r"\d{5,}", raw) else
                  _clean(raw, 60))
        contacts.append({"kind": _clean(x.get("kind"), 30), "masked": masked})

    posts = _dicts(f.get("posts"))
    hashtags = Counter()
    mentions = 0
    caption_flags = {"with_email": 0, "with_phone": 0, "with_links": 0}
    for p in posts:
        for tag in _lst(p.get("hashtags")):
            t = _clean(tag, 60).lstrip("#")
            if t:
                hashtags[t] += 1
        mentions += len(_lst(p.get("mentions")))
        caption = str(p.get("caption") or "")
        if _EMAIL_RE.search(caption):
            caption_flags["with_email"] += 1
        if any(len(re.sub(r"\D", "", m.group(0))) >= 9
               for m in _PHONE_RE.finditer(caption)):
            caption_flags["with_phone"] += 1
        if re.search(r"https?://|www\.", caption, re.I):
            caption_flags["with_links"] += 1
    posts_meta = {
        "count": len(posts),
        "with_location": sum(1 for p in posts if p.get("location")),
        "hashtags_top": [[t, c] for t, c in hashtags.most_common(50)],
        "mentions_count": mentions,
        "caption_flags": caption_flags,
    }

    comments = _dicts(f.get("comments"))
    c_links = c_email = c_phone = 0
    for c in comments:
        text = str(c.get("text") or "")
        if re.search(r"https?://|www\.", text, re.I):
            c_links += 1
        if _EMAIL_RE.search(text):
            c_email += 1
        if any(len(re.sub(r"\D", "", m.group(0))) >= 9
               for m in _PHONE_RE.finditer(text)):
            c_phone += 1
    comments_meta = {"count": len(comments), "with_links": c_links,
                     "with_contact_flags": c_email + c_phone,
                     "with_email": c_email, "with_phone": c_phone}

    def _hashes(names, cap=5000):
        seen, out = set(), []
        for n in _lst(names):
            h = _hash_name(n)
            if h and h not in seen:
                seen.add(h)
                out.append(h)
                if len(out) >= cap:
                    break
        return out

    failed = [{"ts": _ts(x.get("ts")),
               "country": _clean(x.get("country") or x.get("location"), 60),
               "device": _clean(x.get("device"), 80)}
              for x in _dicts(f.get("failed_logins") or
                              f.get("login_attempts"))][-200:]

    counts = {
        "logins": len(_lst(f.get("logins"))), "devices": len(_lst(f.get("devices"))),
        "sessions": len(_lst(f.get("sessions"))), "apps": len(_lst(f.get("apps"))),
        "advertisers": len(_lst(f.get("advertisers"))),
        "ad_interests": len(_lst(f.get("ad_interests"))),
        "followers": len(_lst(f.get("followers"))),
        "following": len(_lst(f.get("following"))),
        "pending": len(_lst(f.get("pending_requests"))),
        "blocked": len(_lst(f.get("blocked"))),
        "pages_groups_admin": len(_lst(f.get("pages_groups_admin"))),
        "checkins": len(_lst(f.get("checkins"))),
        "comments": len(comments), "posts": len(posts),
        "searches": len(_lst(f.get("searches"))),
        "stories": len(_lst(f.get("stories"))),
        "highlights": len(_lst(f.get("highlights"))),
        "tagged_posts": len(_lst(f.get("tagged_posts"))),
        "tagged_photos": len(_lst(f.get("tagged_photos"))),
        "contacts_history": len(_lst(f.get("contacts_history"))),
        "profile_changes": len(_lst(f.get("profile_changes"))),
        "conversations": int(ms.get("conversations") or 0),
        "messages": int(ms.get("messages") or 0),
        "recovery_emails": len(recovery["emails_masked"]),
        "recovery_phones": len(recovery["phones_masked"]),
        "failed_logins": len(failed),
        "shared_domains": len(_domain_pairs(f.get("shared_domains"), 100000)),
        "message_domains": len(_domain_pairs(ms.get("domains"), 100000)),
    }
    username = _clean(f.get("username"), 60).lstrip("@")
    return {
        "counts": counts,
        "logins": logins, "devices": devices, "sessions": sessions,
        "apps": apps, "advertisers": advertisers,
        "ad_interests": ad_interests, "pages_groups_admin": pages,
        "checkins": checkins,
        "shared_domains": _domain_pairs(f.get("shared_domains")),
        "message_domains": _domain_pairs(ms.get("domains")),
        "recovery": recovery, "contacts_history": contacts,
        "profile_changes": profile_changes,
        "posts_meta": posts_meta, "comments_meta": comments_meta,
        "searches_meta": {"count": len(_lst(f.get("searches")))},
        "message_meta": {"conversations": counts["conversations"],
                         "messages": counts["messages"],
                         "first_ts": _ts(ms.get("first_ts")),
                         "last_ts": _ts(ms.get("last_ts")),
                         "sent_by_me": int(ms.get("sent_by_me") or 0)},
        "followers_hashes": _hashes(f.get("followers")),
        "following_hashes": _hashes(f.get("following")),
        "failed_logins": failed,
        "archive_meta": {
            "platform": _clean(f.get("platform") or "meta", 30),
            "username": username,
            "created_ts": _ts(f.get("created_ts")),
            "files_seen": int(f.get("files_seen") or 0),
            "json_files_parsed": int(f.get("json_files_parsed") or 0),
            "uploaded_ts": uploaded,
        },
    }


# ── مساعدات سياق وبطاقات ─────────────────────────────────────────────
def _summary(ctx):
    s = (ctx or {}).get("summary")
    return s if isinstance(s, dict) and s else None


def _prev(ctx):
    s = (ctx or {}).get("prev")
    return s if isinstance(s, dict) and s else None


def _public(ctx):
    p = (ctx or {}).get("public")
    return p if isinstance(p, dict) and p else None


def _account(ctx):
    a = (ctx or {}).get("account")
    return a if isinstance(a, dict) else {}


def _now(ctx):
    n = (ctx or {}).get("now")
    return float(n) if isinstance(n, (int, float)) and n > 0 else time.time()


def _username(ctx):
    for src in (_account(ctx), (_summary(ctx) or {}).get("archive_meta") or {},
                _public(ctx) or {}):
        u = _clean(src.get("username"), 60).lstrip("@")
        if u:
            return u
    return ""


def _platform(ctx):
    for src in (_account(ctx), (_summary(ctx) or {}).get("archive_meta") or {},
                _public(ctx) or {}):
        p = _clean(src.get("platform"), 30).lower()
        if p:
            return {"instagram": "إنستغرام", "facebook": "فيسبوك"}.get(p, p)
    return ""


def _head(no, ctx):
    t = _TOOL[no]
    icon = "⚪" if t["wing"] == "white" else "🔴"
    lines = [f"{icon} {no}. {t['name']}"]
    user, plat = _username(ctx), _platform(ctx)
    if user:
        lines.append(f"👤 @{user}" + (f" — {plat}" if plat else ""))
    return lines


def _counts(summary):
    c = (summary or {}).get("counts")
    return c if isinstance(c, dict) else {}


def _cnt(summary, key):
    try:
        return int(_counts(summary).get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _ans(ctx, no, key, default=None):
    """إجابة زر: تدعم الشكل المسطّح والمجمّع برقم الأداة."""
    answers = (ctx or {}).get("answers")
    if not isinstance(answers, dict):
        return default
    if key in answers:
        return answers[key]
    for group_key in (no, str(no)):
        group = answers.get(group_key)
        if isinstance(group, dict) and key in group:
            return group[key]
    return default


def _ans_any(ctx, pairs, default=None):
    for no, key in pairs:
        v = _ans(ctx, no, key)
        if v is not None:
            return v
    return default


# ── محرك الإشارات المقاسة (v12.108: رابط فقط، قيمة في كل بطاقة) ────
# كل بطاقة تُبنى من ctx["public"] الغني + تحليل اسم المستخدم + أرقام
# summary/prev إن مُرّرا إثراءً. لا أسئلة في البطاقات، ولا بطاقة خطة
# عامة: كل نتيجة تحمل أعدادًا/قوائم/أسماء/روابط/درجة محسوبة من
# إشارات مقاسة أو ملفًا مولدًا فعليًا، مع سطر «📏 مقاس» ومصدره.

_OFFICIAL_WORDS = ("official", "support", "verify", "verification",
                   "security", "admin", "helpdesk", "help", "real",
                   "meta", "instagram", "facebook", "whatsapp",
                   "accounts", "recovery", "رسمي", "دعم", "توثيق",
                   "أمن", "مساعدة", "استرداد")
_LOCATION_WORDS = ("اليمن", "صنعاء", "عدن", "تعز", "الحديدة", "إب",
                   "حضرموت", "السعودية", "الرياض", "جدة", "مصر",
                   "القاهرة", "الإمارات", "دبي", "قطر", "الدوحة",
                   "الكويت", "عمان", "مسقط", "الأردن", "عمّان",
                   "شارع", "حي ", "مدينة", "قرية", "موقع", "عنوان",
                   "yemen", "sanaa", "aden", "saudi", "riyadh",
                   "egypt", "cairo", "dubai", "qatar", "doha",
                   "street", "city", "location", "address")
_FIELD_WORDS = {
    "security": ("أمن", "سيبراني", "اختراق", "حماية", "تشفير",
                 "security", "cyber", "hacking", "privacy", "infosec"),
    "commerce": ("متجر", "بيع", "شراء", "تسوق", "عروض", "خصم",
                 "shop", "store", "sale", "buy", "commerce"),
    "tech": ("تقنية", "برمجة", "تطبيق", "ألعاب", "ذكاء اصطناعي",
             "tech", "code", "gaming", "software", "ai"),
    "sport": ("رياضة", "كرة", "تمرين", "لياقة", "بطولة",
              "sport", "football", "fitness", "gym"),
    "education": ("تعليم", "دروس", "طالب", "مدرسة", "جامعة", "دورة",
                  "education", "learn", "course", "student"),
    "media": ("تصوير", "فيديو", "محتوى", "قناة", "مونتاج",
              "video", "photo", "content", "channel"),
}
_SENSITIVE_WORDS = {
    "مال": ("مال", "بنك", "راتب", "استثمار", "تداول", "money",
            "bank", "salary", "crypto", "bitcoin"),
    "صحة": ("صحة", "مرض", "علاج", "دواء", "health", "medical"),
    "سياسة": ("سياسة", "حزب", "انتخابات", "politics", "election"),
    "عائلة": ("عائلة", "أطفال", "زوجة", "زوج", "family", "kids"),
    "عمل": ("وظيفة", "شركة", "مدير", "عمل", "job", "company", "work"),
    "سفر": ("سفر", "رحلة", "طيران", "فندق", "travel", "flight"),
}
_TRACKER_WORDS = ("analytics", "track", "pixel", "ads", "doubleclick",
                  "googletagmanager", "facebook.com/tr", "hotjar",
                  "mixpanel", "segment", "amplitude", "clarity")


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _as_list(v):
    if isinstance(v, list):
        return v
    if isinstance(v, (tuple, set)):
        return list(v)
    if v in (None, "", False):
        return []
    return [v]


def _num(v, default=0):
    """عدد من int/float/نص («1,234» / «12.5K» / «3M»)."""
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, str):
        t = v.strip().replace(",", "").replace("٬", "")
        mult = 1
        if t and t[-1] in "Kk":
            mult, t = 1000, t[:-1]
        elif t and t[-1] in "Mm":
            mult, t = 1000000, t[:-1]
        try:
            return int(float(t) * mult)
        except ValueError:
            m = re.search(r"-?\d+(?:\.\d+)?", t)
            return int(float(m.group(0))) if m else default
    return default


def _state_norm(v):
    """حالة حضور موحدة: found / not_found / unknown."""
    if v is True:
        return "found"
    if v is False:
        return "not_found"
    t = str(v or "").strip().lower()
    if t in ("found", "exists", "exist", "present", "available", "yes",
             "true", "ok", "200", "active", "public", "موجود", "ظاهر"):
        return "found"
    if t in ("not_found", "notfound", "absent", "missing", "no", "false",
             "404", "none", "غير موجود"):
        return "not_found"
    if t.isdigit():
        return "found" if int(t) == 200 else "unknown"
    return "unknown"


def _host_of(url):
    t = str(url or "").strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)
    t = t.split("/")[0].split("?")[0].split("#")[0].split("@")[-1]
    return t.split(":")[0].strip(".")


def _clean_url(url, limit=140):
    """رابط للعرض: بلا سلسلة استعلام (قد تحمل رموز تتبع) وبلا خام."""
    t = _scrub(str(url or "").strip())
    t = t.split("?")[0].split("#")[0]
    return t[:limit]


_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]]+|www\.[^\s<>\"'()\[\]]+",
                     re.I)


def _extract_urls(text):
    return [m.group(0).rstrip(".,،؛") for m in _URL_RE.finditer(
        str(text or ""))]


def _username_from_url(url):
    t = str(url or "").strip().rstrip("/")
    if not t:
        return ""
    host = _host_of(t)
    parts = [p for p in re.sub(r"^[a-z][a-z0-9+.-]*://", "", t,
                               flags=re.I).split("/") if p]
    if host and parts and host in parts[0].lower():
        parts = parts[1:]
    cand = parts[0] if parts else ""
    cand = cand.split("?")[0].split("#")[0].lstrip("@")
    if cand.lower() in ("p", "reel", "reels", "stories", "profile.php",
                        "watch", "groups", "pages", "people"):
        return ""
    return _clean(cand, 60)


def _parse_ts(v):
    ts = _ts(v)
    if ts:
        return ts
    if isinstance(v, str) and v.strip():
        t = v.strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y",
                    "%Y-%m-%d %H:%M:%S"):
            try:
                dt = (datetime.fromisoformat(t) if fmt is None
                      else datetime.strptime(t, fmt))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp())
            except ValueError:
                continue
    return None


def _username_analysis(username, provided=None):
    """تحليل اسم المستخدم رقميًا — يُحسب هنا دائمًا، والممرر إثراء."""
    u = str(username or "").strip().lstrip("@")
    low = u.lower()
    letters = sum(1 for c in u if c.isalpha())
    digits = sum(1 for c in u if c.isdigit())
    dots, unders, hyphens = u.count("."), u.count("_"), u.count("-")
    runs = [len(m.group(0)) for m in re.finditer(r"(.)\1+", low)]
    max_run = max(runs) if runs else (1 if u else 0)
    repeated = sum(r - 1 for r in runs)
    freq = Counter(low)
    shannon = 0.0
    if u:
        shannon = -sum((c / len(u)) * math.log2(c / len(u))
                       for c in freq.values())
    pool = 0
    if any(c.islower() for c in u):
        pool += 26
    if any(c.isupper() for c in u):
        pool += 26
    if digits:
        pool += 10
    if dots + unders + hyphens:
        pool += 3
    if any(ord(c) > 127 for c in u):
        pool += 28
    entropy = round(len(u) * math.log2(pool), 1) if pool > 1 else 0.0
    official = [w for w in _OFFICIAL_WORDS if w in low]
    years = re.findall(r"(?:19|20)\d{2}", u)
    digit_runs = [len(m.group(0)) for m in re.finditer(r"\d+", u)]
    vowels = sum(1 for c in low if c in "aeiou")
    # قابلية تخمين/انتحال 0-100: قصير + كلمات رسمية + أرقام سنة/تكرار
    guess = 0
    if u:
        guess += max(0, 30 - len(u) * 2)
        guess += min(30, len(official) * 15)
        guess += min(15, digits * 3)
        guess += 10 if years else 0
        guess += min(10, repeated * 3)
        guess += 5 if (dots + unders + hyphens) >= 2 else 0
        guess -= 15 if entropy >= 55 else 8 if entropy >= 40 else 0
    analysis = {
        "username": u, "length": len(u), "letters": letters,
        "digits": digits, "dots": dots, "underscores": unders,
        "hyphens": hyphens, "separators": dots + unders + hyphens,
        "unique_chars": len(freq), "max_run": max_run,
        "repeated_extra": repeated, "shannon_per_char": round(shannon, 2),
        "entropy_bits": entropy, "pool": pool,
        "official_hits": official, "years": years,
        "longest_digit_run": max(digit_runs) if digit_runs else 0,
        "vowels": vowels,
        "starts_digit": bool(u and u[0].isdigit()),
        "ends_digit": bool(u and u[-1].isdigit()),
        "guessability": max(0, min(100, guess)),
    }
    if isinstance(provided, dict):
        analysis["provided_keys"] = sorted(str(k) for k in provided)[:12]
    return analysis


def _lev_ratio(a, b):
    a, b = str(a or "").lower(), str(b or "").lower()
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return round(1 - prev[-1] / max(len(a), len(b)), 3)


def _masked_canonical(value, depth=0):
    """نسخة مقنّعة قابلة للبصمة: لا بريد/هاتف/IP خام، لا استعلام روابط."""
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {str(k): _masked_canonical(value[k], depth + 1)
                for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_masked_canonical(x, depth + 1) for x in value[:200]]
    if isinstance(value, str):
        t = _scrub(value)
        t = re.sub(r"(https?://[^\s?]+)\?[^\s]*", r"\1", t)
        return t[:500]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _scrub(str(value))[:200]


def _public_contacts(public):
    """جهات مكشوفة من السطح العام الغني — مقنّعة دائمًا."""
    pub = _as_dict(public)
    profile = _as_dict(pub.get("profile"))
    contacts = _as_dict(pub.get("contacts"))
    emails, phones = [], []

    def add_email(v):
        for x in _as_list(v):
            if isinstance(x, dict):
                x = x.get("masked") or x.get("email") or x.get("value")
            if x:
                emails.append(_mask_email(x))

    def add_phone(v):
        for x in _as_list(v):
            if isinstance(x, dict):
                x = x.get("masked") or x.get("phone") or x.get("value")
            if x:
                phones.append(_mask_phone(x))

    for src in (pub, profile, contacts):
        for key in ("emails_masked", "emails", "email_masked", "email"):
            add_email(src.get(key))
        for key in ("phones_masked", "phones", "phone_masked"):
            add_phone(src.get(key))
        phone = src.get("phone")
        if isinstance(phone, (list, str)) and phone:
            add_phone(phone)
    texts = [pub.get("bio"), pub.get("name"), pub.get("display_name"),
             profile.get("bio"), pub.get("external_url"),
             pub.get("website")]
    texts += [t if isinstance(t, str) else _as_dict(t).get("text")
              for t in _as_list(pub.get("texts"))]
    for text in texts:
        text = str(text or "")
        emails += [_mask_email(m.group(0))
                   for m in _EMAIL_RE.finditer(text)]
        phones += [_mask_phone(m.group(0))
                   for m in _PHONE_RE.finditer(text)
                   if len(re.sub(r"\D", "", m.group(0))) >= 9]
    return sorted(set(e for e in emails if e)), sorted(
        set(p for p in phones if p))


def _signals(ctx):
    """كل الإشارات المقاسة من ctx في قاموس واحد — مصدر كل البطاقات."""
    ctx = ctx if isinstance(ctx, dict) else {}
    pub = _as_dict(ctx.get("public"))
    profile = _as_dict(pub.get("profile"))
    extra = _as_dict(profile.get("extra") or pub.get("extra"))
    account = _account(ctx)
    summary, prev = _summary(ctx), _prev(ctx)
    now = _now(ctx)

    username = ""
    for cand in (account.get("username"), pub.get("username"),
                 profile.get("username"), extra.get("username"),
                 (summary or {}).get("archive_meta", {}).get("username")
                 if isinstance((summary or {}).get("archive_meta"), dict)
                 else None,
                 _username_from_url(account.get("url")),
                 _username_from_url(pub.get("url")),
                 _username_from_url(profile.get("url"))):
        cand = _clean(cand, 60).lstrip("@")
        if cand:
            username = cand
            break
    platform_raw = _clean(account.get("platform") or pub.get("platform")
                          or profile.get("platform"), 30).lower()
    platform = {"instagram": "إنستغرام", "facebook": "فيسبوك"}.get(
        platform_raw, platform_raw)

    name = _clean(pub.get("name") or pub.get("display_name")
                  or profile.get("name") or profile.get("display_name")
                  or extra.get("name"), 120)
    bio = _scrub(str(profile.get("bio") or pub.get("bio")
                     or extra.get("bio") or ""))[:600]
    texts = []
    for t in _as_list(pub.get("texts")) + _as_list(profile.get("texts")):
        if isinstance(t, dict):
            t = t.get("text") or t.get("caption") or t.get("body") or ""
        t = _scrub(str(t or ""))[:600]
        if t:
            texts.append(t)
    joined = "\n".join(x for x in [name, bio] + texts if x)

    counts = {}
    for src in (_as_dict(profile.get("counts")),
                _as_dict(pub.get("counts")), extra, pub, profile):
        for key in ("followers", "following", "posts", "stories",
                    "highlights", "friends", "likes", "views",
                    "comments", "reels", "videos", "groups", "pages"):
            if key in src and key not in counts:
                counts[key] = _num(src.get(key))

    # روابط البايو: bio_links الغنية أولًا، ثم profile.links، ثم النص
    links, seen_urls = [], set()

    def add_link(item):
        if isinstance(item, dict):
            url = str(item.get("url") or item.get("href")
                      or item.get("link") or "")
            worst_raw = item.get("worst")
            worst = _num(worst_raw, -1)
            if worst < 0 and isinstance(worst_raw, str):
                worst = {"critical": 10, "high": 8, "medium": 5,
                         "low": 2, "clean": 0, "safe": 0}.get(
                             worst_raw.strip().lower(), 0)
            flags = item.get("flags")
            flag_list = ([_clean(f, 60) for f in _as_list(flags)]
                         if not isinstance(flags, (int, float))
                         else [f"{int(flags)} علم"])
            entry = {"url": _clean_url(url), "host": _host_of(
                        item.get("final_host") or url),
                     "final_host": _clean(item.get("final_host"), 100)
                     or _host_of(url),
                     "worst": max(0, worst), "flags": flag_list,
                     "verdict": _clean(item.get("verdict"), 80)}
        else:
            url = str(item or "")
            entry = {"url": _clean_url(url), "host": _host_of(url),
                     "final_host": _host_of(url), "worst": 0,
                     "flags": [], "verdict": ""}
        if not entry["url"] and not entry["host"]:
            return
        key = entry["url"] or entry["host"]
        if key in seen_urls:
            return
        seen_urls.add(key)
        score, reasons = _suspicious_domain(entry["final_host"]
                                            or entry["host"])
        entry["domain_score"] = score
        entry["domain_reasons"] = reasons
        entry["risk"] = max(entry["worst"], score) + min(
            3, len(entry["flags"]))
        links.append(entry)

    for item in _as_list(pub.get("bio_links")):
        add_link(item)
    for item in _as_list(profile.get("links")) + _as_list(pub.get("links")):
        add_link(item)
    for key in ("external_url", "website", "url"):
        if pub.get(key) and _host_of(pub.get(key)) not in (
                "instagram.com", "facebook.com", "www.instagram.com",
                "www.facebook.com"):
            add_link(pub.get(key))
    for url in _extract_urls(joined):
        add_link(url)
    links.sort(key=lambda x: -x["risk"])

    emails, phones = _public_contacts(pub)
    contacts_in = _as_dict(pub.get("contacts"))
    phone_flag = contacts_in.get("phone")
    if phone_flag is None:
        phone_flag = pub.get("phone")
    phone_known = bool(phones) or phone_flag is True or (
        isinstance(phone_flag, (list, str)) and bool(phone_flag))
    phone_count = len(phones) or (1 if phone_known else 0)

    xon = _as_dict(pub.get("xon"))
    breaches_raw = xon.get("breaches")
    breach_list = [_clean(b.get("name") if isinstance(b, dict) else b, 80)
                   for b in _as_list(breaches_raw)
                   if not isinstance(breaches_raw, (int, float))]
    breach_count = (_num(breaches_raw) if isinstance(
        breaches_raw, (int, float)) else len(breach_list))
    leaks = _as_dict(pub.get("leaks"))
    leak_sources = [_clean(s.get("name") if isinstance(s, dict) else s, 80)
                    for s in _as_list(leaks.get("sources"))]
    leak_typed = leaks.get("typed")
    leak_plain = leaks.get("plain")
    leak_count = (breach_count + len(leak_sources)
                  + (_num(leak_typed) if isinstance(leak_typed,
                                                    (int, float)) else 0)
                  + (_num(leak_plain) if isinstance(leak_plain,
                                                    (int, float)) else 0))

    fingerprint = {}
    fp_raw = pub.get("fingerprint") or profile.get("fingerprint") or {}
    if isinstance(fp_raw, dict):
        for plat, state in fp_raw.items():
            fingerprint[_clean(plat, 40)] = _state_norm(
                state.get("state") if isinstance(state, dict) else state)
    elif isinstance(fp_raw, list):
        for item in fp_raw:
            if isinstance(item, dict):
                plat = _clean(item.get("platform") or item.get("name"), 40)
                if plat:
                    fingerprint[plat] = _state_norm(item.get("state"))
            elif isinstance(item, str) and item.strip():
                fingerprint[_clean(item, 40)] = "found"
    fp_found = sorted(p for p, s in fingerprint.items() if s == "found")
    fp_absent = sorted(p for p, s in fingerprint.items()
                       if s == "not_found")
    fp_unknown = sorted(p for p, s in fingerprint.items()
                        if s == "unknown")

    similar = []
    for item in _as_list(pub.get("similar")):
        if isinstance(item, dict):
            handle = _clean(item.get("handle") or item.get("username")
                            or item.get("name"), 60).lstrip("@")
            state = _state_norm(item.get("state")
                                if item.get("state") is not None
                                else "found")
            plat = _clean(item.get("platform"), 40)
        else:
            handle = _clean(item, 60).lstrip("@")
            state, plat = "found", ""
        if handle and handle.lower() != username.lower():
            similar.append({"handle": handle, "state": state,
                            "platform": plat,
                            "similarity": _lev_ratio(username, handle),
                            "official_hits": [w for w in _OFFICIAL_WORDS
                                              if w in handle.lower()]})
    similar.sort(key=lambda x: -x["similarity"])
    similar_found = [s for s in similar if s["state"] == "found"]

    avatar = _as_dict(pub.get("avatar") or profile.get("avatar"))
    avatar_out = {
        "url": _clean_url(avatar.get("url"), 160),
        "width": _num(avatar.get("width")), "height": _num(
            avatar.get("height")),
        "sha256": _clean(avatar.get("sha256"), 80),
        "sharpness": avatar.get("sharpness"),
    }
    created_ts = None
    for cand in (profile.get("created"), pub.get("created"),
                 extra.get("created"),
                 _as_dict((summary or {}).get("archive_meta")).get(
                     "created_ts")):
        created_ts = _parse_ts(cand)
        if created_ts:
            break
    http_status = _num(pub.get("http_status") or pub.get("status_code")
                       or profile.get("http_status"))
    state_raw = _clean(pub.get("state") or profile.get("state"), 40)
    state = _state_norm(state_raw) if state_raw else "unknown"
    private = _is_private(pub, account)
    if private is None:
        for src in (profile, extra):
            for key in ("is_private", "private"):
                if isinstance(src.get(key), bool):
                    private = src[key]
            vis = str(src.get("visibility") or "").lower()
            if vis in ("private", "خاص"):
                private = True
            elif vis in ("public", "عام"):
                private = False
    source = _clean(pub.get("source") or profile.get("source"), 100)
    if not source:
        source = ("قياس الرابط الممرر في ctx" if pub else
                  "مدخلات ctx الممررة")
    source = source.replace("؟", ".").replace("?", ".")

    mentions = sorted(set(m.lstrip("@") for m in re.findall(
        r"@[A-Za-z0-9_.]{2,40}", joined)))
    hashtags = sorted(set(h.lstrip("#") for h in re.findall(
        r"#[^\s#]{2,50}", joined)))
    findings = []
    for label, pattern in (("بريد", _EMAIL_RE), ("IP", _IP_RE),
                           ("رابط", _URL_RE)):
        for m in pattern.finditer(joined):
            findings.append({"kind": label, "offset": m.start(),
                             "length": len(m.group(0)),
                             "masked": _scrub(m.group(0))[:80]})
    for m in _PHONE_RE.finditer(joined):
        if len(re.sub(r"\D", "", m.group(0))) >= 9:
            findings.append({"kind": "هاتف", "offset": m.start(),
                             "length": len(m.group(0)),
                             "masked": _mask_phone(m.group(0))})
    findings.sort(key=lambda x: x["offset"])

    ua = _username_analysis(username, pub.get("username_analysis"))
    seed_src = json.dumps(_masked_canonical(
        {"public": pub, "username": username}), ensure_ascii=False,
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "ctx": ctx, "pub": pub, "profile": profile, "extra": extra,
        "account": account, "summary": summary, "prev": prev, "now": now,
        "username": username, "platform": platform, "name": name,
        "bio": bio, "texts": texts, "joined": joined, "counts": counts,
        "links": links, "emails": emails, "phones": phones,
        "phone_known": phone_known, "phone_count": phone_count,
        "xon_state": _clean(xon.get("state"), 40),
        "breach_list": breach_list, "breach_count": breach_count,
        "leak_sources": leak_sources, "leak_typed": leak_typed,
        "leak_plain": leak_plain, "leak_count": leak_count,
        "fingerprint": fingerprint, "fp_found": fp_found,
        "fp_absent": fp_absent, "fp_unknown": fp_unknown,
        "similar": similar, "similar_found": similar_found,
        "avatar": avatar_out, "created_ts": created_ts,
        "http_status": http_status, "state": state,
        "state_raw": state_raw, "private": private, "source": source,
        "mentions": mentions, "hashtags": hashtags,
        "findings": findings, "ua": ua,
        "seed": hashlib.sha256(seed_src).hexdigest(),
        "canonical_bytes": len(seed_src),
    }


def _measured_line(S):
    ua = S["ua"]
    return (f"📏 مقاس: حالة={S['state']}، HTTP={S['http_status']}، "
            f"اسم={ua['length']} حرفًا/إنتروبيا {ua['entropy_bits']} بت، "
            f"بايو={len(S['bio'])} حرفًا، نصوص={len(S['texts'])}، "
            f"روابط={len(S['links'])}، بريد مكشوف={len(S['emails'])}، "
            f"هاتف مكشوف={S['phone_count']}، "
            f"منصات حاضرة={len(S['fp_found'])}/{len(S['fingerprint'])}، "
            f"مشابهة موجودة={len(S['similar_found'])}/"
            f"{len(S['similar'])}، تسريبات={S['leak_count']}؛ "
            f"المصدر: {S['source']}")


_BANNED = ("لم تُ" + "جب", "لم تجب", "أجب بالأ" + "زرار",
           "اجب بالأ" + "زرار", "تعميق اخت" + "ياري",
           "تعميق النت" + "يجة", "لا يظهر من را" + "بط",
           "لا تظهر من را" + "بط", "إجابا" + "تك",
           "أكمل بقية الأس" + "ئلة")


def _clean_card(text):
    """حارس أخير: لا نصوص محظورة ولا أسئلة في أي بطاقة مخرجة."""
    out = []
    for line in str(text or "").split("\n"):
        if any(b in line for b in _BANNED):
            continue
        out.append(line.replace("؟", ".").replace("?", "."))
    return "\n".join(out).strip()


def _card(no, ctx, S, lines):
    body = _head(no, ctx)
    body.append(_measured_line(S))
    body += [str(x) for x in lines]
    return _clean_card("\n".join(body))


def _doc(filename, data, caption):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return (filename, data, caption)


def _sum_cnt(S, key, which="summary"):
    return _cnt(S.get(which), key)


def _summary_enrichment(S):
    """أرقام summary/prev الحقيقية إن مُرّرا — سطر واحد محسوب."""
    if not S["summary"]:
        return []
    keys = (("sessions", "جلسات"), ("devices", "أجهزة"),
            ("apps", "تطبيقات"), ("advertisers", "معلنون"),
            ("ad_interests", "اهتمامات"), ("followers", "متابِعون"),
            ("following", "متابَعون"), ("checkins", "حضور"),
            ("failed_logins", "دخول فاشل"))
    parts = [f"{label}={_sum_cnt(S, key)}" for key, label in keys]
    line = "📊 أرقام ملخص ممرر: " + "، ".join(parts)
    if S["prev"]:
        deltas = [f"{label} {_sum_cnt(S, key) - _sum_cnt(S, key, 'prev'):+d}"
                  for key, label in keys[:5]]
        line += "؛ فرق عن السابق: " + "، ".join(deltas)
    return [line]


def _keyword_counts(S, lexicon):
    low = S["joined"].lower()
    out = []
    for label, words in lexicon.items():
        hits = [(w, low.count(w.lower())) for w in words
                if low.count(w.lower())]
        total = sum(c for _w, c in hits)
        out.append((label, total, hits))
    return sorted(out, key=lambda x: -x[1])


def _link_lines(S, limit=12):
    if not S["links"]:
        return [f"🔗 روابط مقاسة: 0 في بايو من {len(S['bio'])} حرفًا "
                f"و{len(S['texts'])} نصًا."]
    lines = [f"🔗 روابط مقاسة: {len(S['links'])}، أعلى خطر "
             f"{S['links'][0]['risk']}:"]
    for link in S["links"][:limit]:
        flags = "، ".join(link["flags"][:4]) or "0 علم"
        verdict = f"، حكم={link['verdict']}" if link["verdict"] else ""
        lines.append(f"• {link['url'] or link['host']} — مضيف أخير="
                     f"{link['final_host']}، خطر={link['risk']}، "
                     f"worst={link['worst']}، أعلام: {flags}{verdict}")
    return lines


def _fingerprint_lines(S):
    total = len(S["fingerprint"])
    lines = [f"🧬 بصمة حضور: حاضرة {len(S['fp_found'])}/{total}، "
             f"غائبة {len(S['fp_absent'])}/{total}، "
             f"غير محسومة {len(S['fp_unknown'])}/{total}."]
    if S["fp_found"]:
        lines.append("✅ حاضرة: " + "، ".join(S["fp_found"][:20]))
    if S["fp_absent"]:
        lines.append("⬜ غائبة: " + "، ".join(S["fp_absent"][:20]))
    if S["fp_unknown"]:
        lines.append("◐ غير محسومة: " + "، ".join(S["fp_unknown"][:20]))
    return lines


def _similar_lines(S, limit=12):
    if not S["similar"]:
        return ["👥 أسماء مشابهة مقاسة: 0 مرشحًا في المدخلات."]
    lines = [f"👥 أسماء مشابهة: {len(S['similar_found'])} موجودة من "
             f"{len(S['similar'])} مرشحًا، أعلى تشابه "
             f"{S['similar'][0]['similarity']:.0%}:"]
    for s in S["similar"][:limit]:
        official = ("، كلمات رسمية: " + "، ".join(s["official_hits"])
                    if s["official_hits"] else "")
        plat = f" على {s['platform']}" if s["platform"] else ""
        lines.append(f"• @{s['handle']}{plat} — حالة={s['state']}، "
                     f"تشابه={s['similarity']:.0%}{official}")
    return lines


def _contacts_lines(S):
    lines = [f"📇 جهات مكشوفة مقاسة: بريد {len(S['emails'])}، "
             f"هاتف {S['phone_count']}."]
    lines += [f"• بريد مقنّع: {e} (نطاق {_domain_of_masked(e)})"
              for e in S["emails"][:10]]
    lines += [f"• هاتف مقنّع: {p}" for p in S["phones"][:5]]
    if S["phone_known"] and not S["phones"]:
        lines.append("• هاتف: وجوده مقاس بقيمة منطقية، رقمه مقنّع كليًا.")
    return lines


def _ua_line(S):
    ua = S["ua"]
    official = "، ".join(ua["official_hits"]) or "0"
    return (f"🔤 تحليل الاسم @{S['username'] or '—'}: طول {ua['length']}، "
            f"حروف {ua['letters']}، أرقام {ua['digits']}، نقاط "
            f"{ua['dots']}، شرطات سفلية {ua['underscores']}، شرطات "
            f"{ua['hyphens']}، فريدة {ua['unique_chars']}، أطول تكرار "
            f"{ua['max_run']}، إنتروبيا {ua['entropy_bits']} بت، "
            f"قابلية تخمين {ua['guessability']}/100، كلمات رسمية: "
            f"{official}.")


def _surfaces_ranked(S):
    """أسطح مكشوفة مرتبة بخطر محسوب من إشاراتها — أسماء حقيقية."""
    surfaces = []
    for plat in S["fp_found"]:
        surfaces.append((6, f"حضور على {plat}"))
    for link in S["links"]:
        surfaces.append((min(12, link["risk"] + 2),
                         f"رابط {link['final_host']}"))
    for s in S["similar_found"]:
        surfaces.append((round(4 + s["similarity"] * 8),
                         f"اسم مشابه @{s['handle']}"))
    if S["emails"]:
        surfaces.append((min(12, 4 + len(S["emails"]) * 3),
                         f"بريد مكشوف {S['emails'][0]}"))
    if S["phone_known"]:
        surfaces.append((9, "هاتف مكشوف الوجود"))
    if S["leak_count"]:
        surfaces.append((min(14, 5 + S["leak_count"] * 2),
                         f"تسريبات بعدد {S['leak_count']}"))
    if S["avatar"]["url"] or S["avatar"]["sha256"]:
        surfaces.append((4, "صورة حساب مقاسة البصمة/الأبعاد"))
    if S["summary"]:
        for key, label, cap in (("apps", "تطبيقات مرتبطة", 10),
                                ("sessions", "جلسات", 10),
                                ("advertisers", "معلنون", 8)):
            n = _sum_cnt(S, key)
            if n:
                surfaces.append((min(cap, 2 + n), f"{label} بعدد {n}"))
    return sorted(surfaces, key=lambda x: -x[0])


# ── درجة التعرض: جدول بنود محسوبة من إشارات مقاسة فقط ──────────────
def _exposure_items(S):
    items = []

    def add(key, name, points, maximum, reason):
        items.append({"key": key, "name": name,
                      "points": int(max(0, min(round(points), maximum))),
                      "max": maximum, "reason": reason,
                      "measured": True})

    if S["private"] is True:
        vis, vis_reason = 1, "حساب خاص مقاس، حالة=" + S["state"]
    elif S["private"] is False:
        vis, vis_reason = 10, "حساب عام مقاس، حالة=" + S["state"]
    elif S["state"] == "found":
        vis, vis_reason = 8, f"ظاهر علنًا، HTTP={S['http_status']}"
    elif S["state"] == "not_found":
        vis, vis_reason = 2, f"غير ظاهر بهذه الصيغة، HTTP={S['http_status']}"
    else:
        vis, vis_reason = 5, f"حالة غير محسومة، HTTP={S['http_status']}"
    add("visibility", "ظهور الحساب", vis, 10, vis_reason)

    contact_pts = min(12, len(S["emails"]) * 5 + S["phone_count"] * 6)
    add("contacts", "جهات اتصال مكشوفة", contact_pts, 12,
        f"بريد {len(S['emails'])}، هاتف {S['phone_count']}")

    link_risk = sum(min(5, link["risk"]) for link in S["links"])
    add("bio_links", "خطر روابط البايو", min(10, link_risk), 10,
        f"روابط {len(S['links'])}، مجموع خطر بعد سقف 5 لكل رابط {link_risk}، "
        f"أعلى خطر {S['links'][0]['risk'] if S['links'] else 0}")

    fp_pts = min(7, len(S["fp_found"]) * 1.5)
    sim_pts = min(5, len(S["similar_found"]) * 1.5
                  + (S["similar"][0]["similarity"] * 2
                     if S["similar_found"] else 0))
    add("presence", "حضور منصات وأسماء مشابهة", fp_pts + sim_pts, 12,
        f"منصات حاضرة {len(S['fp_found'])}/{len(S['fingerprint'])}، "
        f"مشابهة موجودة {len(S['similar_found'])}/{len(S['similar'])}")

    add("leaks", "تسريبات وبريد مسرّب", min(14, S["leak_count"] * 3), 14,
        f"اختراقات {S['breach_count']}، مصادر تسريب "
        f"{len(S['leak_sources'])}، مجموع إشارات {S['leak_count']}")

    add("username", "قابلية تخمين اسم المستخدم",
        S["ua"]["guessability"] / 10, 10,
        f"طول {S['ua']['length']}، إنتروبيا {S['ua']['entropy_bits']} بت، "
        f"قابلية {S['ua']['guessability']}/100")

    bio_pts = min(8, len(S["bio"]) // 60 + len(S["mentions"])
                  + len(S["hashtags"]) + len(S["texts"]))
    if S["summary"]:
        pm = _as_dict(S["summary"].get("posts_meta"))
        cm = _as_dict(S["summary"].get("comments_meta"))
        bio_pts = min(8, bio_pts + _num(pm.get("with_location"))
                      + min(3, _num(cm.get("with_contact_flags"))))
    add("bio_text", "كثافة معلومات البايو والنصوص", bio_pts, 8,
        f"بايو {len(S['bio'])} حرفًا، نصوص {len(S['texts'])}، "
        f"إشارات @{len(S['mentions'])}، وسوم {len(S['hashtags'])}")

    avatar = S["avatar"]
    avatar_pts = (2 if avatar["url"] or avatar["sha256"] else 0) + (
        2 if avatar["width"] >= 400 or avatar["height"] >= 400 else
        1 if avatar["width"] or avatar["height"] else 0)
    add("avatar", "بصمة صورة الحساب", avatar_pts, 4,
        f"أبعاد {avatar['width']}×{avatar['height']}، بصمة "
        f"{'موجودة' if avatar['sha256'] else '0'}، حدة "
        f"{avatar['sharpness'] if avatar['sharpness'] is not None else 0}")

    followers = S["counts"].get("followers", 0)
    audience_pts = (5 if followers >= 100000 else 4 if followers >= 10000
                    else 3 if followers >= 1000 else 2 if followers >= 100
                    else 1 if followers else 0)
    surface_pts = audience_pts
    surface_reason = f"متابِعون مقاسون {followers}"
    if S["summary"]:
        apps, sessions = _sum_cnt(S, "apps"), _sum_cnt(S, "sessions")
        adv = _sum_cnt(S, "advertisers")
        surface_pts = min(10, audience_pts + min(3, apps)
                          + min(2, max(0, sessions - 2))
                          + min(2, adv // 20))
        surface_reason += (f"، تطبيقات {apps}، جلسات {sessions}، "
                           f"معلنون {adv}")
    add("surface", "حجم سطح الحساب", surface_pts, 10, surface_reason)

    recovery_pts = 0
    recovery_reason = (f"بريد معروف مقنّع {len(S['emails'])}، "
                       f"هاتف معروف {S['phone_count']}")
    if S["summary"]:
        rec = _as_dict(S["summary"].get("recovery"))
        n_e = len(_lst(rec.get("emails_masked")))
        n_p = len(_lst(rec.get("phones_masked")))
        domains = [_domain_of_masked(x)
                   for x in _lst(rec.get("emails_masked"))]
        disposable = sum(1 for d in domains if d in _DISPOSABLE_DOMAINS)
        recovery_pts = (6 if n_e + n_p == 0 else 3 if n_e + n_p == 1
                        else 0) + min(4, disposable * 2) + min(
                            3, _sum_cnt(S, "failed_logins"))
        recovery_reason = (f"وسائل استرداد بريد {n_e}/هاتف {n_p}، "
                           f"مؤقت {disposable}، دخول فاشل "
                           f"{_sum_cnt(S, 'failed_logins')}")
    else:
        recovery_pts = min(10, S["leak_count"] * 2
                           + (3 if S["emails"] and S["phone_known"]
                              else 1 if S["emails"] or S["phone_known"]
                              else 0))
    add("recovery", "سطح الاسترداد والاستهداف", recovery_pts, 10,
        recovery_reason)
    return items


def exposure_score(summary, answers=None, public=None):
    """درجة تعرض /100 بجدول بنود محسوبة من إشارات مقاسة.

    answers تُقبل للتوافق الرجعي ولا تُستعمل: الدرجة من public الغني
    وتحليل الاسم وأرقام summary إن مُرّر. coverage نسبة مجموعات
    الإشارات الحاضرة فعليًا في المدخلات.
    """
    ctx = {"summary": summary if isinstance(summary, dict) else None,
           "public": public if isinstance(public, dict) else None,
           "answers": answers or {}}
    S = _signals(ctx)
    items = _exposure_items(S)
    score = sum(i["points"] for i in items)
    groups = [bool(S["username"]), bool(S["state_raw"] or S["http_status"]),
              bool(S["bio"] or S["texts"]), bool(S["links"]),
              bool(S["emails"] or S["phone_known"]),
              bool(S["fingerprint"]), bool(S["similar"]),
              bool(S["leak_count"] or S["xon_state"]),
              bool(S["avatar"]["url"] or S["avatar"]["sha256"]),
              bool(S["counts"]), bool(S["summary"]),
              bool(S["created_ts"] or S["extra"])]
    coverage = round(sum(groups) / len(groups) * 100)
    grade = ("🔴 تعرّض عالٍ جدًا" if score >= 70 else
             "🟠 تعرّض عالٍ" if score >= 45 else
             "🟡 تعرّض متوسط" if score >= 25 else "🟢 تعرّض منخفض")
    lines = [f"🎯 درجة التعرض: {score}/100 — {grade}",
             _measured_line(S),
             f"📊 تغطية مجموعات الإشارات: {sum(groups)}/{len(groups)} "
             f"({coverage}%)؛ الدرجة مجموع بنود الجدول التالي حرفيًا."]
    for i in sorted(items, key=lambda x: -x["points"]):
        lines.append(f"• {i['name']}: {i['points']}/{i['max']} — "
                     f"{i['reason']} {_bar(i['points'], i['max'])}")
    lines.append(f"🧮 المجموع المحسوب: {'+'.join(str(i['points']) for i in items)}"
                 f" = {score}/100.")
    return {"score": int(score), "items": items, "coverage": coverage,
            "grade": grade, "card": _clean_card("\n".join(lines))}


def _exp(S):
    """exposure_score مع اسم/منصة الحساب حتى لا يضيع تحليل الاسم."""
    pub = dict(S["pub"])
    pub.setdefault("username", S["username"])
    pub.setdefault("platform", S["platform"])
    return exposure_score(S["summary"], None, pub)


# ── توليدات حقيقية: عبارات، هوية، قوائم، PDF ────────────────────────
def _passphrase(words, n_words):
    symbols = "!@#$%&*"
    chosen = [secrets.choice(words) for _ in range(n_words)]
    phrase = "-".join(chosen) + f"-{secrets.randbelow(100):02d}" \
        + secrets.choice(symbols)
    bits = (n_words * math.log2(len(words)) + math.log2(100)
            + math.log2(len(symbols)))
    return phrase, round(bits)


def _alias_candidates(S, count=8):
    base = re.sub(r"[^a-z0-9]", "", S["username"].lower()) or "account"
    seed = S["seed"]
    out = []
    for i in range(count):
        suffix = seed[i * 4:(i + 1) * 4]
        cand = f"{base}.{suffix}" if i % 2 == 0 else f"{base}_{suffix}"
        out.append(cand[:30])
    return out


def _tailored_blocklist(S):
    words = list(_BLOCKLIST_READY)
    for s in S["similar_found"]:
        words.append("@" + s["handle"])
        words.append(s["handle"])
    for link in S["links"]:
        if link["host"]:
            words.append(link["host"])
        if link["final_host"] and link["final_host"] != link["host"]:
            words.append(link["final_host"])
    if S["username"]:
        words += [f"{S['username']} official", f"{S['username']} support",
                  f"دعم {S['username']}", f"توثيق {S['username']}"]
    seen, out = set(), []
    for w in words:
        key = w.strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(w.strip())
    return out


def _make_pdf(title, lines):
    """PDF فعلي بسيط وصحيح البنية (نص ASCII: أسماء وأرقام وبصمات)."""
    def esc(t):
        return (str(t).encode("ascii", "replace").decode("ascii")
                .replace("\\", "\\\\").replace("(", "\\(")
                .replace(")", "\\)"))
    all_lines = [title, ""] + [str(x) for x in lines]
    pages = [all_lines[i:i + 44] for i in range(0, len(all_lines), 44)] \
        or [[title]]
    objects = []

    def add_obj(body):
        objects.append(body if isinstance(body, bytes)
                       else body.encode("ascii", "replace"))
        return len(objects)

    font_id = add_obj("<< /Type /Font /Subtype /Type1 "
                      "/BaseFont /Helvetica >>")
    page_ids = []
    for page in pages:
        stream = ["BT /F1 11 Tf 48 792 Td 15 TL"]
        for line in page:
            stream.append(f"({esc(line[:110])}) Tj T*")
        stream.append("ET")
        data = "\n".join(stream).encode("ascii", "replace")
        content_id = add_obj(b"<< /Length " + str(len(data)).encode()
                             + b" >>\nstream\n" + data + b"\nendstream")
        page_id = add_obj(f"<< /Type /Page /Parent PAGES_ID 0 R "
                          f"/MediaBox [0 0 612 842] /Contents "
                          f"{content_id} 0 R /Resources << /Font "
                          f"<< /F1 {font_id} 0 R >> >> >>")
        page_ids.append(page_id)
    pages_id = add_obj(f"<< /Type /Pages /Kids "
                       f"[{' '.join(str(p) + ' 0 R' for p in page_ids)}] "
                       f"/Count {len(page_ids)} >>")
    objects = [o.replace(b"PAGES_ID", str(pages_id).encode())
               for o in objects]
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root "
            f"{catalog_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


def _report_lines(S, exp=None):
    exp = exp or _exp(S)
    ua = S["ua"]
    lines = [
        f"username: @{S['username'] or '-'}",
        f"platform: {S['platform'] or '-'}",
        f"state: {S['state']} http: {S['http_status']}",
        f"source: {S['source']}",
        f"exposure: {exp['score']}/100 coverage: {exp['coverage']}%",
        f"username length: {ua['length']} digits: {ua['digits']} "
        f"entropy_bits: {ua['entropy_bits']} "
        f"guessability: {ua['guessability']}/100",
        f"bio_chars: {len(S['bio'])} texts: {len(S['texts'])} "
        f"links: {len(S['links'])} mentions: {len(S['mentions'])} "
        f"hashtags: {len(S['hashtags'])}",
        f"emails_masked: {len(S['emails'])} "
        f"phone_known: {S['phone_count']}",
        f"fingerprint_found: {len(S['fp_found'])}/"
        f"{len(S['fingerprint'])} {', '.join(S['fp_found'])}",
        f"similar_found: {len(S['similar_found'])}/"
        f"{len(S['similar'])} "
        f"{', '.join(s['handle'] for s in S['similar_found'])}",
        f"breaches: {S['breach_count']} leak_signals: {S['leak_count']}",
        f"avatar: {S['avatar']['width']}x{S['avatar']['height']} "
        f"sha256: {S['avatar']['sha256'][:32]}",
        f"created: {_fmt_date(S['created_ts'])}",
        f"followers: {S['counts'].get('followers', 0)} "
        f"following: {S['counts'].get('following', 0)} "
        f"posts: {S['counts'].get('posts', 0)}",
        "",
        "exposure items:",
    ]
    lines += [f"- {i['key']}: {i['points']}/{i['max']}"
              for i in exp["items"]]
    lines += ["", "bio links:"]
    lines += [f"- {link['url'] or link['host']} risk={link['risk']} "
              f"final_host={link['final_host']}" for link in S["links"]]
    lines += ["", "masked contacts:"]
    lines += [f"- {e}" for e in S["emails"]]
    lines += [f"- {p}" for p in S["phones"]]
    lines += ["", f"scan_seed_sha256: {S['seed']}",
              f"generated_utc: {_fmt_ts(S['now'])}"]
    return lines



def _is_private(public, account=None):
    for src in (public or {}, account or {}):
        for key in ("is_private", "private"):
            if isinstance(src.get(key), bool):
                return src[key]
    return None


def _suspicious_domain(domain):
    """(درجة اشتباه, أسباب) لنطاق واحد — قواعد معلنة لا صندوق أسود."""
    d = str(domain or "").lower().strip().strip(".")
    if not d:
        return 0, []
    if d in _OFFICIAL_DOMAINS or any(d.endswith("." + o)
                                     for o in _OFFICIAL_DOMAINS):
        return 0, ["رسمي"]
    score, reasons = 0, []
    if d in _SHORTENERS:
        score += 2
        reasons.append("رابط مختصر يخفي الوجهة")
    if d.startswith("xn--") or ".xn--" in d:
        score += 3
        reasons.append("نطاق مُرمّز (punycode) قد يقلّد اسمًا معروفًا")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", d):
        score += 4
        reasons.append("عنوان IP بدل اسم نطاق")
    tld = d.rsplit(".", 1)[-1]
    if tld in _RISKY_TLDS:
        score += 2
        reasons.append(f"امتداد عالي الإساءة (.{tld})")
    hits = [w for w in _SUSPICIOUS_WORDS if w in d]
    if hits:
        score += min(4, len(hits))
        reasons.append("كلمات استدراج: " + "، ".join(hits[:3]))
    if any(w in d for w in _LOOKALIKES):
        score += 4
        reasons.append("يشبه اسم منصة معروفة مع تحريف")
    if d.count("-") >= 2:
        score += 1
        reasons.append("شرطات كثيرة في الاسم")
    if re.search(r"\d{4,}", d):
        score += 1
        reasons.append("أرقام طويلة في الاسم")
    return score, reasons


def _bar(n, top, width=10):
    if top <= 0:
        return "·" * width
    filled = max(1, round(width * n / top)) if n else 0
    return "█" * filled + "·" * (width - filled)



# ── تشفير تقرير (48) ─────────────────────────────────────────────────
def encrypt_report(text):
    """openssl enc AES-256-CBC + PBKDF2 بمفتاح مولّد يُعرض مرة واحدة.

    يرجع (bytes, passphrase) أو (None, سبب عربي) عند تعذر openssl.
    فك التشفير: openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000
    """
    openssl = shutil.which("openssl")
    if not openssl:
        return None, "أداة openssl غير متوفرة على الخادم حاليًا."
    passphrase = "-".join(secrets.token_hex(3) for _ in range(4))
    env = dict(os.environ)
    env["CASTLE2_PW"] = passphrase
    try:
        proc = subprocess.run(
            [openssl, "enc", "-aes-256-cbc", "-salt", "-pbkdf2",
             "-iter", "200000", "-pass", "env:CASTLE2_PW"],
            input=str(text or "").encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"تعذر تشغيل openssl ({type(exc).__name__})."
    if proc.returncode != 0 or not proc.stdout:
        return None, "فشل التشفير على الخادم؛ لم يُنتج أي ملف."
    return proc.stdout, passphrase



# ── أدوات الشبح الأبيض 1-25: أشقاء مقاسة بالرابط فقط ────────────────
def _t01(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    n_words = 7 if exp["score"] >= 45 else 6
    lines = [f"🔑 عبارات مولّدة الآن بعشوائية تشفيرية؛ طولها {n_words} "
             f"كلمات لأن درجة تعرضك المحسوبة {exp['score']}/100، "
             f"وإنتروبيا اسمك {S['ua']['entropy_bits']} بت."]
    for label, words in (("🇾🇪 عربية", _WORDS_AR),
                         ("🇬🇧 إنجليزية", _WORDS_EN),
                         ("🔀 مختلطة", _WORDS_AR + _WORDS_EN)):
        phrase, bits = _passphrase(words, n_words)
        lines.append(f"{label} من قائمة {len(words)} كلمة، قوة {bits} بت:")
        lines.append(f"`{phrase}`")
    lines.append(f"📌 أولوية الاستعمال محسوبة من أسطحك: "
                 f"{len(S['fp_found'])} منصة حاضرة و{len(S['emails'])} "
                 f"بريد مكشوف؛ ابدأ بالبريد ثم المنصات الحاضرة "
                 f"({', '.join(S['fp_found'][:6]) or '0 منصة مقاسة'}).")
    lines += _summary_enrichment(S)
    return _card(1, ctx, S, lines), None


def _t02(ctx):
    S = _signals(ctx)
    hosts = sorted(set(link["final_host"] for link in S["links"]
                       if link["final_host"]))
    entries = len(S["fp_found"]) + len(hosts) + len(S["emails"])
    phrase, bits = _passphrase(_WORDS_AR + _WORDS_EN, 7)
    vault = [f"خزنة @{S['username'] or 'حسابي'} — مداخل محسوبة: "
             f"{entries}"]
    vault += [f"منصة حاضرة: {p}" for p in S["fp_found"]]
    vault += [f"مضيف رابط بايو: {h}" for h in hosts]
    vault += [f"بريد مكشوف مقنّع: {e}" for e in S["emails"]]
    vault += [f"اسم مشابه موجود يراقب: @{s['handle']}"
              for s in S["similar_found"]]
    lines = [f"🗄️ حجم خزنتك المحسوب: {entries} مدخلًا = "
             f"{len(S['fp_found'])} منصة حاضرة + {len(hosts)} مضيف رابط "
             f"+ {len(S['emails'])} بريد مكشوف.",
             f"🔑 عبارة الخزنة الرئيسية المولّدة ({bits} بت):",
             f"`{phrase}`",
             "📋 مداخل الخزنة بالأسماء المقاسة:"]
    lines += [f"• {x}" for x in vault[1:16]] or [
        "• 0 مدخل مقاس؛ الخزنة تبدأ بعبارة رئيسية واحدة ومدخل بريد واحد."]
    lines.append(f"🛡️ ترتيب التأمين بالأرقام: تسريبات {S['leak_count']}، "
                 f"مشابهة موجودة {len(S['similar_found'])}، هاتف مكشوف "
                 f"{S['phone_count']}؛ فعّل تطبيق مصادقة على أول "
                 f"{max(1, min(5, entries))} مداخل في القائمة.")
    lines += _summary_enrichment(S)
    doc = _doc("castle2-vault-map.txt", "\n".join(vault),
               f"خريطة خزنة من {entries} مدخلًا مقاسًا")
    return _card(2, ctx, S, lines), doc


def _email_domain_lines(S):
    lines = []
    for email in S["emails"]:
        domain = _domain_of_masked(email)
        kind = ("مؤقت معروف" if domain in _DISPOSABLE_DOMAINS else
                "قديم شائع" if domain in _OLD_DOMAINS else "عادي")
        lines.append(f"• {email} — نطاق {domain}، تصنيف {kind}، "
                     f"قائمة المؤقت المرجعية {len(_DISPOSABLE_DOMAINS)} "
                     f"نطاقًا.")
    return lines


def _t03(ctx):
    S = _signals(ctx)
    disposable = sum(1 for e in S["emails"]
                     if _domain_of_masked(e) in _DISPOSABLE_DOMAINS)
    score = min(100, disposable * 40 + S["leak_count"] * 10
                + (20 if S["emails"] and S["phone_known"] else 0)
                + (25 if not S["emails"] else 0))
    lines = [f"🛟 درجة خطر الاسترداد المحسوبة: {score}/100 من "
             f"{len(S['emails'])} بريد مكشوف و{S['phone_count']} هاتف "
             f"و{S['leak_count']} إشارة تسريب و{disposable} نطاق مؤقت."]
    lines += _email_domain_lines(S) or [
        "• بريد مكشوف مقاس: 0؛ سطح الاسترداد الظاهر من الرابط = 0 بريد "
        f"و{S['phone_count']} هاتف."]
    lines += _contacts_lines(S)
    aliases = _alias_candidates(S, 6)
    lines.append("✉️ أسماء بريد بديلة مولّدة من اسمك وبصمة الفحص "
                 f"({len(aliases)}): " + "، ".join(aliases))
    lines.append(f"🔐 اختراقات مرتبطة مقاسة: {S['breach_count']}"
                 + (f" ({', '.join(S['breach_list'][:6])})"
                    if S["breach_list"] else "")
                 + f"؛ حالة XON: {S['xon_state'] or '0 حالة ممررة'}.")
    lines += _summary_enrichment(S)
    return _card(3, ctx, S, lines), None


def _t04(ctx):
    S = _signals(ctx)
    domains = [_domain_of_masked(e) for e in S["emails"]]
    disposable = [d for d in domains if d in _DISPOSABLE_DOMAINS]
    old = [d for d in domains if d in _OLD_DOMAINS]
    lines = [f"📭 فحص {len(domains)} نطاق بريد مكشوف ضد "
             f"{len(_DISPOSABLE_DOMAINS)} نطاقًا مؤقتًا معروفًا و"
             f"{len(_OLD_DOMAINS)} نطاقًا قديمًا: مؤقت {len(disposable)}، "
             f"قديم {len(old)}."]
    lines += _email_domain_lines(S)
    if S["created_ts"]:
        age = max(0, int((S["now"] - S["created_ts"]) // 86400))
        lines.append(f"📅 عمر الحساب المقاس: {age} يومًا منذ "
                     f"{_fmt_date(S['created_ts'])}.")
    lines.append(f"🔁 بدائل مولّدة الآن ({6}): "
                 + "، ".join(_alias_candidates(S, 6)))
    lines.append(f"⚠️ إشارات تسريب على البريد/المعرف: {S['leak_count']}، "
                 f"اختراقات {S['breach_count']}.")
    lines += _summary_enrichment(S)
    return _card(4, ctx, S, lines), None


def _t05(ctx):
    S = _signals(ctx)
    hosts = sorted(set(link["final_host"] for link in S["links"]
                       if link["final_host"]))
    edges = (len(S["fp_found"]) + len(hosts) + len(S["similar_found"])
             + len(S["mentions"]))
    lines = [f"🕸️ خريطة ارتباط مقاسة: {edges} حافة = "
             f"{len(S['fp_found'])} منصة حاضرة + {len(hosts)} مضيف رابط "
             f"+ {len(S['similar_found'])} اسم مشابه موجود + "
             f"{len(S['mentions'])} إشارة في النصوص."]
    lines += _fingerprint_lines(S)
    lines.append("🔗 مضيفات مرتبطة بالبايو: "
                 + ("، ".join(hosts[:15]) or "0 مضيف"))
    lines.append("👥 إشارات في البايو/النصوص: "
                 + ("، ".join("@" + m for m in S["mentions"][:12])
                    or "0 إشارة"))
    lines += _similar_lines(S, 8)
    lines += _summary_enrichment(S)
    return _card(5, ctx, S, lines), None


def _app_surface_rows(S):
    rows = []
    for link in S["links"]:
        rows.append((link["risk"] + 2,
                     f"مضيف {link['final_host']} — خطر {link['risk']}، "
                     f"worst {link['worst']}، أعلام {len(link['flags'])}"))
    for plat in S["fp_found"]:
        rows.append((6, f"منصة حاضرة {plat} — حضور مقاس 1"))
    if S["summary"]:
        for app in _dicts(S["summary"].get("apps"))[:30]:
            rows.append((7, f"تطبيق مرتبط {app.get('name')} — "
                            f"أُضيف {_fmt_date(app.get('added_ts'))}"))
    return sorted(rows, key=lambda x: -x[0])


def _t06(ctx):
    S = _signals(ctx)
    rows = _app_surface_rows(S)
    lines = [f"🧩 أسطح خارجية مقاسة: {len(rows)} سطحًا "
             f"({len(S['links'])} رابط بايو + {len(S['fp_found'])} منصة "
             f"حاضرة + {_sum_cnt(S, 'apps')} تطبيق في ملخص ممرر)، "
             f"أعلى خطر {rows[0][0] if rows else 0}."]
    lines += [f"• [{score}] {label}" for score, label in rows[:15]] or [
        f"• 0 سطح خارجي في {len(S['bio'])} حرف بايو و"
        f"{len(S['fingerprint'])} منصة مفحوصة."]
    lines += _link_lines(S, 6)
    lines += _summary_enrichment(S)
    return _card(6, ctx, S, lines), None


def _t07(ctx):
    S = _signals(ctx)
    low = S["joined"].lower()
    hits = [(w, low.count(w.lower())) for w in _LOCATION_WORDS
            if low.count(w.lower())]
    total = sum(c for _w, c in hits)
    summary_loc = 0
    if S["summary"]:
        pm = _as_dict(S["summary"].get("posts_meta"))
        summary_loc = _num(pm.get("with_location")) + _sum_cnt(
            S, "checkins")
    score = min(100, total * 12 + summary_loc * 5
                + len(S["hashtags"]) * 2)
    lines = [f"📍 درجة كشف موقع محسوبة: {score}/100 من {total} ذكر مكان "
             f"في {len(S['joined'])} حرفًا و{summary_loc} بصمة موقع في "
             f"ملخص ممرر و{len(S['hashtags'])} وسمًا."]
    lines.append("🗺️ أماكن مذكورة بعدّها: "
                 + ("، ".join(f"{w}×{c}" for w, c in hits[:12])
                    or "0 ذكر مكان"))
    lines.append("🏷️ وسوم مقاسة: "
                 + ("، ".join("#" + h for h in S["hashtags"][:12])
                    or "0 وسم"))
    if S["created_ts"]:
        lines.append(f"📅 إنشاء الحساب {_fmt_date(S['created_ts'])}؛ "
                     f"عمره {max(0, int((S['now'] - S['created_ts']) // 86400))} يومًا.")
    lines += _summary_enrichment(S)
    return _card(7, ctx, S, lines), None


def _t08(ctx):
    S = _signals(ctx)
    degree = (len(S["emails"]) + S["phone_count"] + len(S["mentions"])
              + len(S["similar_found"]))
    lines = [f"📇 درجة قابلية العثور عليك من جهات مكشوفة: {degree} حافة "
             f"= بريد {len(S['emails'])} + هاتف {S['phone_count']} + "
             f"إشارات {len(S['mentions'])} + مشابهة موجودة "
             f"{len(S['similar_found'])}."]
    lines += _contacts_lines(S)
    lines.append("👥 إشارات نصية: "
                 + ("، ".join("@" + m for m in S["mentions"][:12])
                    or "0"))
    lines += _fingerprint_lines(S)
    if S["summary"]:
        lines.append(f"📊 جهات في ملخص ممرر: "
                     f"{_sum_cnt(S, 'contacts_history')} سجلًا.")
    lines += _summary_enrichment(S)
    return _card(8, ctx, S, lines), None


def _t09(ctx):
    S = _signals(ctx)
    suppress = ([e for e in S["emails"]]
                + ["@" + s["handle"] for s in S["similar_found"]]
                + S["fp_found"])
    lines = [f"🕵️ جهات قابلة للربط مقاسة: {len(suppress)} عنصرًا "
             f"(بريد {len(S['emails'])}، هاتف {S['phone_count']}، "
             f"مشابهة موجودة {len(S['similar_found'])}، منصات حاضرة "
             f"{len(S['fp_found'])})."]
    lines += _contacts_lines(S)
    lines += _similar_lines(S, 8)
    if S["summary"]:
        lines.append(f"📊 سجلات جهات في ملخص ممرر: "
                     f"{_sum_cnt(S, 'contacts_history')}، محظورون "
                     f"{_sum_cnt(S, 'blocked')}.")
    doc = _doc("castle2-contact-suppression.txt",
               "\n".join(suppress) or "0 عناصر مقاسة",
               f"قائمة كتم/مراجعة من {len(suppress)} عنصرًا مقاسًا")
    lines.append(f"📎 ملف مولّد: قائمة مراجعة فيها {len(suppress)} "
                 f"عنصرًا بالأسماء المقاسة أعلاه.")
    lines += _summary_enrichment(S)
    return _card(9, ctx, S, lines), doc


def _t10(ctx):
    S = _signals(ctx)
    user = S["username"] or "username"
    queries = [f'"{user}"', f'"{user}" {S["platform"] or "instagram"}',
               f'site:instagram.com "{user}"',
               f'site:facebook.com "{user}"',
               f'"{user}" email', f'"{user}" phone']
    score = min(100, (35 if S["state"] == "found" else 10)
                + len(S["fp_found"]) * 8 + len(S["similar_found"]) * 6
                + S["ua"]["guessability"] // 3)
    lines = [f"🔎 درجة ظهور بحث محسوبة: {score}/100؛ حالة "
             f"{S['state']}، HTTP {S['http_status']}، خصوصية مقاسة "
             f"{S['private']}, منصات حاضرة {len(S['fp_found'])}."]
    lines += _ua_line(S).split("\n")
    lines.append(f"🧾 استعلامات بحث مولّدة باسمك ({len(queries)}):")
    lines += [f"• {q}" for q in queries]
    lines += _fingerprint_lines(S)
    lines += _summary_enrichment(S)
    return _card(10, ctx, S, lines), None


def _t11(ctx):
    S = _signals(ctx)
    followers = S["counts"].get("followers", 0)
    following = S["counts"].get("following", 0)
    ratio = round(followers / following, 2) if following else followers
    score = min(100, (30 if S["private"] is False else 10
                      if S["state"] == "found" else 5)
                + len(S["emails"]) * 12 + S["phone_count"] * 15
                + len(S["similar_found"]) * 6
                + min(20, followers // 1000))
    lines = [f"✉️ سطح مراسلة/تعليق محسوب: {score}/100؛ متابِعون "
             f"{followers}، متابَعون {following}، نسبة {ratio}، "
             f"حالة {S['state']}، HTTP {S['http_status']}."]
    lines += _contacts_lines(S)
    lines.append("👥 أسماء مشابهة قد تراسل متابِعيك: "
                 + ("، ".join("@" + s["handle"]
                              for s in S["similar_found"][:10])
                    or "0 موجودة"))
    block = _tailored_blocklist(S)
    doc = _doc("castle2-inbound-filter.txt", "\n".join(block),
               f"قائمة تصفية وارد من {len(block)} عنصرًا")
    lines.append(f"📎 ملف تصفية مولّد: {len(block)} عنصرًا، منها "
                 f"{len(S['similar_found'])} اسم مشابه موجود و"
                 f"{len(S['links'])} مضيف رابط.")
    lines += _summary_enrichment(S)
    return _card(11, ctx, S, lines), doc


def _t12(ctx):
    S = _signals(ctx)
    stories = S["counts"].get("stories", _sum_cnt(S, "stories"))
    highlights = S["counts"].get("highlights", _sum_cnt(S, "highlights"))
    posts = S["counts"].get("posts", _sum_cnt(S, "posts"))
    score = min(100, (30 if S["private"] is False else 8)
                + min(30, stories + highlights * 2)
                + len(S["links"]) * 5 + len(S["hashtags"]) * 2)
    lines = [f"⭕ سطح قصص محسوب: {score}/100؛ قصص مقاسة {stories}، "
             f"مميزات {highlights}، منشورات {posts}، روابط بايو "
             f"{len(S['links'])}، حالة {S['state']}."]
    lines.append(f"🖼️ صورة حساب: {S['avatar']['width']}×"
                 f"{S['avatar']['height']}، حدة "
                 f"{S['avatar']['sharpness'] if S['avatar']['sharpness'] is not None else 0}، "
                 f"بصمة {S['avatar']['sha256'][:16] or '0'}.")
    lines.append("🏷️ وسوم ظاهرة: "
                 + ("، ".join("#" + h for h in S["hashtags"][:12])
                    or "0"))
    lines.append(f"👥 جمهور محتمل مقاس: متابِعون "
                 f"{S['counts'].get('followers', 0)}، مشابهة موجودة "
                 f"{len(S['similar_found'])}.")
    lines += _summary_enrichment(S)
    return _card(12, ctx, S, lines), None


def _t13(ctx):
    S = _signals(ctx)
    score = min(100, len(S["mentions"]) * 10 + len(S["hashtags"]) * 5
                + len(S["similar_found"]) * 10
                + S["ua"]["guessability"] // 4)
    review = (["@" + m for m in S["mentions"]]
              + ["@" + s["handle"] for s in S["similar_found"]]
              + ["#" + h for h in S["hashtags"]])
    lines = [f"🏷️ سطح وسم/إشارة محسوب: {score}/100 من "
             f"{len(S['mentions'])} إشارة و{len(S['hashtags'])} وسمًا "
             f"و{len(S['similar_found'])} اسم مشابه موجود."]
    lines += [_ua_line(S)]
    lines.append("📋 عناصر مراجعة بالأسماء: "
                 + ("، ".join(review[:18]) or "0 عنصر"))
    doc = _doc("castle2-tag-review.txt",
               "\n".join(review) or "0 عناصر مقاسة",
               f"قائمة مراجعة وسم من {len(review)} عنصرًا")
    lines.append(f"📎 ملف مولّد فيه {len(review)} عنصر مراجعة.")
    lines += _summary_enrichment(S)
    return _card(13, ctx, S, lines), doc


def _t14(ctx):
    S = _signals(ctx)
    block = _tailored_blocklist(S)
    tailored = len(block) - len(_BLOCKLIST_READY)
    lines = [f"🚫 قائمة حظر مولّدة فعليًا: {len(block)} عنصرًا = "
             f"{len(_BLOCKLIST_READY)} جاهزًا + {tailored} مخصصًا من "
             f"{len(S['similar_found'])} اسم مشابه و{len(S['links'])} "
             f"مضيف رابط واسم @{S['username'] or '—'}."]
    lines.append("🧾 أول 18 عنصرًا: " + "، ".join(block[:18]))
    lines.append("🎯 عناصر مخصصة لك: "
                 + ("، ".join(block[len(_BLOCKLIST_READY):][:14])
                    or "0 عنصر مخصص في المدخلات"))
    doc = _doc("castle2-blocklist.txt", "\n".join(block),
               f"قائمة حظر تعليقات من {len(block)} عنصرًا")
    lines.append(f"📎 الملف المرفق يحمل العناصر الـ{len(block)} كاملة، "
                 f"حجمه {len(chr(10).join(block).encode('utf-8'))} بايت.")
    lines += _summary_enrichment(S)
    return _card(14, ctx, S, lines), doc


def _t15(ctx):
    S = _signals(ctx)
    fields = _keyword_counts(S, _FIELD_WORDS)
    top_label, top_count, top_hits = fields[0]
    field_words = {
        "security": ["اختراق حسابك", "استرجاع حساب مضمون", "فك حظر فوري",
                     "توثيق فوري", "زيادة حماية مدفوعة", "دعم أمني رسمي"],
        "commerce": ["خصم 90%", "الدفع عند الاستلام وهمي", "تحويل عربون",
                     "متجر بديل رسمي", "عرض اليوم فقط"],
        "tech": ["تحميل برو مجانا", "كراك مدفوع", "نسخة مهكرة",
                 "مفتاح تفعيل مجاني", "تحديث خارج المتجر"],
        "sport": ["تذاكر مضمونة", "رهان مضمون", "بث مدفوع مجانا",
                  "توقع نتيجة مضمون"],
        "education": ["شهادة مضمونة", "تسريب امتحان", "حل واجب مدفوع",
                      "دورة مسربة"],
        "media": ["مشاهدات مضمونة", "شراء متابعين", "حقوق نشر",
                  "قناة بديلة رسمية"],
    }
    block = _tailored_blocklist(S) + field_words.get(top_label, [])
    block = list(dict.fromkeys(block))
    lines = [f"🎯 مجال مستنتج من نصوص مقاسة: {top_label} بعدد "
             f"{top_count} ذكرًا في {len(S['joined'])} حرفًا."]
    lines.append("📊 عدّ المجالات: "
                 + "، ".join(f"{label}={count}"
                             for label, count, _h in fields))
    lines.append("🔤 كلمات المجال المطابقة: "
                 + ("، ".join(f"{w}×{c}" for w, c in top_hits[:10])
                    or "0 مطابقة؛ القائمة من الاسم والروابط والمشابهة"))
    lines.append(f"🚫 قائمة مجال مولّدة: {len(block)} عنصرًا، منها "
                 f"{len(field_words.get(top_label, []))} خاصة بالمجال.")
    doc = _doc("castle2-field-blocklist.txt", "\n".join(block),
               f"قائمة حظر مجال {top_label} من {len(block)} عنصرًا")
    lines.append(f"📎 ملف مرفق بـ{len(block)} عنصرًا كاملًا.")
    lines += _summary_enrichment(S)
    return _card(15, ctx, S, lines), doc


def _t16(ctx):
    S = _signals(ctx)
    messaging = [p for p in S["fp_found"] if p.lower() in (
        "telegram", "whatsapp", "signal", "messenger", "discord",
        "تيليجرام", "واتساب", "سيغنال")]
    domains = _lst((S["summary"] or {}).get("message_domains"))
    suspicious = [(d, c) for d, c in domains
                  if _suspicious_domain(d)[0] >= 4]
    score = min(100, len(messaging) * 15 + len(S["links"]) * 6
                + len(S["similar_found"]) * 8 + len(suspicious) * 10
                + S["phone_count"] * 12)
    lines = [f"💬 سطح رسائل/مجموعات محسوب: {score}/100؛ منصات مراسلة "
             f"حاضرة {len(messaging)} ({', '.join(messaging) or '0'})، "
             f"روابط {len(S['links'])}، مشابهة موجودة "
             f"{len(S['similar_found'])}، نطاقات رسائل مشبوهة "
             f"{len(suspicious)}."]
    if S["summary"]:
        lines.append(f"📊 رسائل ملخص ممرر: محادثات "
                     f"{_sum_cnt(S, 'conversations')}، رسائل "
                     f"{_sum_cnt(S, 'messages')}، نطاقات "
                     f"{_sum_cnt(S, 'message_domains')}.")
        lines += [f"• نطاق مشبوه {d}×{c}، اشتباه "
                  f"{_suspicious_domain(d)[0]}" for d, c in suspicious[:8]]
    lines += _link_lines(S, 6)
    block = _tailored_blocklist(S)
    doc = _doc("castle2-message-filter.txt", "\n".join(block),
               f"قائمة تصفية رسائل من {len(block)} عنصرًا")
    lines.append(f"📎 ملف تصفية مولّد: {len(block)} عنصرًا.")
    lines += _summary_enrichment(S)
    return _card(16, ctx, S, lines), doc


def _t17(ctx):
    S = _signals(ctx)
    sensitive = _keyword_counts(S, _SENSITIVE_WORDS)
    pages = _dicts((S["summary"] or {}).get("pages_groups_admin"))
    score = min(100, sum(c for _l, c, _h in sensitive) * 8
                + len(S["fp_found"]) * 6 + len(pages) * 4)
    lines = [f"👥 سطح عضويات محسوب: {score}/100؛ منصات حاضرة "
             f"{len(S['fp_found'])}/{len(S['fingerprint'])}، صفحات/"
             f"مجموعات في ملخص ممرر {len(pages)}، ذكريات حساسة "
             f"{sum(c for _l, c, _h in sensitive)}."]
    lines.append("📊 فئات حساسة بعدّها: "
                 + "، ".join(f"{label}={count}"
                             for label, count, _h in sensitive))
    lines += [f"• {p.get('name')} — نوع {p.get('kind') or '—'}، "
              f"دور {p.get('role') or '—'}" for p in pages[:10]]
    lines += _fingerprint_lines(S)
    lines += _summary_enrichment(S)
    return _card(17, ctx, S, lines), None


def _t18(ctx):
    S = _signals(ctx)
    fields = _keyword_counts(S, _FIELD_WORDS)
    interests = _lst((S["summary"] or {}).get("ad_interests"))
    advertisers = _lst((S["summary"] or {}).get("advertisers"))
    lines = [f"🎯 بصمة اهتمامات مقاسة من {len(S['joined'])} حرفًا: "
             f"أعلى مجال {fields[0][0]}={fields[0][1]}، وسوم "
             f"{len(S['hashtags'])}، اهتمامات ملخص {len(interests)}، "
             f"معلنون {len(advertisers)}."]
    lines.append("📊 ترتيب المجالات: "
                 + "، ".join(f"{label}={count}"
                             for label, count, _h in fields))
    lines.append("🏷️ وسوم: "
                 + ("، ".join("#" + h for h in S["hashtags"][:15])
                    or "0"))
    if interests:
        lines.append("📌 اهتمامات مسماة: " + "، ".join(interests[:15]))
    if advertisers:
        lines.append("📣 معلنون مسمون: " + "، ".join(advertisers[:10]))
    lines += _summary_enrichment(S)
    return _card(18, ctx, S, lines), None


def _t19(ctx):
    S = _signals(ctx)
    avatar = S["avatar"]
    meta = {"username": S["username"], "platform": S["platform"],
            "state": S["state"], "http_status": S["http_status"],
            "created": _fmt_date(S["created_ts"]),
            "avatar_width": avatar["width"],
            "avatar_height": avatar["height"],
            "avatar_sha256": avatar["sha256"],
            "avatar_sharpness": avatar["sharpness"],
            "bio_chars": len(S["bio"]), "links": len(S["links"]),
            "extra_fields": sorted(S["extra"].keys())[:20],
            "counts": S["counts"]}
    payload = json.dumps(meta, ensure_ascii=False, indent=1,
                         sort_keys=True)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    lines = [f"🖼️ بيانات وصفية مقاسة: صورة {avatar['width']}×"
             f"{avatar['height']}، حدة "
             f"{avatar['sharpness'] if avatar['sharpness'] is not None else 0}، "
             f"بصمة {avatar['sha256'][:24] or '0'}، حقول إضافية "
             f"{len(S['extra'])}، إنشاء {_fmt_date(S['created_ts'])}."]
    lines.append("🧾 حقول إضافية مسماة: "
                 + ("، ".join(sorted(S["extra"].keys())[:15]) or "0"))
    lines.append(f"📊 عدّادات ملف: "
                 + ("، ".join(f"{k}={v}" for k, v in S["counts"].items())
                    or "0 عدّاد"))
    lines.append(f"🔏 بصمة سجل البيانات الوصفية: sha256:{digest}")
    doc = _doc("castle2-metadata-record.json", payload,
               "سجل بيانات وصفية مقاسة مقنّع")
    lines.append(f"📎 ملف JSON مولّد حجمه "
                 f"{len(payload.encode('utf-8'))} بايت.")
    lines += _summary_enrichment(S)
    return _card(19, ctx, S, lines), doc


def _redacted_text(S):
    text = S["joined"]
    counts = {"بريد": 0, "هاتف": 0, "IP": 0, "رابط": 0}
    text, counts["بريد"] = _EMAIL_RE.subn(
        lambda m: _mask_email(m.group(0)), text)
    text, counts["IP"] = _IP_RE.subn(
        lambda m: _mask_ip(m.group(0)), text)

    def phone_sub(m):
        if len(re.sub(r"\D", "", m.group(0))) >= 9:
            counts["هاتف"] += 1
            return _mask_phone(m.group(0))
        return m.group(0)
    text = _PHONE_RE.sub(phone_sub, text)
    text, counts["رابط"] = _URL_RE.subn(
        lambda m: _clean_url(m.group(0)), text)
    return text, counts


def _t20(ctx):
    S = _signals(ctx)
    redacted, counts = _redacted_text(S)
    total = sum(counts.values())
    lines = [f"🔍 فحص قبل مشاركة على {len(S['joined'])} حرفًا: "
             f"{total} موضعًا حساسًا = "
             + "، ".join(f"{k} {v}" for k, v in counts.items())
             + f"، إشارات {len(S['mentions'])}، وسوم "
               f"{len(S['hashtags'])}."]
    lines += [f"• {f['kind']} عند حرف {f['offset']} بطول {f['length']}: "
              f"{f['masked']}" for f in S["findings"][:12]] or [
        "• مواضع حساسة مقاسة: 0 في النصوص الممررة."]
    doc = _doc("castle2-redacted-share.txt",
               redacted or "0 نص مقاس",
               f"نسخة مقنّعة، {total} موضعًا عولج")
    lines.append(f"📎 نسخة مقنّعة مولّدة: {len(redacted)} حرفًا بعد "
                 f"معالجة {total} موضعًا.")
    lines += _summary_enrichment(S)
    return _card(20, ctx, S, lines), doc


def _t21(ctx):
    S = _signals(ctx)
    avatar = S["avatar"]
    lines = [f"👁️ سطح نصي مقاس: {len(S['findings'])} موضعًا حساسًا في "
             f"{len(S['joined'])} حرفًا؛ صورة {avatar['width']}×"
             f"{avatar['height']}، حدة "
             f"{avatar['sharpness'] if avatar['sharpness'] is not None else 0}."]
    lines += [f"• {f['kind']} إزاحة {f['offset']} طول {f['length']}: "
              f"{f['masked']}" for f in S["findings"][:15]] or [
        "• مواضع بريد/هاتف/IP/رابط مقاسة: 0."]
    lines += _contacts_lines(S)
    lines.append(f"🔤 اسم {S['ua']['length']} حرفًا، بايو "
                 f"{len(S['bio'])} حرفًا، نصوص {len(S['texts'])}، "
                 f"إشارات {len(S['mentions'])}، وسوم "
                 f"{len(S['hashtags'])}.")
    lines += _summary_enrichment(S)
    return _card(21, ctx, S, lines), None


def _t22(ctx):
    S = _signals(ctx)
    redacted, counts = _redacted_text(S)
    width, height = S["avatar"]["width"], S["avatar"]["height"]
    zones = []
    if width and height:
        for row in range(3):
            for col in range(3):
                zones.append(f"منطقة {row * 3 + col + 1}: x="
                             f"{col * width // 3}-{((col + 1) * width) // 3}، "
                             f"y={row * height // 3}-{((row + 1) * height) // 3}")
    mask_map = [f"خريطة تمويه @{S['username'] or '-'}",
                f"مواضع: {len(S['findings'])}"]
    mask_map += [f"{f['kind']} offset={f['offset']} len={f['length']} "
                 f"{f['masked']}" for f in S["findings"]]
    mask_map += zones
    mask_map += ["", redacted]
    lines = [f"🎭 خريطة تمويه مولّدة: {len(S['findings'])} موضعًا "
             f"حساسًا، معالجات "
             + "، ".join(f"{k} {v}" for k, v in counts.items())
             + f"، مناطق صورة {len(zones)} من أبعاد {width}×{height}."]
    lines += [f"• {f['kind']} عند {f['offset']} بطول {f['length']}: "
              f"{f['masked']}" for f in S["findings"][:12]] or [
        "• مواضع تمويه نصية مقاسة: 0؛ خريطة المناطق في الملف."]
    if zones:
        lines.append("🧩 مناطق الصورة التسع: " + "؛ ".join(zones[:3])
                     + " …")
    doc = _doc("castle2-mask-map.txt", "\n".join(mask_map),
               f"خريطة تمويه من {len(S['findings'])} موضعًا")
    lines.append(f"📎 ملف خريطة وتمويه حجمه "
                 f"{len(chr(10).join(mask_map).encode('utf-8'))} بايت.")
    lines += _summary_enrichment(S)
    return _card(22, ctx, S, lines), doc


def _t23(ctx):
    S = _signals(ctx)
    aliases = _alias_candidates(S, 8)
    phrase, bits = _passphrase(_WORDS_EN, 6)
    color = "#" + S["seed"][:6]
    initials = "".join(w[0] for w in re.split(r"[._\-\s]+",
                                              S["username"]) if w)[:3].upper() \
        or "HA"
    scored = [(a, _username_analysis(a)) for a in aliases]
    lines = [f"🎭 هوية بديلة مولّدة من بصمة فحصك {S['seed'][:12]}: "
             f"{len(aliases)} اسمًا مرشحًا، لون صورة {color}، أحرف "
             f"أولى {initials}."]
    lines += [f"• @{a} — طول {ua['length']}، إنتروبيا "
              f"{ua['entropy_bits']} بت، قابلية تخمين "
              f"{ua['guessability']}/100" for a, ua in scored]
    lines.append(f"✉️ صيغ بريد بديلة: "
                 + "، ".join(a + "+sub" for a in aliases[:4]))
    lines.append(f"🔑 عبارة اشتراكات مولّدة ({bits} بت): `{phrase}`")
    lines.append(f"📏 مقارنة باسمك الحالي: طول {S['ua']['length']}، "
                 f"قابلية تخمين {S['ua']['guessability']}/100، منصات "
                 f"حاضرة باسمه {len(S['fp_found'])}.")
    doc = _doc("castle2-alternative-identity.txt",
               "\n".join([f"color {color}", f"initials {initials}"]
                         + aliases),
               f"هوية بديلة من {len(aliases)} اسمًا مولّدًا")
    lines += _summary_enrichment(S)
    return _card(23, ctx, S, lines), doc


def _t24(ctx):
    S = _signals(ctx)
    trackers = []
    for link in S["links"]:
        blob = (link["url"] + " " + link["final_host"]).lower()
        hits = [w for w in _TRACKER_WORDS if w in blob]
        shortener = link["host"] in _SHORTENERS
        if hits or shortener or link["risk"] >= 5:
            trackers.append((link, hits, shortener))
    adv = _sum_cnt(S, "advertisers")
    interests = _sum_cnt(S, "ad_interests")
    score = min(100, len(trackers) * 15 + len(S["fp_found"]) * 5
                + min(30, adv // 5 + interests))
    lines = [f"🎯 سطح تتبع محسوب: {score}/100؛ روابط متعقبة/مختصرة "
             f"{len(trackers)}/{len(S['links'])}، منصات حاضرة "
             f"{len(S['fp_found'])}، معلنون ملخص {adv}، اهتمامات "
             f"{interests}."]
    lines += [f"• {link['final_host']} — خطر {link['risk']}، مؤشرات: "
              f"{', '.join(hits) or '0'}، مختصر {1 if shortener else 0}"
              for link, hits, shortener in trackers[:10]] or [
        f"• روابط متعقبة مقاسة: 0 من {len(S['links'])} رابطًا."]
    lines.append(f"🧾 وسطاء إلغاء تتبع بروابط رسمية: {len(_BROKERS)} "
                 f"جهة؛ أول 5: "
                 + "، ".join(name for name, _u, _a in _BROKERS[:5]))
    lines += _summary_enrichment(S)
    return _card(24, ctx, S, lines), None


def _t25(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    report = _report_lines(S, exp)
    pdf = _make_pdf("Castle2 privacy card", report)
    digest = hashlib.sha256(pdf).hexdigest()
    lines = [f"🪪 بطاقة خصوصية مولّدة PDF فعليًا: {len(pdf)} بايت، "
             f"درجة تعرض {exp['score']}/100، تغطية إشارات "
             f"{exp['coverage']}%.",
             f"🔏 بصمة ملف PDF: sha256:{digest}",
             f"👤 @{S['username'] or '—'} — {S['platform'] or 'منصة 0'}، "
             f"حالة {S['state']}، HTTP {S['http_status']}، إنشاء "
             f"{_fmt_date(S['created_ts'])}."]
    lines += [f"• {i['name']}: {i['points']}/{i['max']} — {i['reason']}"
              for i in exp["items"]]
    lines += _summary_enrichment(S)
    doc = _doc("castle2-privacy-card.pdf", pdf,
               f"بطاقة خصوصية PDF، درجة {exp['score']}/100")
    return _card(25, ctx, S, lines), doc


# ── أدوات الشبح الأحمر 26-50: أشقاء مقاسة بالرابط فقط ───────────────
def _set_diff_lines(label, new_set, old_set):
    added = sorted(set(new_set) - set(old_set))
    removed = sorted(set(old_set) - set(new_set))
    return [f"{label}: {len(old_set)} ← {len(new_set)}، جديدة "
            f"{len(added)} ({', '.join(added[:10]) or '0'})، مختفية "
            f"{len(removed)} ({', '.join(removed[:10]) or '0'})."]


def _device_names(s):
    names = {d["name"] for d in _dicts((s or {}).get("devices"))
             if d.get("name")}
    names |= {x["device"] for x in _dicts((s or {}).get("logins"))
              if x.get("device")}
    return names


def _countries(s):
    return {x["country"] for x in _dicts((s or {}).get("logins"))
            if x.get("country")}


def _t26(ctx):
    S = _signals(ctx)
    lines = []
    if S["summary"] and S["prev"]:
        lines.append("🔀 فرق ملخصين ممررين بأرقامهما الحقيقية:")
        lines += _set_diff_lines("📱 أجهزة", _device_names(S["summary"]),
                                 _device_names(S["prev"]))
        lines += _set_diff_lines("🌍 دول دخول", _countries(S["summary"]),
                                 _countries(S["prev"]))
        for key, label in (("sessions", "جلسات"), ("apps", "تطبيقات"),
                           ("followers", "متابِعون"),
                           ("advertisers", "معلنون")):
            lines.append(f"• {label}: {_sum_cnt(S, key, 'prev')} ← "
                         f"{_sum_cnt(S, key)} "
                         f"({_sum_cnt(S, key) - _sum_cnt(S, key, 'prev'):+d})")
    hosts = set(link["final_host"] for link in S["links"]
                if link["final_host"])
    lines.append(f"🧬 فرق أسطح الرابط الآن: منصات حاضرة "
                 f"{len(S['fp_found'])}، غائبة {len(S['fp_absent'])}، "
                 f"غير محسومة {len(S['fp_unknown'])}، مضيفات بايو "
                 f"{len(hosts)}، مشابهة موجودة {len(S['similar_found'])}.")
    lines += _set_diff_lines("🌐 مضيفات بايو مقابل منصات حاضرة",
                             hosts, set(p.lower() for p in S["fp_found"]))
    lines += _fingerprint_lines(S)
    lines += _similar_lines(S, 8)
    lines += _summary_enrichment(S)
    return _card(26, ctx, S, lines), None


def _t27(ctx):
    S = _signals(ctx)
    lines = []
    if S["summary"] and S["prev"]:
        for label, key in (("📧 بريد استرداد", "emails_masked"),
                           ("📱 هاتف استرداد", "phones_masked")):
            new_set = set(_lst(_as_dict(S["summary"].get("recovery"))
                               .get(key)))
            old_set = set(_lst(_as_dict(S["prev"].get("recovery"))
                               .get(key)))
            lines += _set_diff_lines(label, new_set, old_set)
    score = min(100, S["leak_count"] * 10 + len(S["emails"]) * 10
                + S["phone_count"] * 15
                + (25 if not S["emails"] and not S["phone_known"] else 0))
    lines.append(f"🛟 سطح استرداد ظاهر محسوب: {score}/100؛ بريد مكشوف "
                 f"{len(S['emails'])}، هاتف {S['phone_count']}، "
                 f"تسريبات {S['leak_count']}، اختراقات "
                 f"{S['breach_count']}.")
    lines += _contacts_lines(S)
    lines.append("🔁 أسماء تدوير مولّدة: "
                 + "، ".join(_alias_candidates(S, 6)))
    lines.append(f"📬 مصادر تسريب مسماة: "
                 f"{', '.join(S['leak_sources'][:10]) or '0 مصدر'}؛ "
                 f"حالة XON {S['xon_state'] or '0'}.")
    lines += _summary_enrichment(S)
    return _card(27, ctx, S, lines), None


def _security_events(S):
    events = []
    if S["created_ts"]:
        events.append((S["created_ts"], "إنشاء حساب مقاس"))
    summary = S["summary"] or {}
    for x in _dicts(summary.get("logins")):
        if _ts(x.get("ts")):
            events.append((_ts(x.get("ts")),
                           f"دخول {x.get('country') or '—'} / "
                           f"{x.get('device') or '—'}"))
    for x in _dicts(summary.get("failed_logins")):
        if _ts(x.get("ts")):
            events.append((_ts(x.get("ts")),
                           f"دخول فاشل {x.get('country') or '—'}"))
    for x in _dicts(summary.get("profile_changes")):
        if _ts(x.get("ts")):
            events.append((_ts(x.get("ts")),
                           f"تغيير {x.get('field') or 'ملف'}"))
    return sorted(events)


def _t28(ctx):
    S = _signals(ctx)
    events = _security_events(S)
    lines = [f"🕰️ خط زمني من أحداث مقاسة: {len(events)} حدثًا مؤرخًا، "
             f"إشارات فحص حالية {len(_surfaces_ranked(S))} سطحًا، "
             f"تسريبات {S['leak_count']}."]
    lines += [f"• {_fmt_ts(ts)} — {label}"
              for ts, label in events[-15:]]
    lines.append(f"• {_fmt_ts(S['now'])} — فحص رابط: حالة {S['state']}، "
                 f"HTTP {S['http_status']}، منصات حاضرة "
                 f"{len(S['fp_found'])}، مشابهة موجودة "
                 f"{len(S['similar_found'])}.")
    lines.append("⚠️ أعلى أسطح الآن: "
                 + ("؛ ".join(f"{label} [{score}]"
                              for score, label in _surfaces_ranked(S)[:6])
                    or "0 سطح"))
    if S["breach_list"]:
        lines.append("🔓 اختراقات مسماة: "
                     + "، ".join(S["breach_list"][:10]))
    lines += _summary_enrichment(S)
    return _card(28, ctx, S, lines), None


def _haversine_km(a, b):
    lat1, lon1 = map(math.radians, a)
    lat2, lon2 = map(math.radians, b)
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = (math.sin(dlat / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2)
    return 6371 * 2 * math.asin(min(1, math.sqrt(h)))


def _t29(ctx):
    S = _signals(ctx)
    logins = [x for x in _dicts((S["summary"] or {}).get("logins"))
              if _ts(x.get("ts")) and x.get("country")]
    logins.sort(key=lambda x: _ts(x.get("ts")))
    jumps = []
    for prev_login, cur in zip(logins, logins[1:]):
        a = _COUNTRIES.get(str(prev_login["country"]).strip().lower())
        b = _COUNTRIES.get(str(cur["country"]).strip().lower())
        hours = max(0.01, (_ts(cur.get("ts"))
                           - _ts(prev_login.get("ts"))) / 3600)
        if a and b and prev_login["country"] != cur["country"]:
            km = _haversine_km(a, b)
            jumps.append((km / hours, km, hours,
                          prev_login["country"], cur["country"]))
    jumps.sort(reverse=True)
    low = S["joined"].lower()
    places = [(w, low.count(w.lower())) for w in _LOCATION_WORDS
              if low.count(w.lower())]
    lines = [f"✈️ تشتت جغرافي مقاس: دخولات مؤرخة بدولة {len(logins)}، "
             f"قفزات دول محسوبة {len(jumps)}، أماكن مذكورة "
             f"{sum(c for _w, c in places)}، منصات حاضرة "
             f"{len(S['fp_found'])}."]
    lines += [f"• {a} ← {b}: {km:.0f} كم خلال {hours:.1f} ساعة = "
              f"{speed:.0f} كم/ساعة"
              for speed, km, hours, a, b in jumps[:8]]
    lines.append("🗺️ أماكن في نصوصك بعدّها: "
                 + ("، ".join(f"{w}×{c}" for w, c in places[:12])
                    or "0 مكان"))
    lines += _fingerprint_lines(S)
    lines += _summary_enrichment(S)
    return _card(29, ctx, S, lines), None


def _t30(ctx):
    S = _signals(ctx)
    stamps = [ts for ts, _label in _security_events(S)]
    if S["created_ts"]:
        stamps.append(S["created_ts"])
    hours = [datetime.fromtimestamp(ts, tz=timezone.utc).hour
             for ts in stamps]
    bins = [sum(1 for h in hours if start <= h < start + 6)
            for start in (0, 6, 12, 18)]
    night = bins[0]
    share = round(night / len(hours) * 100) if hours else 0
    lines = [f"🌙 توزيع أوقات مقاسة UTC: {len(hours)} ختمًا زمنيًا؛ "
             f"00-06={bins[0]}، 06-12={bins[1]}، 12-18={bins[2]}، "
             f"18-24={bins[3]}؛ حصة الليل {share}%."]
    lines.append("🕐 ساعات فردية بعدّها: "
                 + ("، ".join(f"{h:02d}×{c}" for h, c in
                              sorted(Counter(hours).items()))
                    or "0 ختم"))
    lines.append(f"📅 فحص الآن {_fmt_ts(S['now'])}؛ إنشاء "
                 f"{_fmt_date(S['created_ts'])}؛ حالة {S['state']}، "
                 f"HTTP {S['http_status']}.")
    if S["summary"]:
        lines.append(f"📊 دخولات ملخص {_sum_cnt(S, 'logins')}، فاشلة "
                     f"{_sum_cnt(S, 'failed_logins')}، جلسات "
                     f"{_sum_cnt(S, 'sessions')}.")
    lines += _summary_enrichment(S)
    return _card(30, ctx, S, lines), None


def _t31(ctx):
    S = _signals(ctx)
    changes = _dicts((S["summary"] or {}).get("profile_changes"))
    devices = _device_names(S["summary"]) if S["summary"] else set()
    surfaces = _surfaces_ranked(S)
    score = min(100, len(changes) * 8 + len(devices) * 6
                + len(S["fp_found"]) * 5 + S["leak_count"] * 8)
    lines = [f"📱 خطر أجهزة/أسطح جديدة محسوب: {score}/100؛ تغييرات ملف "
             f"مقاسة {len(changes)}، أجهزة مسماة {len(devices)}، منصات "
             f"حاضرة {len(S['fp_found'])}، تسريبات {S['leak_count']}."]
    lines += [f"• {_fmt_date(x.get('ts'))} تغيير {x.get('field') or '—'}: "
              f"{x.get('old') or '—'} ← {x.get('new') or '—'}"
              for x in changes[-8:]]
    lines.append("🧾 أجهزة مسماة: "
                 + ("، ".join(sorted(devices)[:12]) or "0 جهاز مسمى"))
    lines.append("⚠️ أسطح إلغاء مرتبة: "
                 + ("؛ ".join(f"{label} [{s}]"
                              for s, label in surfaces[:8]) or "0 سطح"))
    lines.append(f"🖼️ بصمة صورة حالية {S['avatar']['sha256'][:24] or '0'}، "
                 f"أبعاد {S['avatar']['width']}×{S['avatar']['height']}.")
    lines += _summary_enrichment(S)
    return _card(31, ctx, S, lines), None


def _t32(ctx):
    S = _signals(ctx)
    failed = _sum_cnt(S, "failed_logins")
    score = min(100, failed * 6 + S["leak_count"] * 12
                + S["ua"]["guessability"] // 2
                + len(S["similar_found"]) * 6)
    lines = [f"🚪 ضغط محاولات/حشو بيانات محسوب: {score}/100؛ دخول فاشل "
             f"مقاس {failed}، تسريبات {S['leak_count']}، قابلية تخمين "
             f"الاسم {S['ua']['guessability']}/100، مشابهة موجودة "
             f"{len(S['similar_found'])}."]
    lines += [_ua_line(S)]
    lines.append(f"🔓 اختراقات {S['breach_count']}"
                 + (f": {', '.join(S['breach_list'][:8])}"
                    if S["breach_list"] else "")
                 + f"؛ مصادر تسريب {len(S['leak_sources'])}.")
    lines.append("🧱 عتبات قفل مولّدة لحسابك: تنبيه عند 3 محاولات، "
                 "تأخير عند 5، قفل مؤقت عند 10، مراجعة جلسات عند 20.")
    lines += _summary_enrichment(S)
    return _card(32, ctx, S, lines), None


def _t33(ctx):
    S = _signals(ctx)
    alerts = []
    if S["leak_count"]:
        alerts.append((10, f"تسريبات بعدد {S['leak_count']}"))
    for s in S["similar_found"]:
        alerts.append((round(5 + s["similarity"] * 5),
                       f"اسم مشابه @{s['handle']} بتشابه "
                       f"{s['similarity']:.0%}"))
    for link in S["links"]:
        if link["risk"] >= 5:
            alerts.append((link["risk"],
                           f"رابط خطر {link['final_host']}"))
    if S["emails"]:
        alerts.append((8, f"بريد مكشوف {S['emails'][0]}"))
    if S["phone_known"]:
        alerts.append((8, "هاتف مكشوف الوجود"))
    alerts.sort(key=lambda x: -x[0])
    feed = [f"تنبيهات @{S['username'] or '-'} — {_fmt_ts(S['now'])}"]
    feed += [f"[{score}] {label}" for score, label in alerts]
    lines = [f"🔔 تنبيهات مولّدة من إشارات مقاسة: {len(alerts)} تنبيهًا، "
             f"أعلاها خطورة {alerts[0][0] if alerts else 0}، أحداث "
             f"مؤرخة {len(_security_events(S))}."]
    lines += [f"• [{score}] {label}" for score, label in alerts[:15]] or [
        f"• تنبيهات عالية مقاسة: 0؛ حالة {S['state']}، HTTP "
        f"{S['http_status']}، منصات حاضرة {len(S['fp_found'])}."]
    doc = _doc("castle2-security-alerts.txt", "\n".join(feed),
               f"سجل تنبيهات من {len(alerts)} إشارة")
    lines.append(f"📎 ملف سجل تنبيهات فيه {len(alerts)} تنبيهًا مؤرخًا "
                 f"بزمن الفحص.")
    lines += _summary_enrichment(S)
    return _card(33, ctx, S, lines), doc


def _t34(ctx):
    S = _signals(ctx)
    rows = _app_surface_rows(S)
    revoke = [label for _score, label in rows]
    lines = [f"⚠️ تطبيقات/أسطح خطرة مرتبة: {len(rows)} سطحًا، أعلى خطر "
             f"{rows[0][0] if rows else 0}، تطبيقات ملخص "
             f"{_sum_cnt(S, 'apps')}، روابط {len(S['links'])}، منصات "
             f"حاضرة {len(S['fp_found'])}."]
    lines += [f"{i}. [{score}] {label}"
              for i, (score, label) in enumerate(rows[:15], 1)] or [
        "1. أسطح خطرة مقاسة: 0 في الروابط والمنصات والملخص الممرر."]
    doc = _doc("castle2-revoke-order.txt",
               "\n".join(revoke) or "0 أسطح مقاسة",
               f"ترتيب إلغاء من {len(revoke)} سطحًا")
    lines.append(f"📎 ملف ترتيب إلغاء فيه {len(revoke)} سطحًا بالأسماء.")
    lines += _summary_enrichment(S)
    return _card(34, ctx, S, lines), doc


def _t35(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    surfaces = _surfaces_ranked(S)
    total_signals = (len(S["links"]) + len(S["fp_found"])
                     + len(S["similar_found"]) + len(S["emails"])
                     + S["phone_count"] + S["leak_count"]
                     + len(S["mentions"]) + len(S["hashtags"]))
    lines = [f"🗺️ سطح هجوم عام محسوب: {total_signals} إشارة مكشوفة، "
             f"درجة تعرض {exp['score']}/100، أسطح مرتبة "
             f"{len(surfaces)}."]
    lines += [f"• {i['name']}: {i['points']}/{i['max']} — {i['reason']}"
              for i in exp["items"]]
    lines.append("🎯 أعلى الأسطح بالأسماء: "
                 + ("؛ ".join(f"{label} [{score}]"
                              for score, label in surfaces[:10])
                    or "0 سطح"))
    lines += _summary_enrichment(S)
    return _card(35, ctx, S, lines), None


def _t36(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    lines = [f"🎯 درجة تعرضك من جدول إشارات مقاسة: {exp['score']}/100 — "
             f"{exp['grade']}، تغطية مجموعات {exp['coverage']}%.",
             _ua_line(S)]
    lines += [f"• {i['name']}: {i['points']}/{i['max']} — {i['reason']} "
              f"{_bar(i['points'], i['max'])}" for i in exp["items"]]
    lines.append("🧮 مجموع البنود: "
                 + "+".join(str(i["points"]) for i in exp["items"])
                 + f" = {exp['score']}/100.")
    lines += _summary_enrichment(S)
    return _card(36, ctx, S, lines), None


def _t37(ctx):
    S = _signals(ctx)
    matrix_rows = []
    for plat in S["fp_found"]:
        matrix_rows.append(f"• {plat}: بريد مكشوف {len(S['emails'])}، "
                           f"هاتف {S['phone_count']}، اسم مشابه موجود "
                           f"{len(S['similar_found'])}")
    lines = [f"📇 بيانات اتصال عبر منصات: بريد {len(S['emails'])}، هاتف "
             f"{S['phone_count']}، منصات حاضرة {len(S['fp_found'])}، "
             f"خلايا مصفوفة {len(matrix_rows) * 3}."]
    lines += _contacts_lines(S)
    lines += matrix_rows[:12] or [
        f"• منصات حاضرة مقاسة: 0/{len(S['fingerprint'])}؛ جهات مكشوفة "
        f"بريد {len(S['emails'])} وهاتف {S['phone_count']}."]
    lines += _similar_lines(S, 6)
    lines += _summary_enrichment(S)
    return _card(37, ctx, S, lines), None


def _t38(ctx):
    S = _signals(ctx)
    typed = S["leak_typed"]
    plain = S["leak_plain"]
    score = min(100, S["leak_count"] * 15 + len(S["emails"]) * 10
                + S["phone_count"] * 10)
    lines = [f"📡 رادار تسريب محسوب: {score}/100؛ اختراقات "
             f"{S['breach_count']}، مصادر {len(S['leak_sources'])}، "
             f"مجموع إشارات {S['leak_count']}، حالة XON "
             f"{S['xon_state'] or '0'}."]
    lines.append("🔓 اختراقات مسماة: "
                 + ("، ".join(S["breach_list"][:12]) or "0 اسم"))
    lines.append("🧾 مصادر تسريب مسماة: "
                 + ("، ".join(S["leak_sources"][:12]) or "0 مصدر"))
    lines.append(f"🔢 typed={typed if typed is not None else 0}، "
                 f"plain={plain if plain is not None else 0}، بريد "
                 f"مكشوف {len(S['emails'])}، هاتف {S['phone_count']}.")
    lines += _email_domain_lines(S)
    lines.append("✉️ أسماء تدوير مولّدة: "
                 + "، ".join(_alias_candidates(S, 6)))
    lines += _summary_enrichment(S)
    return _card(38, ctx, S, lines), None


def _t39(ctx):
    S = _signals(ctx)
    top_sim = S["similar"][0]["similarity"] if S["similar"] else 0
    score = min(100, len(S["fp_found"]) * 10 + len(S["similar_found"]) * 8
                + round(top_sim * 25) + len(S["emails"]) * 8
                + S["phone_count"] * 10
                + (10 if S["avatar"]["sha256"] else 0))
    lines = [f"🧬 درجة ربط هوية محسوبة: {score}/100؛ منصات حاضرة "
             f"{len(S['fp_found'])}/{len(S['fingerprint'])}، مشابهة "
             f"موجودة {len(S['similar_found'])}/{len(S['similar'])}، "
             f"أعلى تشابه {top_sim:.0%}."]
    lines += [_ua_line(S)]
    lines += _fingerprint_lines(S)
    lines += _similar_lines(S, 10)
    lines.append(f"🖼️ بصمة صورة {S['avatar']['sha256'][:24] or '0'}، "
                 f"أبعاد {S['avatar']['width']}×{S['avatar']['height']}، "
                 f"بريد مكشوف {len(S['emails'])}، هاتف "
                 f"{S['phone_count']}.")
    lines += _summary_enrichment(S)
    return _card(39, ctx, S, lines), None


def _t40(ctx):
    S = _signals(ctx)
    domains = _lst((S["summary"] or {}).get("message_domains"))
    domain_rows = []
    for item in domains:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            domain, count = str(item[0]), _num(item[1])
        else:
            domain, count = str(item), 1
        score, reasons = _suspicious_domain(domain)
        domain_rows.append((score, domain, count, reasons))
    domain_rows.sort(key=lambda x: -x[0])
    block = [link["final_host"] for link in S["links"]
             if link["risk"] >= 4 and link["final_host"]]
    block += [d for score, d, _c, _r in domain_rows if score >= 4]
    block = list(dict.fromkeys(block))
    lines = [f"🎣 نطاقات تصيد/استرداد مقاسة: روابط بايو {len(S['links'])}، "
             f"نطاقات رسائل ملخص {len(domain_rows)}، قائمة حظر نطاقات "
             f"{len(block)}."]
    lines += _link_lines(S, 10)
    lines += [f"• {domain}×{count} — اشتباه {score}: "
              f"{'، '.join(reasons[:3]) or '0 سبب'}"
              for score, domain, count, reasons in domain_rows[:10]]
    doc = _doc("castle2-phishing-domains.txt",
               "\n".join(block) or "0 نطاقات عالية الخطر",
               f"قائمة نطاقات حظر من {len(block)} نطاقًا")
    lines.append(f"📎 ملف نطاقات مولّد فيه {len(block)} نطاقًا: "
                 + ("، ".join(block[:10]) or "0"))
    lines += _summary_enrichment(S)
    return _card(40, ctx, S, lines), doc


def _t41(ctx):
    S = _signals(ctx)
    rows = []
    for s in S["similar"]:
        score = round(s["similarity"] * 60) + len(s["official_hits"]) * 20
        if s["state"] == "found":
            score += 10
        rows.append((min(100, score), s))
    rows.sort(key=lambda x: -x[0])
    low = S["joined"].lower()
    support_hits = sum(low.count(w) for w in
                       ("support", "دعم", "verify", "توثيق", "official",
                        "رسمي"))
    lines = [f"🎭 رادار انتحال محسوب: مرشحون {len(rows)}، موجودون "
             f"{len(S['similar_found'])}، أعلى درجة "
             f"{rows[0][0] if rows else 0}/100، ذكريات دعم/توثيق في "
             f"نصوصك {support_hits}."]
    lines += [_ua_line(S)]
    lines += [f"• @{s['handle']} — درجة انتحال {score}/100، حالة "
              f"{s['state']}، تشابه {s['similarity']:.0%}، كلمات رسمية "
              f"{', '.join(s['official_hits']) or '0'}"
              for score, s in rows[:12]] or [
        f"• مرشحو انتحال مقاسون: 0؛ كلمات رسمية في اسمك "
        f"{len(S['ua']['official_hits'])}، منصات حاضرة "
        f"{len(S['fp_found'])}."]
    lines += _summary_enrichment(S)
    return _card(41, ctx, S, lines), None


def _warning_texts(S):
    user = S["username"] or "حسابي"
    similar = "، ".join("@" + s["handle"] for s in S["similar_found"][:6])
    date = _fmt_date(S["now"])
    ar = (f"تنبيه من @{user} بتاريخ {date}: حسابي الرسمي الوحيد هو "
          f"@{user}. أسماء مشابهة موجودة رصدها الفحص: "
          f"{similar or '0 اسم مشابه موجود'}. لا أطلب مالًا ولا رموز "
          f"تحقق ولا كلمات مرور، وأي رسالة تطلب ذلك باسم مشابه احتيال. "
          f"روابط بايو حسابي المقاسة {len(S['links'])} فقط، وكل رابط "
          f"آخر يدّعي صلته بي يستحق الحذر والتبليغ.")
    en = (f"Warning from @{user} on {date}: my only official account is "
          f"@{user}. Similar existing handles found: "
          f"{similar or '0 similar handles'}. I never ask for money, "
          f"verification codes, or passwords. My measured bio links: "
          f"{len(S['links'])}. Report impersonators and do not click "
          f"their links.")
    return ar, en


def _t42(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    surfaces = _surfaces_ranked(S)
    ar, en = _warning_texts(S)
    case = [f"ملف قضية @{S['username'] or '-'}",
            f"زمن الفحص {_fmt_ts(S['now'])}",
            f"حالة {S['state']} HTTP {S['http_status']} "
            f"مصدر {S['source']}",
            f"درجة تعرض {exp['score']}/100",
            f"بصمة فحص sha256:{S['seed']}", ""]
    case += [f"سطح [{score}] {label}" for score, label in surfaces]
    case += ["", "تحذير عربي:", ar, "", "English warning:", en, ""]
    case += _report_lines(S, exp)
    lines = [f"🚨 غرفة طوارئ مبنية على إشاراتك: درجة تعرض "
             f"{exp['score']}/100، أسطح مرتبة {len(surfaces)}، "
             f"تسريبات {S['leak_count']}، مشابهة موجودة "
             f"{len(S['similar_found'])}."]
    lines += [f"{i}. [{score}] {label}"
              for i, (score, label) in enumerate(surfaces[:10], 1)] or [
        "1. أسطح عالية مقاسة: 0؛ ملف القضية يحمل أرقام الفحص كاملة."]
    lines.append(f"🔏 بصمة قضية sha256:{S['seed']}")
    lines.append(f"📣 نص تحذير جاهز باسمك: {ar}")
    doc = _doc("castle2-case-file.txt", "\n".join(case),
               f"ملف قضية، درجة تعرض {exp['score']}/100")
    lines.append(f"📎 ملف قضية مولّد حجمه "
                 f"{len(chr(10).join(case).encode('utf-8'))} بايت.")
    lines += _summary_enrichment(S)
    return _card(42, ctx, S, lines), doc


def _t43(ctx):
    S = _signals(ctx)
    surfaces = _surfaces_ranked(S)
    steps = []
    minute = 0
    actions = []
    if S["leak_count"]:
        actions.append((10, f"غيّر كلمة مرور البريد والحساب؛ تسريبات "
                            f"مقاسة {S['leak_count']}"))
    if S["similar_found"]:
        actions.append((10, "بلّغ الأسماء المشابهة الموجودة: "
                        + "، ".join("@" + s["handle"]
                                    for s in S["similar_found"][:6])))
    if S["links"]:
        actions.append((8, "راجع روابط البايو الأعلى خطرًا: "
                        + "، ".join(link["final_host"]
                                    for link in S["links"][:5])))
    if S["fp_found"]:
        actions.append((12, "أمّن المنصات الحاضرة: "
                        + "، ".join(S["fp_found"][:8])))
    if S["emails"] or S["phone_known"]:
        actions.append((8, f"قلّص جهات مكشوفة: بريد {len(S['emails'])}، "
                           f"هاتف {S['phone_count']}"))
    actions.append((10, f"انشر تحذير @{S['username'] or 'حسابك'} "
                        f"المولّد في الأداة 44 ووثّق بصمة الفحص "
                        f"{S['seed'][:16]}"))
    for duration, action in actions:
        steps.append(f"• دقيقة {minute}-{minute + duration}: {action}.")
        minute += duration
    lines = [f"🧯 تسلسل احتواء محسوب من {len(surfaces)} سطحًا: "
             f"{len(actions)} خطوة في {minute} دقيقة، أعلى سطح "
             f"{surfaces[0][1] if surfaces else '0'} "
             f"[{surfaces[0][0] if surfaces else 0}]."]
    lines += steps
    doc = _doc("castle2-containment.txt", "\n".join(steps),
               f"تسلسل احتواء من {len(actions)} خطوة")
    lines.append(f"📎 ملف تسلسل مولّد بـ{len(actions)} خطوة مؤقتة.")
    lines += _summary_enrichment(S)
    return _card(43, ctx, S, lines), doc


def _t44(ctx):
    S = _signals(ctx)
    ar, en = _warning_texts(S)
    lines = [f"📣 تحذير مولّد باسم @{S['username'] or '—'} من "
             f"{len(S['similar_found'])} اسم مشابه موجود و"
             f"{len(S['links'])} رابط بايو مقاس، بتاريخ "
             f"{_fmt_date(S['now'])}.",
             "", "🇾🇪 عربي:", ar, "", "🇬🇧 English:", en]
    lines += _similar_lines(S, 8)
    doc = _doc("castle2-follower-warning.txt", ar + "\n\n" + en,
               "تحذير متابعين عربي وإنجليزي")
    lines.append(f"📎 ملف تحذير مولّد حجمه "
                 f"{len((ar + en).encode('utf-8'))} بايت.")
    lines += _summary_enrichment(S)
    return _card(44, ctx, S, lines), doc


def _section_hashes(S):
    sections = {
        "identity": {"username": S["username"], "platform": S["platform"],
                     "state": S["state"], "http": S["http_status"]},
        "bio": {"bio": S["bio"], "texts": S["texts"],
                "mentions": S["mentions"], "hashtags": S["hashtags"]},
        "links": S["links"],
        "contacts": {"emails": S["emails"], "phones": S["phones"],
                     "phone_count": S["phone_count"]},
        "fingerprint": S["fingerprint"],
        "similar": S["similar"],
        "leaks": {"breaches": S["breach_list"],
                  "sources": S["leak_sources"],
                  "count": S["leak_count"]},
        "avatar": S["avatar"],
        "counts": S["counts"],
        "summary_counts": _counts(S["summary"]),
    }
    out = []
    for key, value in sections.items():
        payload = json.dumps(_masked_canonical(value),
                             ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        out.append((key, hashlib.sha256(payload).hexdigest(),
                    len(payload)))
    return out


def _t45(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    sections = _section_hashes(S)
    report = _report_lines(S, exp)
    report += ["", "section hashes:"]
    report += [f"- {key}: sha256:{digest} bytes={size}"
               for key, digest, size in sections]
    pdf = _make_pdf("Castle2 evidence bundle", report)
    lines = [f"🧾 حزمة أدلة PDF مولّدة: {len(pdf)} بايت، "
             f"{len(sections)} قسمًا مبصومًا، درجة تعرض "
             f"{exp['score']}/100، بصمة فحص {S['seed'][:24]}."]
    lines += [f"• {key}: sha256:{digest[:24]}… حجم {size} بايت"
              for key, digest, size in sections]
    lines.append(f"🔏 بصمة ملف PDF: sha256:"
                 f"{hashlib.sha256(pdf).hexdigest()}")
    doc = _doc("castle2-evidence-bundle.pdf", pdf,
               f"حزمة أدلة PDF من {len(sections)} قسمًا")
    lines += _summary_enrichment(S)
    return _card(45, ctx, S, lines), doc


def _t46(ctx):
    S = _signals(ctx)
    canonical = _masked_canonical({"public": S["pub"],
                                   "username": S["username"],
                                   "now": int(S["now"])})
    payload = json.dumps(canonical, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    lines = [f"🔏 بصمة بيانات فحص فعلية مقنّعة: sha256:{digest}",
             f"🕰️ ختم زمني {_fmt_ts(S['now'])}؛ حجم قانوني "
             f"{len(payload)} بايت؛ حقول عامة {len(S['pub'])}؛ اسم "
             f"@{S['username'] or '—'} بطول {S['ua']['length']}.",
             f"📊 مكوّنات مبصومة: روابط {len(S['links'])}، منصات "
             f"{len(S['fingerprint'])}، مشابهة {len(S['similar'])}، "
             f"بريد مقنّع {len(S['emails'])}، تسريبات {S['leak_count']}، "
             f"حالة {S['state']}، HTTP {S['http_status']}."]
    doc = _doc("castle2-fingerprint.txt",
               f"sha256:{digest}\n{_fmt_ts(S['now'])}\n"
               f"username @{S['username']}\nbytes {len(payload)}\n",
               "بصمة فحص SHA256 وختم زمني")
    lines.append("📎 ملف بصمة مولّد يحمل الهاش والزمن والحجم.")
    lines += _summary_enrichment(S)
    return _card(46, ctx, S, lines), doc


def _t47(ctx):
    S = _signals(ctx)
    groups = [("اسم مستخدم", bool(S["username"])),
              ("حالة/HTTP", bool(S["state_raw"] or S["http_status"])),
              ("بايو/نصوص", bool(S["bio"] or S["texts"])),
              ("روابط بايو", bool(S["links"])),
              ("جهات مكشوفة", bool(S["emails"] or S["phone_known"])),
              ("بصمة منصات", bool(S["fingerprint"])),
              ("أسماء مشابهة", bool(S["similar"])),
              ("تسريبات", bool(S["leak_count"] or S["xon_state"])),
              ("صورة حساب", bool(S["avatar"]["url"]
                                  or S["avatar"]["sha256"])),
              ("عدّادات ملف", bool(S["counts"])),
              ("ملخص ممرر", bool(S["summary"])),
              ("إنشاء/حقول إضافية", bool(S["created_ts"] or S["extra"]))]
    present = [label for label, ok in groups if ok]
    absent = [label for label, ok in groups if not ok]
    pct = round(len(present) / len(groups) * 100)
    age = (max(0, int((S["now"] - S["created_ts"]) // 86400))
           if S["created_ts"] else 0)
    lines = [f"📊 اكتمال قياس محسوب: {len(present)}/{len(groups)} "
             f"({pct}%) {_bar(len(present), len(groups))}؛ عمر حساب "
             f"{age} يومًا، إنشاء {_fmt_date(S['created_ts'])}."]
    lines.append("✅ مجموعات حاضرة: " + ("، ".join(present) or "0"))
    lines.append("⬜ مجموعات غائبة من المدخلات: "
                 + ("، ".join(absent) or "0"))
    if S["summary"]:
        meta = _as_dict(S["summary"].get("archive_meta"))
        lines.append(f"📦 ملخص ممرر: ملفات {meta.get('files_seen', 0)}، "
                     f"JSON {meta.get('json_files_parsed', 0)}، رفع "
                     f"{_fmt_date(meta.get('uploaded_ts'))}.")
    lines += _summary_enrichment(S)
    return _card(47, ctx, S, lines), None


def _t48(ctx):
    S = _signals(ctx)
    exp = _exp(S)
    report = "\n".join(_report_lines(S, exp))
    data, passphrase_or_reason = encrypt_report(report)
    lines = [f"🔐 تقرير مقاس جاهز للتشفير: {len(report.encode('utf-8'))} "
             f"بايت، درجة تعرض {exp['score']}/100، بصمة تقرير "
             f"sha256:{hashlib.sha256(report.encode('utf-8')).hexdigest()}."]
    if data is None:
        lines.append(f"⚠️ نتيجة التشفير: {passphrase_or_reason} "
                     f"حجم التقرير {len(report)} حرفًا وبصمته أعلاه "
                     f"قيمتان مقاستان محفوظتان في البطاقة.")
        doc = _doc("castle2-measured-report.txt", report,
                   "تقرير مقاس نصي")
        return _card(48, ctx, S, lines), doc
    lines.append(f"✅ ملف مشفر مولّد: {len(data)} بايت، AES-256-CBC، "
                 f"PBKDF2 بعدد 200000 تكرار.")
    lines.append(f"🗝️ مفتاح مرة واحدة: `{passphrase_or_reason}`")
    lines.append("💻 فك التشفير: `openssl enc -d -aes-256-cbc -pbkdf2 "
                 "-iter 200000 -in castle2-report.enc -out report.txt`")
    doc = _doc("castle2-report.enc", data,
               f"تقرير مشفر، درجة تعرض {exp['score']}/100")
    lines += _summary_enrichment(S)
    return _card(48, ctx, S, lines), doc


def _t49(ctx):
    S = _signals(ctx)
    raw = {"public": S["pub"], "username": S["username"],
           "summary": S["summary"]}
    before = json.dumps(raw, ensure_ascii=False, sort_keys=True,
                        default=str).encode("utf-8")
    cleaned = _masked_canonical(raw)
    after = json.dumps(cleaned, ensure_ascii=False, indent=1,
                       sort_keys=True).encode("utf-8")
    redacted, counts = _redacted_text(S)
    total = sum(counts.values())
    lines = [f"🧹 تنظيف دفعات مقاس: قبل {len(before)} بايت، بعد "
             f"{len(after)} بايت، مواضع نصية عولجت {total} = "
             + "، ".join(f"{k} {v}" for k, v in counts.items()) + ".",
             f"🔏 بصمة قبل sha256:"
             f"{hashlib.sha256(before).hexdigest()[:24]}… وبعد "
             f"sha256:{hashlib.sha256(after).hexdigest()[:24]}…",
             f"📊 حقول عامة {len(S['pub'])}، روابط {len(S['links'])}، "
             f"بريد مقنّع {len(S['emails'])}، هاتف {S['phone_count']}، "
             f"نص مقنّع {len(redacted)} حرفًا."]
    doc = _doc("castle2-cleaned-scan.json", after,
               f"بيانات فحص منظفة، {total} موضعًا عولج")
    lines.append(f"📎 ملف JSON منظف مولّد حجمه {len(after)} بايت.")
    lines += _summary_enrichment(S)
    return _card(49, ctx, S, lines), doc


def _t50(ctx):
    S = _signals(ctx)
    advertisers = _lst((S["summary"] or {}).get("advertisers"))
    queue = []
    for i, (name, url, action) in enumerate(_BROKERS, 1):
        priority = 100 - i * 3
        if "ميتا" in name or "إنستغرام" in name:
            priority += len(S["fp_found"]) * 2
        if "جوجل" in name and any("google" in link["final_host"]
                                  for link in S["links"]):
            priority += 15
        queue.append((priority, name, url, action))
    queue.sort(key=lambda x: -x[0])
    csv_lines = ["priority,name,url,action"]
    csv_lines += [f"{p},{name},{url},{action}"
                  for p, name, url, action in queue]
    lines = [f"🗑️ طابور حذف محسوب: {len(queue)} جهة بروابط رسمية، "
             f"معلنون ملخص {len(advertisers)}، اهتمامات "
             f"{_sum_cnt(S, 'ad_interests')}، منصات حاضرة "
             f"{len(S['fp_found'])}، روابط بايو {len(S['links'])}."]
    if advertisers:
        lines.append("📣 معلنون مسمون: " + "، ".join(advertisers[:10]))
    lines += [f"{i}. [{priority}] {name}: {url} — {action}"
              for i, (priority, name, url, action)
              in enumerate(queue[:12], 1)]
    doc = _doc("castle2-broker-deletion-queue.csv",
               "\n".join(csv_lines),
               f"طابور حذف وسطاء من {len(queue)} جهة")
    lines.append(f"📎 ملف CSV مولّد فيه {len(queue)} جهة مرتبة "
                 f"بالأولوية المحسوبة.")
    lines += _summary_enrichment(S)
    return _card(50, ctx, S, lines), doc


# ── الموزّع ──────────────────────────────────────────────────────────
_HANDLERS = {
    1: _t01, 2: _t02, 3: _t03, 4: _t04, 5: _t05, 6: _t06, 7: _t07,
    8: _t08, 9: _t09, 10: _t10, 11: _t11, 12: _t12, 13: _t13,
    14: _t14, 15: _t15, 16: _t16, 17: _t17, 18: _t18, 19: _t19,
    20: _t20, 21: _t21, 22: _t22, 23: _t23, 24: _t24, 25: _t25,
    26: _t26, 27: _t27, 28: _t28, 29: _t29, 30: _t30, 31: _t31,
    32: _t32, 33: _t33, 34: _t34, 35: _t35, 36: _t36, 37: _t37,
    38: _t38, 39: _t39, 40: _t40, 41: _t41, 42: _t42, 43: _t43,
    44: _t44, 45: _t45, 46: _t46, 47: _t47, 48: _t48, 49: _t49,
    50: _t50,
}


def tool_result(no, ctx):
    """بطاقة أداة 1..50 (+ مستند اختياري) من رابط وقياس عام غني.

    كل بطاقة تحمل سطر «📏 مقاس» وقيمًا محسوبة من الإشارات، حتى عند
    حجب المنصة أو غياب أي ملخص. لا استثناء يخرج منها.
    """
    ctx = ctx if isinstance(ctx, dict) else {}
    try:
        no = int(no)
    except (TypeError, ValueError):
        no = 0
    handler = _HANDLERS.get(no)
    if handler is None:
        S = _signals(ctx)
        card = "\n".join(_head(1, ctx)[:0] + [
            "⚠️ رقم أداة غير معروف في القلعة الثانية؛ الأدوات 1-50.",
            _measured_line(S)])
        return {"card": _clean_card(_scrub(card)), "document": None}
    try:
        card, document = handler(ctx)
    except Exception as exc:  # قيمة مقاسة بدل انهيار صامت
        S = _signals(ctx)
        exp = _exp(S)
        card = "\n".join(_head(no, ctx) + [
            _measured_line(S),
            f"⚠️ تعذر مسار الأداة {no} بخلل {type(exc).__name__}؛ "
            f"قيم الفحص المحسوبة: درجة تعرض {exp['score']}/100، "
            f"منصات حاضرة {len(S['fp_found'])}، روابط "
            f"{len(S['links'])}، تسريبات {S['leak_count']}، "
            f"بصمة فحص {S['seed'][:24]}."])
        document = None
    card = _clean_card(_scrub(str(card)))
    if "📏 مقاس:" not in card:
        S = _signals(ctx)
        parts = card.split("\n", 1)
        card = (parts[0] + "\n" + _measured_line(S)
                + ("\n" + parts[1] if len(parts) > 1 else ""))
        card = _clean_card(card)
    if document is not None:
        filename, data, caption = document
        if not isinstance(data, (bytes, bytearray)) or not data:
            document = None
        else:
            document = (str(filename), bytes(data),
                        _clean_card(_scrub(str(caption))))
    return {"card": card, "document": document}
