"""Tests for bot v12.89 — «🧪 وصفة
مختبر المطابقة» (/labrecipe), expert-
list stage E9: a matching-lab practice
recipe. The student picks one of HIS
OWN stored twins and the bot assembles
a practice plan from the twin's stored
fingerprint + the bot's own published
content alone: a PUBLISHED stack→theme
mapping (_LABR_RULES), pointers resolved
against the live TRACKS lessons and
_PLIB_SEEDS cards, a word-only local-
lab checklist, and one documentation
line for the real target.

Fixtures carry INDEPENDENTLY hand-
computed expectations:

WP twin («برنامج مثال»), tech items
across two roots (with one cross-root
duplicate):
  نظام إدارة المحتوى: WordPress 6.4.2
  اللغة: PHP 8.2.1 (إصدار معلن)
  الخادم: Apache/2.4.49 (Unix)
  واجهة برمجة: GraphQL
  مكتبة JavaScript: jQuery 3.6.0
fingerprint therefore = those 5 items
deduped. Matched rules in table order:
wordpress, php, graphql, jquery,
server. Themes = WP 3 + PHP 3 +
GraphQL 3 = 9 shown (the cap), with
jQuery 2 + server 2 = 4 overflow.
Tracks: api only (first 3 lessons +
the rest line). Classes in order:
access, auth, config, api, xss, info
-> 2+2+1+1+1+1 = 8 pattern pointers.
Lab installs: WordPress 6.4.2,
PHP 8.2.1, Apache HTTP Server 2.4.49
(all versions read off the stored
details) + the 3 generic lines.

GraphQL twin («برنامج الواجهة»):
GraphQL + Next.js items -> rules
graphql, frontend; themes 3+2 = 5,
no overflow; tracks api; classes
api, access, info, xss -> 1+2+1+1 =
5 pattern pointers; no installable
product -> generic lab lines only.

Exotic twin («برنامج غريب»): Caddy +
Plausible items match NO rule -> the
published fallback themes, the honest
«لا مواضيع مخصصة لهذه البصمة بعد»
line, the generic content pointer,
and no install line at all.

Also covered: the mapping-table
integrity (every rule's track keys
exist in TRACKS, every class has
seed cards, needles lowercase), the
no-twin cards (unknown name, dossier
without twin), the empty-tech twin,
zero writes (adapter spy) + zero
network (poisoned urlopen), non-leak,
and the handler flows.
"""
import datetime
import os
import sys
import tempfile
import unittest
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

USER = 891001
OTHER = 891002
CHAT = 897888

NOW = datetime.datetime(
    2026, 12, 7, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()

F0 = """# Plain Program Policy

## In Scope

| Asset | Type |
| --- | --- |
| plain.example.org | Domain |

## Rules

- Test nicely.
"""

FETCH = {"plain.example.org": [
    {"name_value": "plain.example.org",
     "not_before": "2025-01-10T00:00:00"}]}


def fetch_of(table):
    def _fetch(root):
        return table.get(root)
    return _fetch


def snap(roots):
    return {"program": "x", "built_ts": NOW,
            "roots": roots, "skipped": []}


def tech_leg(items):
    return {"ok": True, "items": items}


WP_SNAP = snap({
    "example.com": {
        "tech": tech_leg([
            {"name": "نظام إدارة المحتوى",
             "detail": "WordPress 6.4.2"},
            {"name": "اللغة",
             "detail": "PHP 8.2.1 (إصدار معلن)"},
            {"name": "الخادم",
             "detail": "Apache/2.4.49 (Unix)"}])},
    "api.example.com": {
        "tech": tech_leg([
            {"name": "واجهة برمجة",
             "detail": "GraphQL"},
            {"name": "مكتبة JavaScript",
             "detail": "jQuery 3.6.0 (إصدار معلن)"},
            {"name": "نظام إدارة المحتوى",
             "detail": "WordPress 6.4.2"}])}})

GQL_SNAP = snap({
    "app.example.io": {
        "tech": tech_leg([
            {"name": "واجهة برمجة",
             "detail": "GraphQL"},
            {"name": "إطار واجهة",
             "detail": "Next.js"}])}})

EXOTIC_SNAP = snap({
    "odd.example.dev": {
        "tech": tech_leg([
            {"name": "الخادم",
             "detail": "Caddy/2.7.6"},
            {"name": "أداة تحليل",
             "detail": "Plausible Analytics"}])}})

EMPTY_SNAP = snap({
    "quiet.example.dev": {
        "tech": {"ok": False},
        "tls": {"ok": False}},
    "quiet2.example.dev": {}})


def clean_all():
    with bot.db() as c:
        c.execute("DELETE FROM program_dossiers")
        c.execute("DELETE FROM program_twins")


def make_twin(uid, name, snapshot):
    bot._twin_save(uid, name, snapshot)


def make_dossier(uid=USER, name="برنامج بلا توأم"):
    return bot.program_create_card(
        uid, name, F0,
        crtsh_entries=fetch_of(FETCH), now=NOW)


def seed_title(cid):
    for card in bot._PLIB_SEEDS:
        if card["id"] == cid:
            return card["title"]
    raise KeyError(cid)


# ------------------------- mapping integrity

class MappingIntegrityTest(unittest.TestCase):

    def test_rules_well_formed(self):
        seed_classes = {c["class"]
                        for c in bot._PLIB_SEEDS}
        keys = set()
        for rule in bot._LABR_RULES:
            self.assertNotIn(rule["key"], keys)
            keys.add(rule["key"])
            self.assertTrue(rule["needles"])
            for n in rule["needles"]:
                self.assertEqual(n, n.lower())
                self.assertTrue(n.strip())
            self.assertTrue(rule["themes"])
            self.assertTrue(rule["label"])
            for k in rule["tracks"]:
                self.assertIn(k, bot.TRACKS)
                self.assertTrue(
                    bot.TRACKS[k]["lessons"])
            for c in rule["classes"]:
                self.assertIn(c, seed_classes)
            if rule["oss"] is not None:
                display, installable = rule["oss"]
                self.assertTrue(display)
                self.assertIsInstance(
                    installable, bool)

    def test_every_pointer_resolves(self):
        matched = [(rule, [])
                   for rule in bot._LABR_RULES]
        track_lines, plib_lines = \
            bot.labrecipe_pointers(matched)
        lesson_titles = {
            lesson["title"]
            for t in bot.TRACKS.values()
            for lesson in t["lessons"]}
        seed_titles = {c["title"]
                       for c in bot._PLIB_SEEDS}
        self.assertTrue(track_lines)
        self.assertTrue(plib_lines)
        for line in track_lines:
            if line.startswith("📚 "):
                title = line[2:].rsplit(
                    " — افتحه بـ/tracks", 1)[0]
                self.assertIn(title, lesson_titles)
        for line in plib_lines:
            self.assertTrue(line.startswith("📚 "))
            title = line[2:].rsplit(
                " — افتحها بـ/plib", 1)[0]
            self.assertIn(title, seed_titles)

    def test_fallback_themes_published(self):
        themes, overflow = bot.labrecipe_themes([])
        self.assertEqual(
            themes, list(bot._LABR_FALLBACK_THEMES))
        self.assertEqual(overflow, 0)


# ------------------------- fingerprint + match

class FingerprintTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)

    def test_fingerprint_dedupes_exact(self):
        twin = bot.twin_get(USER, "برنامج مثال")
        items = bot.labrecipe_fingerprint(twin)
        self.assertEqual(
            [(i["name"], i["detail"]) for i in items],
            [("نظام إدارة المحتوى", "WordPress 6.4.2"),
             ("اللغة", "PHP 8.2.1 (إصدار معلن)"),
             ("الخادم", "Apache/2.4.49 (Unix)"),
             ("واجهة برمجة", "GraphQL"),
             ("مكتبة JavaScript",
              "jQuery 3.6.0 (إصدار معلن)")])

    def test_failed_tech_leg_contributes_nothing(self):
        make_twin(USER, "برنامج صامت", EMPTY_SNAP)
        twin = bot.twin_get(USER, "برنامج صامت")
        self.assertEqual(
            bot.labrecipe_fingerprint(twin), [])

    def test_match_wp_stack_exact(self):
        twin = bot.twin_get(USER, "برنامج مثال")
        matched = bot.labrecipe_match(
            bot.labrecipe_fingerprint(twin))
        self.assertEqual(
            [r["key"] for r, _h in matched],
            ["wordpress", "php", "graphql",
             "jquery", "server"])

    def test_themes_wp_exact_with_overflow(self):
        twin = bot.twin_get(USER, "برنامج مثال")
        matched = bot.labrecipe_match(
            bot.labrecipe_fingerprint(twin))
        themes, overflow = bot.labrecipe_themes(
            matched)
        rules = {r["key"]: r
                 for r in bot._LABR_RULES}
        expected = (list(rules["wordpress"]["themes"])
                    + list(rules["php"]["themes"])
                    + list(rules["graphql"]["themes"]))
        self.assertEqual(themes, expected)
        self.assertEqual(len(themes), 9)
        self.assertEqual(overflow, 4)


# ------------------------- cards

class WpCardTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)
        self.card = bot.labrecipe_card(
            USER, "برنامج مثال")

    def test_header_and_doctrine(self):
        self.assertIn(
            "🧪 وصفة مختبر المطابقة — «برنامج مثال»",
            self.card)
        self.assertIn(bot._LABR_DOCTRINE, self.card)

    def test_fingerprint_lines(self):
        self.assertIn(
            "• نظام إدارة المحتوى: WordPress 6.4.2",
            self.card)
        self.assertIn(
            "• الخادم: Apache/2.4.49 (Unix)",
            self.card)
        self.assertIn("• واجهة برمجة: GraphQL",
                      self.card)

    def test_signals_line_exact(self):
        self.assertIn(
            "🔎 إشارات طابَقها جدول المطابقة: "
            "ووردبريس • PHP • GraphQL • jQuery • "
            "خوادم الويب", self.card)

    def test_themes_and_overflow(self):
        self.assertIn("…و4 مواضيع أخرى في جدول "
                      "المطابقة", self.card)
        rules = {r["key"]: r
                 for r in bot._LABR_RULES}
        for t in rules["wordpress"]["themes"]:
            self.assertIn(f"• {t}", self.card)
        for t in rules["jquery"]["themes"]:
            self.assertNotIn(f"• {t}", self.card)

    def test_track_pointers(self):
        api = bot.TRACKS["api"]
        for lesson in api["lessons"][:3]:
            self.assertIn(
                f"📚 {lesson['title']} — افتحه "
                f"بـ/tracks ({api['name']})",
                self.card)
        self.assertIn(
            f"…وبقية دروس {api['name']} في /tracks",
            self.card)
        self.assertNotIn(
            api["lessons"][3]["title"], self.card)

    def test_plib_pointers(self):
        for cid in ("seed-access-1", "seed-access-2",
                    "seed-auth-1", "seed-auth-2",
                    "seed-config-1", "seed-api-1",
                    "seed-xss-1", "seed-info-1"):
            self.assertIn(
                f"📚 {seed_title(cid)} — افتحها "
                f"بـ/plib", self.card)
        plib_lines = [ln for ln in
                      self.card.split("\n")
                      if "افتحها بـ/plib" in ln]
        self.assertEqual(len(plib_lines), 8)

    def test_lab_install_lines_versioned(self):
        self.assertIn(
            "• ثبّت WordPress 6.4.2 محلياً على "
            "جهازك — نفس الإصدار المعلن في "
            "البصمة", self.card)
        self.assertIn("• ثبّت PHP 8.2.1 محلياً",
                      self.card)
        self.assertIn(
            "• ثبّت Apache HTTP Server 2.4.49 "
            "محلياً", self.card)
        self.assertIn("حسابين محليين منفصلين",
                      self.card)
        self.assertIn("نسخة احتياطية أو لقطة",
                      self.card)

    def test_target_line_is_one_line(self):
        self.assertIn(bot._LABR_TARGET_LINE,
                      self.card)
        self.assertEqual(
            self.card.rstrip().split("\n")[-1],
            bot._LABR_TARGET_LINE)


class GqlCardTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج الواجهة", GQL_SNAP)
        self.card = bot.labrecipe_card(
            USER, "برنامج الواجهة")

    def test_match_and_themes(self):
        twin = bot.twin_get(USER, "برنامج الواجهة")
        matched = bot.labrecipe_match(
            bot.labrecipe_fingerprint(twin))
        self.assertEqual(
            [r["key"] for r, _h in matched],
            ["graphql", "frontend"])
        themes, overflow = bot.labrecipe_themes(
            matched)
        self.assertEqual(len(themes), 5)
        self.assertEqual(overflow, 0)
        self.assertNotIn("مواضيع أخرى في جدول",
                         self.card)
        self.assertIn(
            "الاستعلامات المتداخلة وحدود العمق",
            self.card)

    def test_pointers(self):
        for cid in ("seed-api-1", "seed-access-1",
                    "seed-access-2", "seed-info-1",
                    "seed-xss-1"):
            self.assertIn(
                f"📚 {seed_title(cid)} — افتحها "
                f"بـ/plib", self.card)
        plib_lines = [ln for ln in
                      self.card.split("\n")
                      if "افتحها بـ/plib" in ln]
        self.assertEqual(len(plib_lines), 5)
        self.assertIn("🌐 مسار API", self.card)

    def test_no_install_line(self):
        self.assertNotIn("• ثبّت ", self.card)
        self.assertIn("حسابين محليين منفصلين",
                      self.card)


class ExoticCardTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج غريب", EXOTIC_SNAP)
        self.card = bot.labrecipe_card(
            USER, "برنامج غريب")

    def test_fallback_honesty(self):
        self.assertIn(
            "لا مواضيع مخصصة لهذه البصمة بعد",
            self.card)
        for t in bot._LABR_FALLBACK_THEMES:
            self.assertIn(f"• {t}", self.card)
        self.assertNotIn("إشارات طابَقها",
                         self.card)
        self.assertIn(
            "لا محتوى مخصّصاً في البوت لهذه "
            "البصمة بعد", self.card)
        self.assertIn("• الخادم: Caddy/2.7.6",
                      self.card)

    def test_no_install_line(self):
        self.assertNotIn("• ثبّت ", self.card)


class NoTwinCardTest(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_unknown_name(self):
        card = bot.labrecipe_card(
            USER, "برنامج وهمي")
        self.assertIn(
            "لا توأم محفوظاً باسم «برنامج وهمي»",
            card)
        self.assertIn("ابنِ التوأم بـ/twin", card)

    def test_dossier_without_twin_variant(self):
        make_dossier()
        card = bot.labrecipe_card(
            USER, "برنامج بلا توأم")
        self.assertIn(
            "لديك ملفّ برنامج «برنامج بلا توأم» "
            "لكن لا توأم محفوظاً له بعد", card)
        self.assertIn("ابنِ التوأم بـ/twin", card)

    def test_empty_tech_twin(self):
        make_twin(USER, "برنامج صامت", EMPTY_SNAP)
        card = bot.labrecipe_card(
            USER, "برنامج صامت")
        self.assertIn(
            "ساق التقنية فيه لم تقس أي بند",
            card)
        self.assertIn("أعد بناء التوأم بـ/twin",
                      card)
        self.assertNotIn("مواضيع التدرّب", card)


class PickerTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)
        make_twin(USER, "برنامج الواجهة", GQL_SNAP)

    def test_picker_lists_twins(self):
        txt, mkb = bot.labrecipe_twins_card(USER)
        self.assertEqual(txt, bot.LABRECIPE_PROMPT)
        flat = [i for row in
                mkb["inline_keyboard"]
                for i in row]
        self.assertEqual(
            {i["callback_data"] for i in flat},
            {"labr_p:0", "labr_p:1"})
        texts = {i["text"] for i in flat}
        self.assertIn("👥 برنامج مثال", texts)
        self.assertIn("👥 برنامج الواجهة", texts)

    def test_picker_no_twins(self):
        txt, mkb = bot.labrecipe_twins_card(OTHER)
        self.assertIsNone(mkb)
        self.assertIn("لا توائم محفوظة عندك بعد",
                      txt)
        self.assertIn("ابنِ أول توأم بـ/twin", txt)


# ------------------------- privacy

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

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)

    def test_card_writes_nothing(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            card = bot.labrecipe_card(
                USER, "برنامج مثال")
            self.assertIn("مواضيع التدرّب", card)
            bot.labrecipe_twins_card(USER)
            bot.labrecipe_card(USER, "وهمي")
        self.assertTrue(log)  # reads happened
        writes = [s for s in log
                  if s.lstrip().upper().startswith(
                      ("INSERT", "UPDATE",
                       "DELETE", "REPLACE"))]
        self.assertEqual(writes, [])

    def test_card_zero_network(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError(
                    "network!")):
            card = bot.labrecipe_card(
                USER, "برنامج مثال")
        self.assertIn("WordPress 6.4.2", card)


# ------------------------- non-leak

class NonLeakTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)

    def test_other_user_sees_no_recipe(self):
        card = bot.labrecipe_card(
            OTHER, "برنامج مثال")
        self.assertIn("لا توأم محفوظاً باسم",
                      card)
        self.assertNotIn("WordPress", card)
        self.assertNotIn("GraphQL", card)

    def test_other_user_picker_empty(self):
        txt, mkb = bot.labrecipe_twins_card(OTHER)
        self.assertIsNone(mkb)
        self.assertNotIn("برنامج مثال", txt)


# ------------------------- handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_twin(USER, "برنامج مثال", WP_SNAP)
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

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def callbacks_sent(self):
        out = []
        for _c, _t, m in self.sent:
            if not m:
                continue
            for row in m.get(
                    "inline_keyboard", []):
                for item in row:
                    out.append(
                        item["callback_data"])
        return out

    def test_bare_command_opens_picker(self):
        bot.handle_message(
            self.msg("/labrecipe"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "labrecipe_await_program")
        self.assertIn("labr_p:0",
                      self.callbacks_sent())

    def test_button_opens_picker(self):
        self.cb("labrecipe_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "labrecipe_await_program")
        self.assertIn("labr_p:0",
                      self.callbacks_sent())

    def test_twin_button_builds_recipe(self):
        self.cb("labrecipe_card")
        self.cb("labr_p:0")
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "وصفة مختبر المطابقة — «برنامج مثال»"
            in t for t in self.texts()))

    def test_one_shot_name(self):
        bot.handle_message(self.msg(
            "/labrecipe برنامج مثال"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "WordPress 6.4.2" in t
            for t in self.texts()))

    def test_typed_name_after_picker(self):
        bot.handle_message(
            self.msg("/labrecipe"))
        bot.handle_message(
            self.msg("برنامج مثال"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مواضيع التدرّب" in t
            for t in self.texts()))

    def test_one_shot_unknown_program(self):
        bot.handle_message(self.msg(
            "/labrecipe برنامج وهمي"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "لا توأم محفوظاً باسم" in t
            for t in self.texts()))

    def test_stale_picker_button(self):
        self.cb("labr_p:9")
        self.assertTrue(any(
            "تغيّرت قائمة التوائم" in t
            for t in self.texts()))

    def test_button_no_twins(self):
        self.cb("labrecipe_card", uid=OTHER)
        self.assertTrue(any(
            "لا توائم محفوظة عندك بعد" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_item(self):
        self.assertIn(
            "(88) وصفة مختبر المطابقة",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("labrecipe_card",
                      callbacks)
        texts = {item["text"] for item in flat}
        self.assertIn(
            "🧪 وصفة مختبر المطابقة",
            texts)


if __name__ == "__main__":
    unittest.main()
