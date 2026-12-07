"""Tests for bot v12.98 — «🌐 التدقيق
العميق لووردبريس» (/wpaudit), stage G5d
of the mega list.

The audit reads only what WordPress
itself publishes, with stubbed fetchers
everywhere:

  * a full WP fixture world (generator
    6.4.2 + agreeing readme, one plugin
    ?ver= attributed, a core ?ver= NOT
    attributed, 3 authors, xmlrpc
    greeting, routes count) renders the
    exact card lines;
  * conflicting version signals print as
    conflicting, never averaged;
  * a below-floor version grades 🟡 by
    the same published floor /expose uses;
  * restricted users (403 + rest_ code)
    are declared neutrally;
  * a non-WP site gets the honest «لا
    إشارات ووردبريس» card and the audit
    stops after phase 1 (fetch log proof);
  * an uploads Index-of body fires the
    listing line with the /expose
    signature;
  * every request is a GET through the
    one polite fetcher — the fetch log is
    asserted exactly;
  * per-leg failures are declared and
    never block siblings; nothing is
    stored (adapter spy).
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN",
                      "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 670198
CHAT = 777198
DOMAIN = "example.com"
BASE = "https://example.com"


# ------------------------------------------------ shared stubs

def page(status, headers=None, body="",
         cookies=""):
    return {"status": status,
            "headers": headers or {},
            "body": body,
            "final_url": "",
            "cookies": cookies,
            "cookie_names": [],
            "truncated": False}


def tech_fetch_from(table, log=None):
    """A _tech_fetch-shaped stub keyed by
    URL; an Exception value is raised;
    every requested URL is appended to
    log (the GET-only/fetch-set proof)."""
    def fetch(url):
        if log is not None:
            log.append(url)
        if url not in table:
            raise RuntimeError(
                "unstubbed URL: " + url)
        value = table[url]
        if isinstance(value, Exception):
            raise value
        return value
    return fetch


# ------------------------------------------------ fixture worlds

HOME_BODY = (
    "<html><head>"
    "<meta name=\"generator\" "
    "content=\"WordPress 6.4.2\" />"
    "<link rel='stylesheet' "
    "href='https://example.com/wp-content/"
    "themes/twentytwentyfour/style.css"
    "?ver=1.0' />"
    "<link rel='stylesheet' "
    "href='https://example.com/wp-content/"
    "plugins/akismet/assets/css/akismet.css"
    "?ver=5.3' />"
    "<script src='https://example.com/"
    "wp-includes/js/jquery/jquery.min.js"
    "?ver=3.7.1'></script>"
    "<script src='https://example.com/"
    "wp-content/plugins/woocommerce/assets/"
    "js/frontend/woocommerce.min.js'>"
    "</script>"
    "<link rel='stylesheet' "
    "href='https://example.com/wp-content/"
    "plugins/jetpack/css/jetpack.css"
    "?ver=13.0' />"
    "</head><body>مرحبا بالعالم</body></html>")

README_BODY = (
    "<html><head><title>WordPress › "
    "ReadMe</title></head><body>"
    "<h1 id=\"logo\"><a href=\"https://"
    "wordpress.org/\">WordPress</a>"
    "<br /> Version 6.4.2</h1>"
    "<p>Welcome to WordPress.</p>"
    "</body></html>")

WPJSON_INDEX = json.dumps({
    "name": "My Blog",
    "description": "Just another WordPress "
                   "site",
    "namespaces": ["oembed/1.0", "wp/v2",
                   "wp-site-health/v1"],
    "routes": {"/": {}, "/wp/v2": {},
               "/wp/v2/posts": {},
               "/wp/v2/users": {},
               "/oembed/1.0": {}},
    "authentication": {
        "application-passwords": {
            "endpoints": {
                "authorization":
                "https://example.com/"
                "wp-admin/authorize-"
                "application.php"}}}})

USERS_BODY = json.dumps([
    {"name": "Ahmad Editor", "slug": "ahmad"},
    {"name": "Sara Writer", "slug": "sara"},
    {"name": "Site Admin", "slug": "admin"}])

XMLRPC_BODY = ("XML-RPC server accepts POST "
               "requests only.")

ARCH_ROWS = [
    {"url": "https://example.com/wp-content/"
            "plugins/contact-form-7/includes/"
            "css/styles.css?ver=5.9",
     "ts": "20240101000000", "status": "200",
     "mime": "text/css"},
    {"url": "https://example.com/wp-content/"
            "themes/astra/style.css",
     "ts": "20240101000000", "status": "200",
     "mime": "text/css"},
    {"url": "https://example.com/wp-content/"
            "uploads/2024/01/photo.jpg",
     "ts": "20240101000000", "status": "200",
     "mime": "image/jpeg"}]


def full_world():
    return {
        BASE + "/": page(200, body=HOME_BODY),
        BASE + "/readme.html": page(
            200, body=README_BODY),
        BASE + "/wp-json/": page(
            200, body=WPJSON_INDEX),
        BASE + "/wp-json/wp/v2/users": page(
            200, headers={"x-wp-total": "3"},
            body=USERS_BODY),
        BASE + "/xmlrpc.php": page(
            200, body=XMLRPC_BODY),
        BASE + "/wp-login.php": page(
            200, body="<form>login</form>"),
        BASE + "/wp-content/uploads/": page(
            200, body="uploads landing")}


def wayback_ok(domain):
    return (ARCH_ROWS, False)


def cc_none(domain):
    return None


def run_card(world, log=None):
    return bot.wpaudit_card_lookup(
        DOMAIN,
        fetch=tech_fetch_from(world, log=log),
        wayback_fetch=wayback_ok,
        cc_fetch=cc_none)


# ------------------------------------------------ unit pieces

class ParseTest(unittest.TestCase):

    def test_generator_parse(self):
        text, version = bot._wpa_generator(
            HOME_BODY)
        self.assertEqual(
            text, "WordPress 6.4.2")
        self.assertEqual(version, "6.4.2")

    def test_generator_absent(self):
        self.assertEqual(
            bot._wpa_generator("<html></html>"),
            (None, None))

    def test_readme_parse(self):
        is_wp, version = bot._wpa_readme(
            README_BODY)
        self.assertTrue(is_wp)
        self.assertEqual(version, "6.4.2")

    def test_readme_needs_wordpress_name(self):
        is_wp, version = bot._wpa_readme(
            "<html><body>Version 1.2.3 of "
            "some other tool</body></html>")
        self.assertFalse(is_wp)
        self.assertEqual(version, "1.2.3")

    def test_readme_no_version(self):
        self.assertEqual(
            bot._wpa_readme(
                "<html>WordPress</html>"),
            (False, None))

    def test_census_attribution_rule(self):
        census = bot._wpa_census_from_urls(
            bot._wpa_asset_urls(HOME_BODY))
        plugins = census["plugins"]
        self.assertEqual(
            plugins["akismet"]["vers"],
            {"5.3"})
        self.assertEqual(
            plugins["jetpack"]["vers"],
            {"13.0"})
        # woocommerce's own asset carries
        # no ?ver= -> no version attributed
        self.assertEqual(
            plugins["woocommerce"]["vers"],
            set())
        # the core jquery ?ver=3.7.1 is
        # attributed to NO plugin/theme
        for bucket in (census["plugins"],
                       census["themes"]):
            for slot in bucket.values():
                self.assertNotIn(
                    "3.7.1", slot["vers"])
        self.assertEqual(
            census["themes"][
                "twentytwentyfour"]["vers"],
            {"1.0"})
        self.assertEqual(
            census["hints"],
            {"1.0", "3.7.1", "5.3", "13.0"})

    def test_rest_index_parse(self):
        leg = bot._wpa_rest_index(
            page(200, body=WPJSON_INDEX))
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["name"], "My Blog")
        self.assertEqual(leg["namespaces"], 3)
        self.assertEqual(leg["routes"], 5)
        self.assertTrue(leg["app_passwords"])

    def test_rest_index_no_app_passwords(self):
        leg = bot._wpa_rest_index(page(
            200, body=json.dumps(
                {"name": "X", "routes": {},
                 "namespaces": []})))
        self.assertFalse(leg["app_passwords"])

    def test_rest_index_http_and_invalid(self):
        self.assertEqual(
            bot._wpa_rest_index(
                page(404))["state"], "http")
        self.assertEqual(
            bot._wpa_rest_index(
                page(200, body="not json"))
            ["state"], "invalid")

    def test_users_parse_with_header(self):
        leg = bot._wpa_rest_users(page(
            200, headers={"x-wp-total": "3"},
            body=USERS_BODY))
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["total"], 3)
        self.assertTrue(
            leg["total_from_header"])
        self.assertEqual(
            leg["authors"][0],
            {"name": "Ahmad Editor",
             "slug": "ahmad"})

    def test_users_parse_without_header(self):
        leg = bot._wpa_rest_users(
            page(200, body=USERS_BODY))
        self.assertEqual(leg["total"], 3)
        self.assertFalse(
            leg["total_from_header"])

    def test_users_restricted(self):
        leg = bot._wpa_rest_users(page(
            403, body=json.dumps(
                {"code": "rest_forbidden",
                 "message": "Sorry."})))
        self.assertEqual(
            leg["state"], "restricted")
        self.assertEqual(
            leg["code"], "rest_forbidden")

    def test_floor_matches_expose(self):
        self.assertEqual(
            bot._wpa_floor(),
            bot._EXPOSE_EOL_FLOORS[
                "WordPress"])
        self.assertEqual(bot._wpa_floor(),
                         (5, 0))


# ------------------------------------------------ collect

class CollectTest(unittest.TestCase):

    def test_full_world_collect(self):
        log = []
        res = bot.wpaudit_collect(
            DOMAIN,
            fetch=tech_fetch_from(
                full_world(), log=log),
            wayback_fetch=wayback_ok,
            cc_fetch=cc_none)
        self.assertTrue(res["detected"])
        self.assertEqual(
            res["version"]["primary"], "6.4.2")
        self.assertEqual(
            res["version"]["primary_source"],
            "readme.html")
        self.assertFalse(
            res["version"]["conflict"])
        census = res["census"]
        self.assertEqual(
            census["plugins"][
                "contact-form-7"]["vers"],
            {"5.9"})
        self.assertIn(
            "فهرس الأرشيف",
            census["plugins"][
                "contact-form-7"]["sources"])
        self.assertEqual(
            census["themes"]["astra"]["vers"],
            set())
        self.assertEqual(
            res["archive"]["state"],
            "partial")
        # exactly the seven published GETs,
        # in order — nothing else is ever
        # requested (GET-only by fetcher
        # construction)
        self.assertEqual(log, [
            BASE + "/",
            BASE + "/readme.html",
            BASE + "/wp-json/",
            BASE + "/wp-json/wp/v2/users",
            BASE + "/xmlrpc.php",
            BASE + "/wp-login.php",
            BASE + "/wp-content/uploads/"])

    def test_home_failure_readme_detects(self):
        world = full_world()
        world[BASE + "/"] = RuntimeError(
            "home down")
        res = bot.wpaudit_collect(
            DOMAIN,
            fetch=tech_fetch_from(world),
            wayback_fetch=wayback_ok,
            cc_fetch=cc_none)
        self.assertTrue(res["detected"])
        self.assertEqual(res["signals"], [
            "ملف readme.html هو ملف "
            "ووردبريس المُسلَّم"])
        self.assertEqual(
            res["version"]["primary"], "6.4.2")


# ------------------------------------------------ the full card

class FullCardTest(unittest.TestCase):

    def test_exact_lines(self):
        card = run_card(full_world())
        self.assertIn(
            "إصدار من readme.html: 6.4.2",
            card)
        self.assertIn(
            "إصدار من وسم المولّد: 6.4.2",
            card)
        self.assertNotIn("متعارضتان", card)
        self.assertIn(
            "ضمن أرضية الدعم المنشورة", card)
        # census + attribution
        self.assertIn(
            "• akismet — إصدار 5.3", card)
        self.assertIn(
            "• jetpack — إصدار 13.0", card)
        self.assertIn(
            "• woocommerce — بلا إصدار "
            "منسوب", card)
        self.assertNotIn(
            "woocommerce — إصدار", card)
        self.assertIn(
            "• contact-form-7 — إصدار 5.9 "
            "(من فهرس الأرشيف)", card)
        self.assertIn(
            "• twentytwentyfour — إصدار "
            "1.0", card)
        self.assertIn(
            "• astra — بلا إصدار منسوب",
            card)
        # the core hint is printed as a
        # hint, never as the version
        self.assertIn("تلميحات ?ver=", card)
        self.assertIn("3.7.1", card)
        # REST census
        self.assertIn("فضاءات الأسماء: 3",
                      card)
        self.assertIn("المسارات المعلنة: 5",
                      card)
        self.assertIn(
            "مصادقة كلمات مرور التطبيقات "
            "معلنة في الفهرس: نعم", card)
        self.assertIn(
            "المؤلفون العلنيون: 3 مؤلفاً",
            card)
        self.assertIn(
            "(من ترويسة X-WP-Total)", card)
        self.assertIn(
            "ما تنشره واجهة الموقع العلنية "
            "نفسها", card)
        self.assertIn(
            "• Ahmad Editor (ahmad)", card)
        self.assertIn("علنية بالتصميم", card)
        # posture
        self.assertIn("XML-RPC مفعّل", card)
        self.assertIn(
            "موجودة على المسار القياسي "
            "(HTTP 200)", card)
        self.assertIn("بلا توقيع فهرسة",
                      card)
        # archive leg declared partial
        self.assertIn("ساق الأرشيف جزئية",
                      card)


# ------------------------------------------------ variants

class VariantCardTest(unittest.TestCase):

    def test_conflicting_versions(self):
        world = full_world()
        world[BASE + "/"] = page(200, body=(
            "<meta name=\"generator\" "
            "content=\"WordPress 5.9.3\" />"
            "<link href='https://example.com/"
            "wp-content/themes/x/style.css' "
            "rel='stylesheet' />"))
        world[BASE + "/readme.html"] = page(
            200, body=README_BODY.replace(
                "6.4.2", "6.0"))
        card = run_card(world)
        self.assertIn("متعارضتان", card)
        self.assertIn(
            "إصدار من readme.html: 6.0", card)
        self.assertIn(
            "إصدار من وسم المولّد: 5.9.3",
            card)
        self.assertIn(
            "الأساسي المعروض من "
            "readme.html: 6.0", card)

    def test_below_floor_grades(self):
        world = full_world()
        world[BASE + "/"] = page(200, body=(
            "<meta name=\"generator\" "
            "content=\"WordPress 4.9.26\" />"
            "<script src='https://example."
            "com/wp-includes/js/a.js'>"
            "</script>"))
        world[BASE + "/readme.html"] = page(
            404, body="not found")
        card = run_card(world)
        self.assertIn(
            "إصدار من وسم المولّد: 4.9.26",
            card)
        self.assertIn(
            "🟡 الإصدار الأساسي دون أرضية "
            "الدعم المنشورة", card)

    def test_restricted_users(self):
        world = full_world()
        world[BASE + "/wp-json/wp/v2/users"] \
            = page(403, body=json.dumps(
                {"code": "rest_forbidden",
                 "message": "Sorry, you are "
                            "not allowed."}))
        card = run_card(world)
        self.assertIn(
            "نقطة المؤلفين مقيّدة", card)
        self.assertIn("rest_forbidden", card)
        self.assertNotIn("المؤلفون العلنيون:",
                         card)

    def test_non_wp_honest_card(self):
        log = []
        world = {
            BASE + "/": page(
                200, body="<html><body>A "
                "plain static site.</body>"
                "</html>"),
            BASE + "/readme.html": page(
                404, body="nope")}
        card = bot.wpaudit_card_lookup(
            DOMAIN,
            fetch=tech_fetch_from(world,
                                  log=log),
            wayback_fetch=wayback_ok,
            cc_fetch=cc_none)
        self.assertIn("لا إشارات ووردبريس",
                      card)
        # the audit stops after phase 1:
        # exactly two GETs were made
        self.assertEqual(
            log, [BASE + "/",
                  BASE + "/readme.html"])

    def test_uploads_listing_open(self):
        world = full_world()
        world[BASE + "/wp-content/uploads/"] \
            = page(200, body=(
                "<html><head><title>Index of "
                "/wp-content/uploads</title>"
                "</head><body><h1>Index of "
                "/wp-content/uploads</h1>"
                "</body></html>"))
        card = run_card(world)
        self.assertIn(
            "🟡 فهرسة مجلد الرفوعات", card)
        self.assertIn("مفتوحة", card)

    def test_xmlrpc_absent_and_blocked(self):
        world = full_world()
        world[BASE + "/xmlrpc.php"] = page(
            404, body="gone")
        card = run_card(world)
        self.assertIn(
            "XML-RPC: ‏/xmlrpc.php غير "
            "موجود (404)", card)
        world[BASE + "/xmlrpc.php"] = page(
            403, body="blocked")
        card = run_card(world)
        self.assertIn("محجوب (403)", card)

    def test_leg_failure_declared(self):
        world = full_world()
        world[BASE + "/wp-json/"] = \
            RuntimeError("rest down")
        card = run_card(world)
        self.assertIn(
            "فهرس /wp-json/ تعذّر جلبه",
            card)
        # siblings still render
        self.assertIn(
            "• akismet — إصدار 5.3", card)
        self.assertIn("XML-RPC مفعّل", card)

    def test_both_phase1_fail(self):
        world = {
            BASE + "/": RuntimeError("down"),
            BASE + "/readme.html":
                RuntimeError("down2")}
        card = bot.wpaudit_card_lookup(
            DOMAIN,
            fetch=tech_fetch_from(world),
            wayback_fetch=wayback_ok,
            cc_fetch=cc_none)
        self.assertIn("تعذّر الفحص", card)

    def test_card_garbage_target(self):
        card = bot.wpaudit_card_lookup("!!!")
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ privacy

class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


class PrivacyTest(unittest.TestCase):

    def test_card_touches_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            run_card(full_world())
        self.assertEqual(log, [])


# ------------------------------------------------ handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        bot.send = fake_send
        bot.send_long = fake_long
        patches = [
            mock.patch.object(
                bot, "_tech_fetch",
                tech_fetch_from(full_world())),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                wayback_ok),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                cc_none),
        ]
        for patch in patches:
            patch.start()
        self._patches = patches

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        for patch in self._patches:
            patch.stop()
        bot.STATE.clear()

    def msg(self, text):
        return {"chat": {"id": CHAT},
                "from": {"id": USER},
                "text": text}

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_bare_opens_step(self):
        bot.handle_message(self.msg("/wpaudit"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "wpaudit_await_target")

    def test_step_flow(self):
        bot.handle_message(self.msg("/wpaudit"))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تدقيق ووردبريس العميق" in t
            for t in self.texts()))

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/wpaudit example.com"))
        self.assertTrue(any(
            "المؤلفون العلنيون" in t
            for t in self.texts()))

    def test_callback(self):
        self.cb("wpaudit_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "wpaudit_await_target")
        self.assertTrue(any(
            "تدقيق ووردبريس العميق" in t
            for t in self.texts()))

    def test_garbage(self):
        bot.handle_message(
            self.msg("/wpaudit !!!"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")

    def test_catalog_item(self):
        self.assertIn(
            "(100) تدقيق ووردبريس العميق",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("wpaudit_card",
                      callbacks)

    def test_prompt_states_doctrine(self):
        self.assertIn("لا يُخزَّن شيء",
                      bot.WPAUDIT_PROMPT)
        self.assertIn("GET", bot.WPAUDIT_PROMPT)


if __name__ == "__main__":
    unittest.main()
