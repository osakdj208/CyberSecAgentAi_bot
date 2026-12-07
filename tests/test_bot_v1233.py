"""Bot v12.33 — «🛡️ تدقيق CSRF والجلسات».
Forms are parsed from RECORDED HTML served by an
injected fetch: a protected POST (documented token
name), an unprotected POST, a GET search form, a
cross-host action, a JS-injected-token comment case
(token NOT in the HTML -> honestly "not visible"),
session-cookie SameSite interplay (names/flags only —
cookie values never appear anywhere), candidate-page
bounding, and the formless honest zero. NO form is
ever submitted: the injected fetch records every URL
and only GET fetches exist in the design."""
import os
import sys
import tempfile
import unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

HOME = """<html><body>
<form method="GET" action="/search">
  <input type="text" name="q">
</form>
<a href="/login">دخول</a>
<a href="/pay">دفع</a>
<a href="/ext">خارجي</a>
<a href="https://other.example/away">بعيد</a>
<a href="/style.css">نمط</a>
</body></html>"""

LOGIN = """<html><body>
<form method="post" action="/login">
  <input type="hidden" name="csrfmiddlewaretoken" value="zzz">
  <input type="text" name="user">
  <input type="password" name="pw">
</form>
</body></html>"""

PAY = """<html><body>
<form method="POST" action="https://other.example/charge">
  <input type="text" name="amount">
</form>
<script>
  // token injected later: form.append(hidden('csrf_token'))
</script>
</body></html>"""

EXT = "<html><body><p>لا نماذج هنا</p></body></html>"

PAGES = {
    "https://site.example/": {
        "status": 200, "final_url": "https://site.example/",
        "headers": {"set-cookie": [
            "sessionid=TOPSECRETVALUE; Path=/; HttpOnly",
            "prefs=dark; Path=/; SameSite=Lax"]},
        "body": HOME},
    "https://site.example/login": {
        "status": 200,
        "final_url": "https://site.example/login",
        "headers": {}, "body": LOGIN},
    "https://site.example/pay": {
        "status": 200, "final_url": "https://site.example/pay",
        "headers": {}, "body": PAY},
    "https://site.example/ext": {
        "status": 200, "final_url": "https://site.example/ext",
        "headers": {}, "body": EXT},
}


def fake_fetch_factory(calls):
    def fetch(url):
        calls.append(url)
        if url == "https://site.example":
            url = "https://site.example/"
        if url in PAGES:
            return dict(PAGES[url])
        raise OSError("no page")
    return fetch


class TokenNameTest(unittest.TestCase):
    def test_documented_names(self):
        for name in ("csrfmiddlewaretoken", "_token",
                     "authenticity_token",
                     "__RequestVerificationToken", "_csrf",
                     "my_csrf_field", "user_token", "token"):
            self.assertTrue(bot._csrf_is_token_name(name),
                            name)

    def test_non_token_names(self):
        for name in ("q", "user", "amount", "session",
                     "tokenize", "tokens"):
            self.assertFalse(bot._csrf_is_token_name(name),
                             name)


class SessionCookieNameTest(unittest.TestCase):
    def test_session_names(self):
        for name in ("sessionid", "PHPSESSID", "connect.sid",
                     "laravel_session", "my_session_id",
                     "JSESSIONID"):
            self.assertTrue(bot._csrf_is_session_cookie(name),
                            name)

    def test_non_session_names(self):
        for name in ("prefs", "consider", "residence",
                     "csrftoken", "theme"):
            self.assertFalse(
                bot._csrf_is_session_cookie(name), name)


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.res = bot.csrf_collect(
            "site.example",
            fetch=fake_fetch_factory(self.calls))

    def test_ok_and_pages_bounded(self):
        self.assertTrue(self.res["ok"])
        # homepage + login + pay (ext has no forms -> skipped)
        self.assertEqual(len(self.res["pages"]), 3)
        self.assertNotIn("https://other.example/away",
                         self.calls)
        self.assertNotIn("https://site.example/style.css",
                         self.calls)

    def test_form_verdicts_exact(self):
        forms = {(f["page"].rstrip("/").rsplit("/", 1)[-1]
                  or "home"): f for f in self.res["forms"]}
        self.assertEqual(len(self.res["forms"]), 3)
        login = [f for f in self.res["forms"]
                 if f["page"].endswith("/login")][0]
        self.assertEqual(login["kind"], "protected")
        self.assertEqual(login["token"], "csrfmiddlewaretoken")
        self.assertFalse(login["cross_host"])
        pay = [f for f in self.res["forms"]
               if f["page"].endswith("/pay")][0]
        self.assertEqual(pay["kind"], "unprotected")
        self.assertIsNone(pay["token"])
        self.assertTrue(pay["cross_host"])
        self.assertEqual(pay["action_host"], "other.example")
        search = [f for f in self.res["forms"]
                  if f["method"] == "get"][0]
        self.assertEqual(search["kind"], "get")

    def test_cookie_values_never_surface(self):
        cookies = self.res["cookies"]
        self.assertEqual(len(cookies), 2)
        sess = [c for c in cookies if c["session"]]
        self.assertEqual(len(sess), 1)
        self.assertEqual(sess[0]["name"], "sessionid")
        self.assertIsNone(sess[0]["samesite"])
        card = bot.csrf_card_lookup(
            "site.example",
            fetch=fake_fetch_factory([]))
        self.assertNotIn("TOPSECRETVALUE", card)
        self.assertIn("كوكي جلسة بلا SameSite", card)
        self.assertIn("لا رمز CSRF ظاهر", card)
        self.assertIn("csrfmiddlewaretoken", card)

    def test_homepage_failure_is_honest(self):
        def boom(url):
            raise OSError("down")
        res = bot.csrf_collect("site.example", fetch=boom)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّبت زيارة الصفحة", res["text"])


class FormlessTest(unittest.TestCase):
    def test_honest_zero(self):
        def fetch(url):
            return {"status": 200, "final_url": url,
                    "headers": {},
                    "body": "<html><body>نص فقط</body></html>"}
        res = bot.csrf_collect("plain.example", fetch=fetch)
        self.assertTrue(res["ok"])
        self.assertEqual(res["forms"], [])
        card = bot.csrf_card_lookup("plain.example",
                                    fetch=fetch)
        self.assertIn("لا نماذج", card)


class InterplayTest(unittest.TestCase):
    def test_no_note_when_samesite_present(self):
        pages = dict(PAGES)
        pages["https://site.example/"] = dict(
            PAGES["https://site.example/"])
        pages["https://site.example/"]["headers"] = {
            "set-cookie": ["sessionid=x; Path=/; "
                           "SameSite=Strict"]}
        pages["https://site.example"] = \
            pages["https://site.example/"]
        def fetch(url):
            return dict(pages[url])
        card = bot.csrf_card_lookup("site.example",
                                    fetch=fetch)
        self.assertNotIn("ملاحظة وضع", card)
        self.assertIn("SameSite=Strict", card)

    def test_no_note_without_post_forms(self):
        def fetch(url):
            return {"status": 200, "final_url": url,
                    "headers": {"set-cookie": [
                        "sessionid=x; Path=/"]},
                    "body": '<form method="get" action="/s">'
                            '<input name="q"></form>'}
        card = bot.csrf_card_lookup("getonly.example",
                                    fetch=fetch)
        self.assertNotIn("ملاحظة وضع", card)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_button_and_prompt(self):
        callbacks = [d for row in bot.MAIN_KB["inline_keyboard"]
                     for b in row
                     for d in [b["callback_data"]]]
        self.assertIn("csrf_card", callbacks)
        self.assertIn("CSRF", bot.CSRF_PROMPT)


if __name__ == "__main__":
    unittest.main()
