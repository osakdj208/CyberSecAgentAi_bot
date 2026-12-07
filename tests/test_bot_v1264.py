"""Tests for bot v12.64 — «توأم الهدف» (/twin).

The twin as a composition over the existing public
legs, with every fetcher stubbed: a two-root build
with a hand-designed failure matrix (each failed
leg declared by name in the card, the atlas marked
partial, the other legs unaffected); the CT leg's
stored-source discipline (dossier map + radar
census first, live crt.sh only when neither covers
the root, the source named); storage rotation
(current + previous only); /twinshow rendering
from storage with ALL fetchers poisoned (zero
network, the /programshow pattern); the refresh
diff on a hand-computed fixture (1 new CT name +
1 tech change + 1 TLS delta + 1 DNS change =
exactly 4 changes) and the no-change refresh; a
leg failed in either snapshot never being diffed;
the roots cap inherited from the dossier; the
names store cap; missing-dossier honesty; the
own-data-only discipline (non-leak); and the
handler flows (/twin, /twinshow, /twinrefresh,
the two-step states, the twin_card callback).
"""
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 641001
OTHER = 641002
CHAT = 777641

UTC = datetime.timezone.utc
NOW = datetime.datetime(
    2026, 12, 7, 12, 0, tzinfo=UTC).timestamp()
NOW2 = NOW + 86400
NOW3 = NOW + 2 * 86400

PROG = "برنامج مثال"


def entry(names, **kw):
    e = {"name_value": names}
    e.update(kw)
    return e


CT_COM_V1 = [entry(
    "example.com\nwww.example.com\napi.example.com",
    not_before="2025-01-10T00:00:00")]
CT_COM_V2 = [entry(
    "example.com\nwww.example.com\napi.example.com\n"
    "new.example.com",
    not_before="2025-01-10T00:00:00")]
CT_ORG = [entry("example.org\nmail.example.org",
                not_before="2025-02-01T00:00:00")]


def crtsh_of(table, calls=None):
    def _fetch(root):
        if calls is not None:
            calls.append(root)
        return table.get(root)
    return _fetch


DNS_V1 = {
    ("example.com", "A"): ["93.184.216.34"],
    ("example.com", "AAAA"): [],
    ("example.com", "MX"): ["10 mail.example.com"],
    ("example.com", "NS"): ["ns1.example.com"],
    ("example.com", "TXT"): ["v=spf1 -all"],
    ("example.org", "A"): ["192.0.2.5"],
    ("example.org", "NS"): ["ns1.example.org"],
}
DNS_V2 = dict(DNS_V1)
DNS_V2[("example.com", "A")] = [
    "93.184.216.34", "93.184.216.35"]


def doh_of(table):
    def _q(name, rtype):
        return table.get((name, rtype))
    return _q


def tech_fetch_v1(url):
    if "example.org" in url:
        raise OSError("down")
    return {"final_url": url, "status": 200,
            "headers": {"server": "nginx/1.25"},
            "cookies": "", "body": "<html></html>",
            "truncated": False}


def tech_fetch_v2(url):
    if "example.org" in url:
        raise OSError("down")
    return {"final_url": url, "status": 200,
            "headers": {"server": "nginx/1.25"},
            "cookies": "laravel_session=abc",
            "body": "<html></html>",
            "truncated": False}


def _probe(not_after, days_left):
    return {
        "default": {"ok": True, "version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "cipher_bits": 256},
        "protocols": {},
        "cert": {"issuer": "Let's Encrypt R3",
                 "not_after": not_after,
                 "not_before": datetime.datetime(
                     2025, 1, 1, tzinfo=UTC),
                 "days_left": days_left,
                 "sans": ["example.com"],
                 "subject_cn": "example.com",
                 "self_signed": False,
                 "name_mismatch": False,
                 "expired": False,
                 "not_yet_valid": False,
                 "key_bits": 256},
        "verify": {"ok": True},
        "hsts": {"ok": True, "present": True,
                 "value": "max-age=63072000"}}


TLS_V1 = _probe(datetime.datetime(2027, 1, 15,
                                  tzinfo=UTC), 404)
TLS_V2 = _probe(datetime.datetime(2027, 7, 15,
                                  tzinfo=UTC), 585)
TLS_DEAD = {"default": {"ok": False,
                        "error": "OSError"},
            "protocols": {}, "cert": None,
            "verify": {"ok": None},
            "hsts": {"ok": False, "present": None,
                     "value": None}}


def tls_of(table):
    def _probe_fn(host):
        return table[host]
    return _probe_fn


def exposed_fetch(url):
    return {"final_url": url, "status": 404,
            "body": b"not found"}


def headers_fetch_mixed(url, origin=None):
    if "example.com" in url:
        raise OSError("down")
    return {"status": 200, "final_url": url,
            "headers": {
                "strict-transport-security":
                    ["max-age=63072000"],
                "x-content-type-options":
                    ["nosniff"]}}


def headers_fetch_ok(url, origin=None):
    return {"status": 200, "final_url": url,
            "headers": {
                "strict-transport-security":
                    ["max-age=63072000"],
                "x-content-type-options":
                    ["nosniff"]}}


FETCH_V1 = dict(
    crtsh_entries=crtsh_of(
        {"example.com": CT_COM_V1,
         "example.org": CT_ORG}),
    doh_query=doh_of(DNS_V1),
    tech_fetch=tech_fetch_v1,
    tls_probe_fn=tls_of({"example.com": TLS_V1,
                         "example.org": TLS_DEAD}),
    exposed_fetch=exposed_fetch,
    headers_fetch=headers_fetch_mixed)

FETCH_ONE_V1 = dict(
    crtsh_entries=crtsh_of({"example.com": CT_COM_V1}),
    doh_query=doh_of(DNS_V1),
    tech_fetch=tech_fetch_v1,
    tls_probe_fn=tls_of({"example.com": TLS_V1}),
    exposed_fetch=exposed_fetch,
    headers_fetch=headers_fetch_ok)

FETCH_ONE_V2 = dict(
    crtsh_entries=crtsh_of({"example.com": CT_COM_V2}),
    doh_query=doh_of(DNS_V2),
    tech_fetch=tech_fetch_v2,
    tls_probe_fn=tls_of({"example.com": TLS_V2}),
    exposed_fetch=exposed_fetch,
    headers_fetch=headers_fetch_ok)


def make_dossier(uid=USER, name=PROG,
                 in_assets=("example.com",
                            "example.org"),
                 map_data=None):
    extracted = {"in": list(in_assets), "out": [],
                 "prohibitions": [], "headers": [],
                 "bounty": []}
    bot._prog_save_dossier(
        uid, name, extracted, "نص سياسة محفوظ",
        map_data if map_data is not None else
        {"built_ts": NOW, "roots": {},
         "skipped": []},
        NOW)


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM program_twins")
        c.execute("DELETE FROM program_dossiers")
        c.execute("DELETE FROM radar_programs")
        c.execute("DELETE FROM radar_roots")
        c.execute("DELETE FROM radar_names")


class TestBuildMixedFailures(unittest.TestCase):

    def setUp(self):
        clean()

    def test_two_roots_failure_matrix(self):
        make_dossier()
        card = bot.twin_build_card(
            USER, PROG, now=NOW, **FETCH_V1)
        self.assertIn("بُني توأم", card)
        self.assertIn("كيف تدرس هذا التوأم", card)
        t = bot.twin_get(USER, PROG)
        self.assertIsNotNone(t)
        self.assertIsNone(t["previous"])
        snap = t["current"]
        self.assertEqual(snap["built_ts"], NOW)
        com = snap["roots"]["example.com"]
        org = snap["roots"]["example.org"]
        # CT legs: live census (no stored sources).
        self.assertTrue(com["ct"]["ok"])
        self.assertEqual(com["ct"]["count"], 3)
        self.assertEqual(com["ct"]["source"],
                         "crt.sh مباشرة")
        self.assertEqual(com["ct"]["earliest"],
                         "2025-01-10")
        self.assertEqual(org["ct"]["count"], 2)
        # example.com: only headers failed.
        self.assertTrue(com["dns"]["ok"])
        self.assertTrue(com["tech"]["ok"])
        self.assertTrue(com["tls"]["ok"])
        self.assertTrue(com["exposed"]["ok"])
        self.assertFalse(com["headers"]["ok"])
        self.assertEqual(
            com["tech"]["items"],
            [{"name": "الخادم",
              "detail": "nginx/1.25"}])
        self.assertEqual(com["tls"]["not_after"],
                         "2027-01-15")
        self.assertEqual(com["tls"]["days_left"], 404)
        # example.org: tech + tls failed, DNS partial.
        self.assertFalse(org["tech"]["ok"])
        self.assertFalse(org["tls"]["ok"])
        self.assertTrue(org["dns"]["ok"])
        self.assertEqual(org["dns"]["failed_types"],
                         ["AAAA", "MX", "TXT"])
        self.assertTrue(org["headers"]["ok"])
        # The card names every failed leg: 3 in all.
        self.assertEqual(card.count("تعذّرت هذه "
                                    "الساق"), 3)
        self.assertIn("تعذّرت استعلامات "
                      "AAAA، MX، TXT", card)
        self.assertIn("الأطلس جزئي", card)


class TestCtStoredSources(unittest.TestCase):

    def setUp(self):
        clean()

    def test_map_and_radar_feed_no_live_call(self):
        # Radar first: stored census for example.com.
        bot.radar_register_card(
            USER, PROG + "\nexample.com",
            crtsh_entries=crtsh_of(
                {"example.com": CT_COM_V1}), now=NOW)
        map_data = {
            "built_ts": NOW,
            "roots": {"example.com": {
                "count": 2,
                "names": ["example.com",
                          "www.example.com"],
                "failed": False, "truncated": False}},
            "skipped": []}
        make_dossier(in_assets=("example.com",),
                     map_data=map_data)

        def poison(root):
            raise AssertionError(
                "live crt.sh must not be consulted")

        card = bot.twin_build_card(
            USER, PROG, now=NOW, crtsh_entries=poison,
            doh_query=doh_of(DNS_V1),
            tech_fetch=tech_fetch_v1,
            tls_probe_fn=tls_of(
                {"example.com": TLS_V1}),
            exposed_fetch=exposed_fetch,
            headers_fetch=headers_fetch_ok)
        ct = bot.twin_get(USER, PROG)["current"][
            "roots"]["example.com"]["ct"]
        self.assertTrue(ct["ok"])
        self.assertEqual(
            ct["names"],
            ["api.example.com", "example.com",
             "www.example.com"])
        self.assertEqual(ct["count"], 3)
        self.assertEqual(
            ct["source"],
            "خريطة ملف البرنامج + رادار الأصول")
        self.assertEqual(ct["earliest"], "2025-01-10")
        self.assertIn("خريطة ملف البرنامج + رادار "
                      "الأصول", card)

    def test_live_failure_is_a_failed_leg(self):
        make_dossier(in_assets=("example.com",))
        snap = bot.twin_build_snapshot(
            USER, bot.program_get_dossier(USER, PROG),
            now=NOW,
            crtsh_entries=crtsh_of({}),
            doh_query=doh_of(DNS_V1),
            tech_fetch=tech_fetch_v1,
            tls_probe_fn=tls_of(
                {"example.com": TLS_V1}),
            exposed_fetch=exposed_fetch,
            headers_fetch=headers_fetch_ok)
        self.assertFalse(
            snap["roots"]["example.com"]["ct"]["ok"])


class TestShowZeroFetch(unittest.TestCase):

    def setUp(self):
        clean()

    def test_show_renders_from_storage_only(self):
        make_dossier(in_assets=("example.com",))
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        boom = mock.Mock(
            side_effect=AssertionError("network!"))
        with mock.patch.object(bot, "_crtsh_entries",
                               boom), \
                mock.patch.object(bot, "_doh_query",
                                  boom), \
                mock.patch.object(bot, "_tech_fetch",
                                  boom), \
                mock.patch.object(bot, "tls_probe",
                                  boom), \
                mock.patch.object(bot, "_exposed_fetch",
                                  boom), \
                mock.patch.object(bot, "_headers_fetch",
                                  boom), \
                mock.patch.object(
                        bot, "twin_build_snapshot", boom):
            card = bot.twin_show_card(USER, PROG)
        self.assertIn("توأم الهدف", card)
        self.assertIn("example.com", card)
        self.assertIn("nginx/1.25", card)
        self.assertIn("كيف تدرس هذا التوأم", card)
        self.assertIn("ليس نتائج ثغرات", card)

    def test_show_unknown_name(self):
        card = bot.twin_show_card(USER, "لا يوجد")
        self.assertIn("ليس لديك توأم محفوظ", card)


class TestRefreshDiff(unittest.TestCase):

    def setUp(self):
        clean()
        make_dossier(in_assets=("example.com",))

    def test_hand_computed_diff_is_four(self):
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        card = bot.twin_build_card(USER, PROG,
                                   now=NOW2,
                                   **FETCH_ONE_V2)
        self.assertIn("التغييرات منذ آخر بناء: 4",
                      card)
        self.assertIn("new.example.com", card)
        self.assertIn("أسماء جديدة في سجلّات "
                      "الشهادات", card)
        self.assertIn("إطار عمل: Laravel", card)
        self.assertIn("2027-01-15 ← 2027-07-15",
                      card)
        self.assertIn("93.184.216.35", card)
        diff = bot.twin_diff(
            bot.twin_get(USER, PROG)["previous"],
            bot.twin_get(USER, PROG)["current"])
        self.assertEqual(diff["total"], 4)
        root = diff["roots"]["example.com"]
        self.assertEqual(root["ct_added"],
                         ["new.example.com"])
        self.assertEqual(root["ct_removed"], [])
        self.assertEqual(root["tech_added"],
                         ["إطار عمل: Laravel"])
        self.assertEqual(
            root["dns"]["A"]["added"],
            ["93.184.216.35"])
        self.assertIsNotNone(root["tls"])

    def test_no_change_refresh(self):
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        card = bot.twin_build_card(USER, PROG,
                                   now=NOW2,
                                   **FETCH_ONE_V1)
        self.assertIn("لا تغيير منذ آخر بناء", card)

    def test_rotation_keeps_current_and_previous(self):
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        bot.twin_build_card(USER, PROG, now=NOW2,
                            **FETCH_ONE_V2)
        bot.twin_build_card(USER, PROG, now=NOW3,
                            **FETCH_ONE_V1)
        t = bot.twin_get(USER, PROG)
        self.assertEqual(t["current"]["built_ts"],
                         NOW3)
        self.assertEqual(t["previous"]["built_ts"],
                         NOW2)

    def test_failed_leg_never_diffed(self):
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        broken = dict(FETCH_ONE_V2)
        broken["tech_fetch"] = tech_fetch_v1
        broken["tech_fetch"] = \
            lambda url: (_ for _ in ()).throw(
                OSError("down"))
        card = bot.twin_build_card(USER, PROG,
                                   now=NOW2, **broken)
        # tech failed in the new build: not compared,
        # no tech change claimed; the other three
        # changes (CT, TLS, DNS) still count.
        self.assertIn("التغييرات منذ آخر بناء: 3",
                      card)
        self.assertIn("لم تُقارَن", card)
        self.assertNotIn("إطار عمل: Laravel", card)


class TestCapsAndHonesty(unittest.TestCase):

    def setUp(self):
        clean()

    def test_missing_dossier(self):
        card = bot.twin_build_card(USER, "شبح")
        self.assertIn("ليس لديك ملف برنامج", card)
        self.assertIsNone(bot.twin_get(USER, "شبح"))

    def test_roots_cap_from_dossier(self):
        assets = [f"r{i:02d}.example.net"
                  for i in range(1, 13)]
        make_dossier(in_assets=tuple(assets))
        empty = crtsh_of({r: [] for r in assets})
        snap = bot.twin_build_snapshot(
            USER, bot.program_get_dossier(USER, PROG),
            now=NOW, crtsh_entries=empty,
            doh_query=doh_of({}),
            tech_fetch=lambda url: {
                "final_url": url, "status": 200,
                "headers": {}, "cookies": "",
                "body": "", "truncated": False},
            tls_probe_fn=tls_of(
                {r: TLS_DEAD for r in assets}),
            exposed_fetch=exposed_fetch,
            headers_fetch=headers_fetch_ok)
        self.assertEqual(len(snap["roots"]), 10)
        self.assertEqual(
            snap["skipped"],
            ["r11.example.net", "r12.example.net"])

    def test_names_store_cap(self):
        names = "\n".join(
            ["example.com"] + [
                f"n{i:03d}.example.com"
                for i in range(600)])
        make_dossier(in_assets=("example.com",))
        snap = bot.twin_build_snapshot(
            USER, bot.program_get_dossier(USER, PROG),
            now=NOW,
            crtsh_entries=crtsh_of(
                {"example.com": [entry(names)]}),
            doh_query=doh_of(DNS_V1),
            tech_fetch=tech_fetch_v1,
            tls_probe_fn=tls_of(
                {"example.com": TLS_V1}),
            exposed_fetch=exposed_fetch,
            headers_fetch=headers_fetch_ok)
        ct = snap["roots"]["example.com"]["ct"]
        self.assertEqual(ct["count"], 601)
        self.assertEqual(len(ct["names"]), 500)
        self.assertTrue(ct["truncated"])


class TestNonLeak(unittest.TestCase):

    def setUp(self):
        clean()

    def test_other_user_sees_nothing(self):
        make_dossier(in_assets=("example.com",))
        bot.twin_build_card(USER, PROG, now=NOW,
                            **FETCH_ONE_V1)
        self.assertIsNone(bot.twin_get(OTHER, PROG))
        card = bot.twin_show_card(OTHER, PROG)
        self.assertIn("ليس لديك توأم محفوظ", card)
        card = bot.twin_build_card(OTHER, PROG,
                                   now=NOW,
                                   **FETCH_ONE_V1)
        self.assertIn("ليس لديك ملف برنامج", card)
        # The owner's twin is untouched.
        self.assertIsNotNone(bot.twin_get(USER, PROG))


class TestTwinHandlers(unittest.TestCase):

    def setUp(self):
        clean()
        make_dossier(in_assets=("example.com",))
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def _patched(self):
        return mock.patch.multiple(
            bot, _crtsh_entries=FETCH_ONE_V1[
                "crtsh_entries"],
            _doh_query=FETCH_ONE_V1["doh_query"],
            _tech_fetch=FETCH_ONE_V1["tech_fetch"],
            tls_probe=FETCH_ONE_V1["tls_probe_fn"],
            _exposed_fetch=exposed_fetch,
            _headers_fetch=headers_fetch_ok)

    def test_command_and_state_flows(self):
        with self._patched():
            bot.handle_message(self.msg("/twin"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "twin_await_name")
            self.assertIn("توأم الهدف",
                          self.texts()[-1])
            bot.handle_message(self.msg(PROG))
            self.assertIn("بُني توأم",
                          self.texts()[-1])
            self.assertNotIn(CHAT, bot.STATE)
            bot.handle_message(
                self.msg("/twinshow " + PROG))
            self.assertIn("توأم الهدف",
                          self.texts()[-1])
            bot.handle_message(
                self.msg("/twinrefresh " + PROG))
            self.assertIn("لا تغيير منذ آخر بناء",
                          self.texts()[-1])
            bot.handle_message(self.msg("/twinshow"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "twinshow_await_name")
            bot.handle_message(self.msg(PROG))
            self.assertIn("توأم الهدف",
                          self.texts()[-1])

    def test_twins_command_not_swallowed(self):
        # Regression: the pre-existing /twins
        # (exposed twins) command must keep its own
        # route — /twin's prefix must not eat it,
        # and /twinshow must not be eaten by it.
        bot.handle_message(self.msg("/twins"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "twins_await_domain")
        bot.STATE.pop(CHAT, None)
        bot.handle_message(self.msg("/twinshow"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "twinshow_await_name")

    def test_one_shot_build(self):
        with self._patched():
            bot.handle_message(self.msg("/twin " + PROG))
            self.assertIn("بُني توأم",
                          self.texts()[-1])

    def test_callback_button(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "twin_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "twin_await_name")

    def test_catalog_and_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")
        self.assertIn("(58) توأم الهدف",
                      bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("twin_card", flat)


if __name__ == "__main__":
    unittest.main()
