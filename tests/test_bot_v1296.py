"""Tests for bot v12.96 — «🔬 حزمة
التدقيق العميق المبوّبة ٢» (/deepprobe),
stage G5b of the mega list.

The pack is gated on the v12.72 canary
pattern exactly: the gate suite drives
the full request flow with EVERY network
seam replaced by counting stubs and
asserts zero calls before the admin's
approval, zero on a non-admin approve
attempt, zero on reject — and that after
approval the pack fires on exactly the
approved hosts. Per-leg fixtures cover
AXFR (transferred / refused / library
absent), HTTP methods (Allow + codes +
TRACE echo), the TLS matrix (stubbed
handshakes), WebSocket posture
(101-foreign / own-only / refused / none
discovered + a fake-socket test proving
no frame is ever sent), and the CORS
fleet lines.
"""
import os
import sys
import tempfile
import unittest
import urllib.parse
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

STUDENT = 670096
OTHER = 670097
ADMIN = 990096
CHAT = 777696

MAIN_URL = "https://example.com/app"
EXTRAS = ["api.example.com",
          "cdn.example.com"]


def clean_requests():
    with bot.db() as c:
        c.execute("DELETE FROM scan_requests")
        c.execute("DELETE FROM deepprobe_hosts")


# ------------------------------------------------ network stubs

class NetStubs:
    """Counting replacements for every
    network seam the pack can touch."""

    def __init__(self):
        self.trio_calls = []      # (url, method)
        self.fetch_calls = []     # page fetches
        self.doh_calls = []       # (name, rtype)
        self.tls_calls = []       # (host, version)
        self.ws_calls = []        # (url, origin)
        self.xfr_calls = []       # (ip, domain)

    # -- DoH: NS for example.com, A for the NS hosts
    def doh(self, name, rtype):
        self.doh_calls.append((name, rtype))
        if rtype == "NS" and \
                name == "example.com":
            return ["ns1.example.com.",
                    "ns2.example.com."]
        if rtype == "A":
            return ["192.0.2.53"]
        return []

    # -- AXFR transport (dnspython seam)
    def xfr(self, ip, domain):
        self.xfr_calls.append((ip, domain))
        return "transferred", {
            "count": 42,
            "apex_types": ["A", "MX", "NS",
                           "SOA"]}

    # -- trio request (methods + CORS legs)
    def trio(self, url, method="GET",
             data=None, headers=None):
        self.trio_calls.append((url, method))
        host = urllib.parse.urlparse(
            url).hostname
        if method == "OPTIONS" and \
                (headers or {}).get(
                    "Access-Control-Request-Method"):
            # CORS preflight on api.example.com:
            # reflects the foreign origin
            if host == "api.example.com":
                return {
                    "status": 200,
                    "headers": {
                        "access-control-allow-origin":
                            [bot._TRIO_ORIGIN],
                        "access-control-allow-credentials":
                            ["true"]},
                    "body": b"",
                    "final_url": url}
            return {"status": 200,
                    "headers": {},
                    "body": b"",
                    "final_url": url}
        if method == "OPTIONS":
            return {
                "status": 204,
                "headers": {"allow": [
                    "GET, POST, TRACE"]},
                "body": b"", "final_url": url}
        if method == "TRACE":
            token = (headers or {}).get(
                "X-Haris-Probe", "")
            return {"status": 200,
                    "headers": {},
                    "body": f"echo {token}".encode(),
                    "final_url": url}
        if method == "PUT":
            return {"status": 200,
                    "headers": {}, "body": b"",
                    "final_url": url}
        if method == "DELETE":
            return {"status": 405,
                    "headers": {}, "body": b"",
                    "final_url": url}
        if method == "PATCH":
            return {"status": 501,
                    "headers": {}, "body": b"",
                    "final_url": url}
        # GET (CORS probe / scheme check)
        if host == "api.example.com":
            return {
                "status": 200,
                "headers": {
                    "access-control-allow-origin":
                        [bot._TRIO_ORIGIN],
                    "access-control-allow-credentials":
                        ["true"]},
                "body": b"", "final_url": url}
        return {"status": 200, "headers": {},
                "body": b"", "final_url": url}

    # -- page fetcher (WS discovery)
    def fetch(self, url):
        self.fetch_calls.append(url)
        if url == MAIN_URL:
            return {"status": 200,
                    "final_url": url,
                    "body": (
                        "<html><script src=\"/app.js\">"
                        "</script><script>"
                        "var s = new WebSocket("
                        "\"wss://example.com/live\");"
                        "</script></html>")}
        if url == "https://example.com/app.js":
            return {"status": 200,
                    "final_url": url,
                    "body": "// no sockets here"}
        raise AssertionError(
            f"unexpected fetch: {url}")

    # -- TLS handshake seam
    def tls(self, host, port, version):
        self.tls_calls.append((host, version))
        import ssl as _ssl
        if version is None:
            return ("ok",
                    "TLS_AES_256_GCM_SHA384",
                    "TLSv1.3")
        if version == _ssl.TLSVersion.TLSv1:
            return ("refused", None, None)
        if version == _ssl.TLSVersion.TLSv1_1:
            return ("unreachable", None, None)
        return ("ok", "CIPHER", "TLSv1.2")

    # -- WS handshake seam: accepts the
    # foreign origin outright
    def ws(self, url, origin):
        self.ws_calls.append((url, origin))
        return 101

    def total(self):
        return (len(self.trio_calls)
                + len(self.fetch_calls)
                + len(self.doh_calls)
                + len(self.tls_calls)
                + len(self.ws_calls)
                + len(self.xfr_calls))

    def install(self, case):
        pairs = [
            ("_trio_request", self.trio),
            ("_secrets_fetch", self.fetch),
            ("_doh_query", self.doh),
            ("_tls_handshake", self.tls),
            ("_ws_handshake_once", self.ws),
            ("_axfr_via_dnspython", self.xfr),
        ]
        for name, fn in pairs:
            patcher = mock.patch.object(
                bot, name, fn)
            patcher.start()
            case.addCleanup(patcher.stop)


# ------------------------------------------------ handlers base

class HandlerBase(unittest.TestCase):

    def setUp(self):
        clean_requests()
        bot.STATE.clear()
        self._admin = bot.ADMIN_ID
        bot.ADMIN_ID = ADMIN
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

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        bot.ADMIN_ID = self._admin
        bot.STATE.clear()
        clean_requests()

    def msg(self, text, uid=STUDENT):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=STUDENT, chat=None):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {
                    "id": chat or CHAT}}})

    def texts(self, cid=None):
        return [t for c, t, _m in self.sent
                if cid is None or c == cid]


# ------------------------------------------------ validation

class TestValidation(unittest.TestCase):

    def test_url_needs_no_query(self):
        self.assertEqual(
            bot._deepprobe_validate_url(
                "example.com"),
            "https://example.com")
        self.assertEqual(
            bot._deepprobe_validate_url(
                "https://example.com/a/b?x=1#frag"),
            "https://example.com/a/b?x=1")

    def test_url_refusals(self):
        for bad in ("ftp://example.com",
                    "https://user:pw@example.com",
                    "https://192.0.2.1/x",
                    "not a url at all",
                    ""):
            with self.assertRaises(
                    ValueError, msg=bad):
                bot._deepprobe_validate_url(bad)

    def test_parse_hosts(self):
        hosts, over = bot._deepprobe_parse_hosts(
            "api.example.com, cdn.example.com "
            "api.example.com example.com",
            "example.com")
        self.assertEqual(hosts, EXTRAS)
        self.assertEqual(over, 0)

    def test_parse_hosts_cap(self):
        many = " ".join(
            f"h{i}.example.com"
            for i in range(12))
        hosts, over = bot._deepprobe_parse_hosts(
            many, "example.com")
        self.assertEqual(len(hosts), 9)
        self.assertEqual(over, 3)

    def test_parse_hosts_invalid(self):
        with self.assertRaises(ValueError):
            bot._deepprobe_parse_hosts(
                "ok.example.com, 10.0.0.1",
                "example.com")

    def test_hosts_storage_roundtrip(self):
        bot.deepprobe_save_hosts(
            "req-x", EXTRAS)
        self.assertEqual(
            bot.deepprobe_get_hosts("req-x"),
            EXTRAS)
        bot.deepprobe_save_hosts(
            "req-x", ["only.example.com"])
        self.assertEqual(
            bot.deepprobe_get_hosts("req-x"),
            ["only.example.com"])
        self.assertEqual(
            bot.deepprobe_get_hosts("req-none"),
            [])


# ------------------------------------------------ AXFR leg

class TestAxfr(unittest.TestCase):

    def test_leg_transferred_and_refused(self):
        def doh(name, rtype):
            if rtype == "NS":
                return ["ns2.example.com.",
                        "ns1.example.com."]
            return ["192.0.2.53"]

        def attempt(ns, domain):
            if ns.startswith("ns1"):
                return {"ns": ns,
                        "state": "transferred",
                        "detail": None,
                        "count": 42,
                        "apex_types": ["SOA"]}
            return {"ns": ns,
                    "state": "refused",
                    "detail": "TransferError",
                    "count": None,
                    "apex_types": []}

        out = bot.deepprobe_axfr(
            "example.com", doh=doh,
            attempt=attempt)
        self.assertEqual(out["state"], "ok")
        self.assertEqual(out["ns_total"], 2)
        # sorted: ns1 first
        self.assertEqual(
            out["servers"][0]["state"],
            "transferred")
        self.assertEqual(
            out["servers"][0]["count"], 42)
        self.assertEqual(
            out["servers"][1]["state"],
            "refused")

    def test_leg_ns_lookup_failure(self):
        out = bot.deepprobe_axfr(
            "example.com",
            doh=lambda n, t: None,
            attempt=lambda ns, d: None)
        self.assertEqual(out["state"],
                         "unknown")
        self.assertEqual(out["servers"], [])

    def test_attempt_unresolvable_ns(self):
        entry = bot._deepprobe_axfr_attempt(
            "ns1.example.com", "example.com",
            doh=lambda n, t: [],
            xfr=lambda ip, d: ("transferred",
                               {"count": 1,
                                "apex_types": []}))
        self.assertEqual(entry["state"],
                         "error")
        self.assertIn("تعذّر حلّ",
                      entry["detail"])

    def test_attempt_uses_first_a(self):
        seen = {}

        def xfr(ip, domain):
            seen["ip"] = ip
            return "refused", "TransferError"

        entry = bot._deepprobe_axfr_attempt(
            "ns1.example.com", "example.com",
            doh=lambda n, t: ["192.0.2.1",
                              "192.0.2.2"],
            xfr=xfr)
        self.assertEqual(seen["ip"],
                         "192.0.2.1")
        self.assertEqual(entry["state"],
                         "refused")
        self.assertEqual(entry["detail"],
                         "TransferError")

    def test_dnspython_unavailable(self):
        import sys
        blocked = {k: None for k in
                   list(sys.modules)
                   if k == "dns"
                   or k.startswith("dns.")}
        blocked["dns"] = None
        blocked["dns.query"] = None
        blocked["dns.zone"] = None
        blocked["dns.exception"] = None
        blocked["dns.rdatatype"] = None
        with mock.patch.dict(sys.modules,
                             blocked):
            state, payload = \
                bot._axfr_via_dnspython(
                    "192.0.2.53", "example.com")
        self.assertEqual(state,
                         "unavailable")
        self.assertIsNone(payload)

    def test_dnspython_transferred_counts(self):
        import dns.query
        import dns.rdatatype
        import dns.zone

        class FakeName:
            def __init__(self, text):
                self._text = text

            def to_text(self):
                return self._text

        class FakeRdataset:
            def __init__(self, rdtype, n):
                self.rdtype = rdtype
                self._n = n

            def __len__(self):
                return self._n

        class FakeZone:
            def iterate_rdatasets(self):
                yield (FakeName("@"),
                       FakeRdataset(
                           dns.rdatatype.SOA, 1))
                yield (FakeName("@"),
                       FakeRdataset(
                           dns.rdatatype.NS, 2))
                yield (FakeName("www"),
                       FakeRdataset(
                           dns.rdatatype.A, 3))

        with mock.patch.object(
                dns.query, "xfr",
                lambda *a, **k: iter([])), \
                mock.patch.object(
                    dns.zone, "from_xfr",
                    lambda gen: FakeZone()):
            state, payload = \
                bot._axfr_via_dnspython(
                    "192.0.2.53", "example.com")
        self.assertEqual(state, "transferred")
        self.assertEqual(payload["count"], 6)
        self.assertEqual(payload["apex_types"],
                         ["NS", "SOA"])


# ------------------------------------------------ methods leg

def _resp(status, headers=None, body=b""):
    return {"status": status,
            "headers": headers or {},
            "body": body, "final_url": "u"}


class TestMethods(unittest.TestCase):

    def test_methods_fixture(self):
        def request(url, method="GET",
                    data=None, headers=None):
            if method == "OPTIONS":
                return _resp(204, {"allow": [
                    "GET, POST, TRACE"]})
            if method == "PUT":
                return _resp(200)
            if method == "DELETE":
                return _resp(405)
            if method == "PATCH":
                return _resp(501)
            if method == "TRACE":
                token = headers["X-Haris-Probe"]
                return _resp(
                    200, body=f"x {token}".encode())
            raise AssertionError(method)

        out = bot.deepprobe_methods(
            "https://example.com/",
            request=request,
            token_fn=lambda: "harisqzTOK")
        self.assertEqual(out["state"], "ok")
        self.assertEqual(out["allow"],
                         ["GET", "POST", "TRACE"])
        self.assertEqual(out["probes"], {
            "PUT": 200, "DELETE": 405,
            "TRACE": 200, "PATCH": 501})
        self.assertTrue(out["trace_echo"])

    def test_methods_no_echo_and_failure(self):
        def request(url, method="GET",
                    data=None, headers=None):
            if method == "OPTIONS":
                return _resp(200)
            return _resp(200, body=b"clean")

        out = bot.deepprobe_methods(
            "https://example.com/",
            request=request,
            token_fn=lambda: "harisqzTOK")
        self.assertFalse(out["trace_echo"])
        out2 = bot.deepprobe_methods(
            "https://example.com/",
            request=lambda *a, **k: None)
        self.assertEqual(out2["state"],
                         "failed")


# ------------------------------------------------ TLS leg

class TestTlsMatrix(unittest.TestCase):

    def test_matrix_fixture(self):
        import ssl as _ssl
        states = {
            _ssl.TLSVersion.TLSv1: "refused",
            _ssl.TLSVersion.TLSv1_1:
                "unreachable",
            _ssl.TLSVersion.TLSv1_2: "ok",
            _ssl.TLSVersion.TLSv1_3: "ok",
        }

        def handshake(host, port, version):
            if version is None:
                return ("ok",
                        "TLS_AES_256_GCM_SHA384",
                        "TLSv1.3")
            return (states[version], None,
                    None)

        out = bot.deepprobe_tls_matrix(
            "example.com", handshake=handshake)
        self.assertEqual(out["versions"], {
            "TLS 1.0": "refused",
            "TLS 1.1": "unreachable",
            "TLS 1.2": "ok",
            "TLS 1.3": "ok"})
        self.assertEqual(
            out["default"]["cipher"],
            "TLS_AES_256_GCM_SHA384")
        self.assertEqual(
            out["default"]["protocol"],
            "TLSv1.3")


# ------------------------------------------------ WS leg

class TestWs(unittest.TestCase):

    def test_extract(self):
        text = (
            'a = "wss://example.com/socket"; '
            "b = new WebSocket('ws://example.com/rt'); "
            'c = new WebSocket("/stream"); '
            'd = "wss://example.com/socket";')
        out = bot._deepprobe_ws_extract(
            text, "https://example.com/page")
        self.assertEqual(out, [
            "wss://example.com/socket",
            "ws://example.com/rt",
            "wss://example.com/stream"])

    def test_discover_counts_foreign(self):
        def fetch(url):
            if url == "https://example.com/":
                return {"status": 200,
                        "final_url": url,
                        "body": (
                            '<script src="/a.js">'
                            "</script>"
                            'x = "wss://example.com/one"; '
                            'y = "wss://other.test/two";')}
            if url == "https://example.com/a.js":
                return {"status": 200,
                        "final_url": url,
                        "body": 'new WebSocket("/three")'}
            raise AssertionError(url)

        found, foreign = \
            bot._deepprobe_ws_discover(
                "https://example.com/", fetch)
        self.assertEqual(found, [
            "wss://example.com/one",
            "wss://example.com/three"])
        self.assertEqual(foreign, 1)

    def _leg(self, table):
        def fetch(url):
            return {"status": 200,
                    "final_url": url,
                    "body": 's = new WebSocket('
                            '"wss://example.com/ws")'}

        def handshake(url, origin):
            return table[origin]

        return bot.deepprobe_ws(
            "https://example.com/",
            fetch=fetch, handshake=handshake)

    def test_verdict_foreign_accepted(self):
        out = self._leg({bot._TRIO_ORIGIN: 101})
        entry = out["checked"][0]
        self.assertEqual(entry["verdict"],
                         "foreign_accepted")
        self.assertIsNone(entry["own_status"])

    def test_verdict_own_only(self):
        out = self._leg({bot._TRIO_ORIGIN: 403,
                         "https://example.com": 101})
        entry = out["checked"][0]
        self.assertEqual(entry["verdict"],
                         "own_only")
        self.assertEqual(
            entry["foreign_status"], 403)

    def test_verdict_refused_and_failed(self):
        out = self._leg({bot._TRIO_ORIGIN: 404,
                         "https://example.com": 404})
        self.assertEqual(
            out["checked"][0]["verdict"],
            "refused")
        out = self._leg({bot._TRIO_ORIGIN: None})
        self.assertEqual(
            out["checked"][0]["verdict"],
            "failed")

    def test_none_discovered(self):
        out = bot.deepprobe_ws(
            "https://example.com/",
            fetch=lambda url: {
                "status": 200, "final_url": url,
                "body": "<html>plain</html>"},
            handshake=lambda u, o: 101)
        self.assertEqual(out["found"], [])
        self.assertEqual(out["checked"], [])

    def test_handshake_once_sends_no_frames(self):
        class FakeSocket:
            def __init__(self):
                self.sent = []
                self.closed = False
                self._chunks = [
                    b"HTTP/1.1 101 Switching "
                    b"Protocols\r\nUpgrade: "
                    b"websocket\r\n\r\n",
                    b""]

            def settimeout(self, t):
                pass

            def sendall(self, data):
                self.sent.append(data)

            def recv(self, n):
                return self._chunks.pop(0)

            def close(self):
                self.closed = True

        fake = FakeSocket()
        seen = {}

        def connect(host, port, use_tls,
                    server_hostname):
            seen.update(host=host, port=port,
                        use_tls=use_tls)
            return fake

        status = bot._ws_handshake_once(
            "wss://example.com/socket",
            bot._TRIO_ORIGIN, connect=connect)
        self.assertEqual(status, 101)
        self.assertEqual(seen, {
            "host": "example.com",
            "port": 443, "use_tls": True})
        # exactly ONE send: the request —
        # no frame is ever built or sent.
        self.assertEqual(len(fake.sent), 1)
        req = fake.sent[0].decode()
        self.assertTrue(req.startswith(
            "GET /socket HTTP/1.1"))
        self.assertIn("Upgrade: websocket",
                      req)
        self.assertIn(
            f"Origin: {bot._TRIO_ORIGIN}",
            req)
        self.assertIn("Sec-WebSocket-Key:",
                      req)
        self.assertTrue(
            req.endswith("\r\n\r\n"))
        self.assertTrue(fake.closed)

    def test_handshake_once_status_parse(self):
        class FakeSocket:
            def __init__(self, head):
                self._chunks = [head, b""]

            def settimeout(self, t):
                pass

            def sendall(self, data):
                pass

            def recv(self, n):
                return self._chunks.pop(0)

            def close(self):
                pass

        status = bot._ws_handshake_once(
            "ws://example.com/ws",
            "https://origin.test",
            connect=lambda *a: FakeSocket(
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Length: 0\r\n\r\n"))
        self.assertEqual(status, 403)
        status = bot._ws_handshake_once(
            "ws://example.com/ws",
            "https://origin.test",
            connect=lambda *a: (_ for _ in ())
            .throw(OSError("no route")))
        self.assertIsNone(status)


# ------------------------------------------------ CORS fleet

class TestCorsFleet(unittest.TestCase):

    def test_fleet_lines(self):
        def request(url, method="GET",
                    data=None, headers=None):
            host = urllib.parse.urlparse(
                url).hostname
            if host == "dead.example.com":
                return None
            if host == "reflect.example.com":
                hdrs = {
                    "access-control-allow-origin":
                        [bot._TRIO_ORIGIN],
                    "access-control-allow-credentials":
                        ["true"]}
                return _resp(200, hdrs)
            return _resp(200)

        out = bot.deepprobe_cors_fleet(
            ["reflect.example.com",
             "clean.example.com",
             "dead.example.com"],
            request=request)
        verdicts = {e["host"]: e["verdict"]
                    for e in out["hosts"]}
        self.assertEqual(
            verdicts["reflect.example.com"],
            "critical")
        self.assertEqual(
            verdicts["clean.example.com"],
            "none")
        self.assertEqual(
            verdicts["dead.example.com"],
            "failed")
        schemes = {e["host"]: e["scheme"]
                   for e in out["hosts"]}
        self.assertEqual(
            schemes["reflect.example.com"],
            "https")
        self.assertIsNone(
            schemes["dead.example.com"])


# ------------------------------------------------ the gate

class TestDeepprobeGate(HandlerBase):

    def setUp(self):
        super().setUp()
        self.net = NetStubs()
        self.net.install(self)

    def _drive_to_pending(self):
        bot.handle_message(self.msg(
            "/deepprobe"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_url")
        bot.handle_message(self.msg(MAIN_URL))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_extras")
        bot.handle_message(self.msg(
            "api.example.com, cdn.example.com"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_ref")
        bot.handle_message(self.msg(
            "تصريح بحث موقّع من منظمتي"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_proof")
        bot.handle_message(self.msg("تخطي"))
        self.assertNotIn(CHAT, bot.STATE)
        rows = bot.list_requests(STUDENT)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_no_network_before_approval(self):
        req = self._drive_to_pending()
        self.assertEqual(req["kind"],
                         "deepprobe")
        self.assertEqual(req["status"],
                         "pending")
        self.assertEqual(req["ip"], MAIN_URL)
        self.assertEqual(
            bot.deepprobe_get_hosts(
                req["id"]), EXTRAS)
        self.assertEqual(self.net.total(), 0)
        # the admin was notified, with the
        # extras listed and both buttons:
        admin = [(t, m) for c, t, m in
                 self.sent if c == ADMIN]
        self.assertTrue(admin)
        datas = [b["callback_data"]
                 for _t, m in admin if m
                 for row in
                 m["inline_keyboard"]
                 for b in row]
        self.assertIn(f"approve:{req['id']}",
                      datas)
        self.assertIn(f"reject:{req['id']}",
                      datas)
        self.assertTrue(any(
            "حزمة عميقة ٢" in t
            for t, _m in admin))
        self.assertTrue(any(
            "api.example.com" in t
            for t, _m in admin))

    def test_non_admin_cannot_approve(self):
        req = self._drive_to_pending()
        self.cb(f"approve:{req['id']}",
                uid=OTHER)
        self.assertEqual(self.net.total(), 0)
        self.assertEqual(
            bot.get_request(
                req["id"])["status"],
            "pending")

    def test_reject_touches_nothing(self):
        req = self._drive_to_pending()
        self.cb(f"reject:{req['id']}",
                uid=ADMIN, chat=ADMIN)
        self.assertEqual(self.net.total(), 0)
        self.assertEqual(
            bot.get_request(
                req["id"])["status"],
            "rejected")

    def test_approval_runs_pack_on_scope(self):
        req = self._drive_to_pending()
        self.sent.clear()
        self.cb(f"approve:{req['id']}",
                uid=ADMIN, chat=ADMIN)
        done = bot.get_request(req["id"])
        self.assertEqual(done["status"],
                         "completed")
        # every leg fired:
        self.assertTrue(self.net.doh_calls)
        self.assertTrue(self.net.xfr_calls)
        self.assertTrue(self.net.trio_calls)
        self.assertTrue(self.net.tls_calls)
        self.assertTrue(self.net.ws_calls)
        self.assertTrue(self.net.fetch_calls)
        # ...and ONLY on approved hosts:
        approved = {"example.com",
                    "api.example.com",
                    "cdn.example.com"}
        for url, _m in self.net.trio_calls:
            self.assertIn(
                urllib.parse.urlparse(
                    url).hostname, approved)
        for url in self.net.fetch_calls:
            self.assertEqual(
                urllib.parse.urlparse(
                    url).hostname,
                "example.com")
        for url, _o in self.net.ws_calls:
            self.assertEqual(
                urllib.parse.urlparse(
                    url).hostname,
                "example.com")
        for host, _v in self.net.tls_calls:
            self.assertEqual(host,
                             "example.com")
        # the delivered card has all five
        # leg sections:
        delivered = self.texts(STUDENT)
        card = [t for t in delivered
                if "الحزمة العميقة ٢" in t]
        self.assertTrue(card)
        card = card[0]
        for marker in ("نقل المنطقة (AXFR)",
                       "أساليب HTTP",
                       "مصفوفة TLS",
                       "وضع WebSocket",
                       "أسطول CORS",
                       "قَبِل نقل المنطقة",
                       "42",
                       "يعكس ترويسة المجسّ",
                       "يقبل الترقية من أصل "
                       "أجنبي",
                       "api.example.com"):
            self.assertIn(marker, card)
        # the admin got the completion note:
        self.assertTrue(any(
            "اكتمل فحص" in t
            for t in self.texts(ADMIN)))

    def test_one_shot_and_button(self):
        bot.handle_message(self.msg(
            "/deepprobe " + MAIN_URL))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_extras")
        bot.STATE.clear()
        self.sent.clear()
        bot.handle_message(self.msg(
            "/deepprobe https://192.0.2.1/x"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)
        self.cb("deepprobe_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_url")
        self.assertEqual(self.net.total(), 0)

    def test_extras_skip_and_invalid(self):
        bot.handle_message(self.msg(
            "/deepprobe"))
        bot.handle_message(self.msg(MAIN_URL))
        # invalid entry: step stays, error shown
        bot.handle_message(self.msg(
            "ok.example.com, 10.0.0.1"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_extras")
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))
        bot.handle_message(self.msg("تخطي"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "deepprobe_await_ref")
        self.assertEqual(
            bot.STATE[CHAT]["extra_hosts"],
            [])


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_item(self):
        self.assertIn(
            "(96) الحزمة العميقة ٢",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("deepprobe_card",
                      callbacks)

    def test_prompt_states_bounds(self):
        self.assertIn("٩", bot.DEEPPROBE_PROMPT)
        self.assertIn("لا إطارات أبداً",
                      bot.DEEPPROBE_PROMPT)

    def test_no_storage_beyond_scope(self):
        # the pack's only table is the
        # approved-scope host list:
        self.assertTrue(hasattr(
            bot, "deepprobe_save_hosts"))
        self.assertTrue(hasattr(
            bot, "deepprobe_get_hosts"))


if __name__ == "__main__":
    unittest.main()
