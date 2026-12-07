"""Tests for bot v12.94 — «🗺️ التعداد
الكامل لسطح API» (/apifull), mega-list
stage G4: the full API-surface census of
one domain assembled from its published
specification (OpenAPI/Swagger read as
the document it is), the public archive
indexes (published signal rule), and the
public crawl plus the apimap machinery
over the crawl's JS — merged by (host,
normalized path), endpoints enumerated
and never called.

Fixtures carry INDEPENDENTLY hand-computed
expectations: the OpenAPI fixture has 5
paths and 7 operations (a «parameters»
key is not an operation); the archive
fixture's 7 URLs yield exactly 6 API-like
entries (the numeric id normalizes to
{id}); the crawl fixture yields 3 distinct
paths (one from its API-like group, three
sightings from one JS file); the merge of
the three worlds is exactly 11 entries
with contribution counts 5/6/3, and the
full-run request log proves no enumerated
endpoint is ever requested.
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)

import bot  # noqa: E402

CHAT = 424242
USER = 964567764
DOMAIN = "example.com"


# ------------------------------------------------ fetch stubs

def F(status, body="", oversize=False):
    """The v12.94 (_apif_fetch) result shape."""
    return {"status": status, "body": body,
            "content_type": "", "location": None,
            "oversize": oversize,
            "error": None, "error_kind": None}


def FE(kind):
    return {"status": None, "body": "",
            "content_type": "", "location": None,
            "oversize": False,
            "error": "URLError", "error_kind": kind}


class ApifRouter:
    """Recording router for _apif_fetch
    (spec locations + JS files)."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, timeout=None):
        self.calls.append(url)
        return self.routes.get(url, F(404))


def C(status, body="", ctype="text/html"):
    """The _crawl_fetch result shape."""
    return {"status": status,
            "content_type": ctype, "body": body,
            "location": None}


class CrawlRouter:
    """Recording router for _crawl_fetch."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, timeout=None):
        self.calls.append(url)
        return self.routes.get(
            url, C(404, "", "text/html"))


def arch_rows(*urls):
    return ([{"url": url,
              "ts": "20240101000000",
              "status": "200",
              "mime": "text/html"}
             for url in urls], False)


# ------------------------------------------------ fixtures

SPEC_DOC = {
    "openapi": "3.0.3",
    "info": {"title": "Acme API",
             "version": "2.1.0"},
    "servers": [
        {"url": "https://api.example.com/v1"},
        {"url": "https://example.com/v1"}],
    "paths": {
        "/api/v1/users": {"get": {}, "post": {}},
        "/api/v1/users/{id}": {
            "get": {}, "delete": {}},
        "/api/v1/orders": {"get": {}},
        "/api/v1/status": {
            "get": {},
            "parameters": [{"name": "verbose"}]},
        "/api/v1/search": {"get": {}}},
    "components": {"securitySchemes": {
        "bearerAuth": {
            "type": "http", "scheme": "bearer",
            "description":
                "JWT bearer token for API access"},
        "apiKey": {
            "type": "apiKey", "name": "X-Api-Key",
            "in": "header"}}}}

SPEC_TEXT = json.dumps(SPEC_DOC)

SWAGGER_DOC = {
    "swagger": "2.0",
    "info": {"title": "Legacy API", "version": 1},
    "host": "api.example.com",
    "basePath": "/v2",
    "schemes": ["https"],
    "paths": {
        "/items": {"get": {}},
        "/items/{itemId}": {"put": {}}},
    "securityDefinitions": {
        "oauth": {
            "type": "oauth2", "flow": "implicit",
            "authorizationUrl":
                "https://example.com/oauth/auth",
            "scopes": {"read": "read access"}}}}

SWAGGER_TEXT = json.dumps(SWAGGER_DOC)

SPEC_URL = "https://example.com/openapi.json"
APPJS_URL = "https://example.com/app.js"

HOME_HTML = (
    "<html><body>"
    "<a href=\"/api/v1/users\">users</a>"
    "<a href=\"/about\">about</a>"
    "<script src=\"/app.js\"></script>"
    "</body></html>")

APP_JS = (
    "fetch('/api/v1/cart');\n"
    "axios.get('/api/v1/users');\n"
    "const ordersUrl = '/api/v1/orders/456';\n")


def spec_router():
    return ApifRouter({SPEC_URL: F(200, SPEC_TEXT),
                       APPJS_URL: F(200, APP_JS)})


def crawl_router():
    return CrawlRouter({
        "https://example.com/robots.txt":
            C(404, "", "text/plain"),
        "https://example.com/":
            C(200, HOME_HTML),
        "https://example.com/api/v1/users":
            C(200, "{}", "application/json"),
        "https://example.com/about":
            C(200, "<html><body>about</body>"
                   "</html>")})


ARCH_URLS = [
    "https://example.com/api/v1/users",
    "https://example.com/api/v2/invoices",
    "https://example.com/api/v1/users/123",
    "https://example.com/about",
    "https://example.com/data.json",
    "https://api.example.com/v1/status",
    "https://example.com/graphql",
]


def wb_fetch_ok(_domain):
    return arch_rows(*ARCH_URLS)


def cc_fetch_empty(_domain):
    return ([], False)


def cc_fetch_fail(_domain):
    return None


def full_kwargs():
    return {"fetch": spec_router(),
            "wayback_fetch": wb_fetch_ok,
            "cc_fetch": cc_fetch_empty,
            "crawl_fetch": crawl_router(),
            "sleep_fn": lambda _s: None}


NO_SLEEP = {"sleep_fn": lambda _s: None}


# ------------------------------------------------ spec parsing

class ParseSpecTest(unittest.TestCase):

    def test_openapi_fixture_exact(self):
        doc = bot.apifull_parse_spec(SPEC_TEXT)
        self.assertIsNotNone(doc)
        self.assertEqual(
            doc["endpoints"],
            [("GET", "/api/v1/orders"),
             ("GET", "/api/v1/search"),
             ("GET", "/api/v1/status"),
             ("GET", "/api/v1/users"),
             ("POST", "/api/v1/users"),
             ("DELETE", "/api/v1/users/{id}"),
             ("GET", "/api/v1/users/{id}")])
        self.assertEqual(doc["paths_count"], 5)
        self.assertEqual(
            doc["servers"],
            ["https://api.example.com/v1",
             "https://example.com/v1"])
        self.assertEqual(doc["title"], "Acme API")
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(
            [(s["name"], s["type"])
             for s in doc["schemes"]],
            [("bearerAuth", "http"),
             ("apiKey", "apiKey")])
        self.assertEqual(
            doc["schemes"][0]["description"],
            "JWT bearer token for API access")
        self.assertIsNone(
            doc["schemes"][1]["description"])

    def test_swagger2_shape_accepted(self):
        doc = bot.apifull_parse_spec(SWAGGER_TEXT)
        self.assertIsNotNone(doc)
        self.assertEqual(
            doc["endpoints"],
            [("GET", "/items"),
             ("PUT", "/items/{itemId}")])
        self.assertEqual(
            doc["servers"],
            ["https://api.example.com/v2"])
        self.assertEqual(doc["version"], "1")
        self.assertEqual(
            [(s["name"], s["type"])
             for s in doc["schemes"]],
            [("oauth", "oauth2")])

    def test_scheme_description_capped(self):
        doc_in = {
            "openapi": "3.0.0",
            "info": {"title": "T", "version": "1"},
            "paths": {"/x": {"get": {}}},
            "components": {"securitySchemes": {
                "long": {
                    "type": "http",
                    "description": "d" * 100}}}}
        doc = bot.apifull_parse_spec(
            json.dumps(doc_in))
        self.assertEqual(
            len(doc["schemes"][0]["description"]),
            80)

    def test_html_is_not_a_spec(self):
        self.assertIsNone(bot.apifull_parse_spec(
            "<html><body>Swagger UI</body></html>"))

    def test_non_spec_json_rejected(self):
        self.assertIsNone(bot.apifull_parse_spec(
            '{"hello": 1}'))
        self.assertIsNone(bot.apifull_parse_spec(
            '[1, 2, 3]'))
        self.assertIsNone(bot.apifull_parse_spec(
            '{"paths": {"/x": {"get": {}}}}'))
        self.assertIsNone(bot.apifull_parse_spec(
            '{"openapi": "3.0.0", "paths": []}'))
        self.assertIsNone(bot.apifull_parse_spec(
            "not json at all"))

    def test_uppercase_method_key_counted(self):
        doc = bot.apifull_parse_spec(json.dumps({
            "openapi": "3.0.0",
            "paths": {"/x": {"GET": {}}}}))
        self.assertEqual(doc["endpoints"],
                         [("GET", "/x")])


# ------------------------------------------------ spec leg

class SpecLegTest(unittest.TestCase):

    def test_found_at_first_location(self):
        router = spec_router()
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=router)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["location"],
                         "/openapi.json")
        self.assertEqual(router.calls, [SPEC_URL])

    def test_found_at_later_location_stops(self):
        router = ApifRouter({
            "https://example.com/swagger.json":
                F(200, SPEC_TEXT)})
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=router)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["location"],
                         "/swagger.json")
        self.assertEqual(
            router.calls,
            ["https://example.com/openapi.json",
             "https://example.com/swagger.json"])

    def test_absent_when_all_404(self):
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=ApifRouter({}))
        self.assertEqual(leg["state"], "absent")
        self.assertIsNone(leg["doc"])

    def test_html_200_is_invalid(self):
        router = ApifRouter({
            SPEC_URL: F(200, "<html>ui</html>")})
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=router)
        self.assertEqual(leg["state"], "invalid")
        self.assertEqual(leg["problem_location"],
                         "/openapi.json")

    def test_oversize_declared_and_skipped(self):
        router = ApifRouter({
            SPEC_URL: F(200, SPEC_TEXT,
                        oversize=True)})
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=router)
        self.assertEqual(leg["state"], "oversize")
        self.assertEqual(leg["problem_location"],
                         "/openapi.json")
        self.assertIsNone(leg["doc"])

    def test_oversize_then_valid_spec_wins(self):
        router = ApifRouter({
            SPEC_URL: F(200, SPEC_TEXT,
                        oversize=True),
            "https://example.com/swagger.json":
                F(200, SPEC_TEXT)})
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=router)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["location"],
                         "/swagger.json")

    def test_all_transport_failed(self):
        leg = bot.apifull_spec_leg(
            DOMAIN, fetch=lambda _u: FE("dns"))
        self.assertEqual(leg["state"], "failed")

    def test_all_500_failed_not_absent(self):
        leg = bot.apifull_spec_leg(
            DOMAIN,
            fetch=lambda _u: F(500, "err"))
        self.assertEqual(leg["state"], "failed")


# ------------------------------------------------ path rules

class PathRulesTest(unittest.TestCase):

    def test_archive_signals(self):
        yes = ["/api/users", "/v1/items", "/v2",
               "/graphql", "/rest/orders",
               "/files/report.json",
               "/data.JSON", "/shop/apiary/api"]
        no = ["/about", "/version/1", "/apiary/x",
              "/v1beta/x", "/", "/blog/v-log"]
        for path in yes:
            self.assertTrue(
                bot.apifull_archive_is_api(path),
                path)
        for path in no:
            self.assertFalse(
                bot.apifull_archive_is_api(path),
                path)

    def test_norm_path(self):
        cases = {
            "/api/users/123": "/api/users/{id}",
            "/api/users/550e8400-e29b-41d4-a716"
            "-446655440000":
                "/api/users/{uuid}",
            "/items/:itemId": "/items/{itemId}",
            "/x/${user.id}": "/x/{id}",
            "/a//b/": "/a/b",
            "/api/users/{userId}":
                "/api/users/{userId}",
            "": "/",
            "/": "/",
            "/a/b?x=1": "/a/b",
            "/tok/0123456789abcdef":
                "/tok/{id}",
            "/v1/items": "/v1/items"}
        for raw, expected in cases.items():
            self.assertEqual(
                bot._apif_norm_path(raw), expected,
                raw)


# ------------------------------------------------ archive leg

class ArchiveLegTest(unittest.TestCase):

    def test_fixture_entries_exact(self):
        leg = bot.apifull_archive_leg(
            DOMAIN, wb_fetch_ok, cc_fetch_empty)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["total_urls"], 7)
        self.assertEqual(
            leg["entries"],
            {("example.com", "/api/v1/users"),
             ("example.com", "/api/v2/invoices"),
             ("example.com",
              "/api/v1/users/{id}"),
             ("example.com", "/data.json"),
             ("api.example.com", "/v1/status"),
             ("example.com", "/graphql")})

    def test_both_indexes_failed(self):
        leg = bot.apifull_archive_leg(
            DOMAIN, cc_fetch_fail, cc_fetch_fail)
        self.assertEqual(leg["state"], "failed")
        self.assertEqual(leg["entries"], set())

    def test_one_index_failed_partial(self):
        leg = bot.apifull_archive_leg(
            DOMAIN, wb_fetch_ok, cc_fetch_fail)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(len(leg["entries"]), 6)
        self.assertEqual(leg["failed_sources"],
                         ["commoncrawl"])


# ------------------------------------------------ crawl leg

class CrawlLegTest(unittest.TestCase):

    def test_fixture_exact(self):
        leg = bot.apifull_crawl_leg(
            DOMAIN, fetch=spec_router(),
            crawl_fetch=crawl_router(), **NO_SLEEP)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["attempted"], 3)
        self.assertEqual(leg["fetched_ok"], 3)
        self.assertEqual(leg["discovered"], 4)
        self.assertEqual(leg["api_paths"],
                         ["/api/v1/users"])
        self.assertEqual(
            leg["js_entries"],
            {"/api/v1/cart": None,
             "/api/v1/users": "GET",
             "/api/v1/orders/{id}": None})
        self.assertEqual(leg["js_files"], 1)
        self.assertEqual(leg["js_failed"], 0)
        self.assertEqual(
            leg["entries"],
            {("/api/v1/users", None),
             ("/api/v1/cart", None),
             ("/api/v1/users", "GET"),
             ("/api/v1/orders/{id}", None)})

    def test_js_external_host_excluded(self):
        js = ("fetch('https://other.com/api/x');"
              "fetch('/api/local');")
        router = ApifRouter({APPJS_URL: F(200, js)})
        leg = bot.apifull_crawl_leg(
            DOMAIN, fetch=router,
            crawl_fetch=crawl_router(), **NO_SLEEP)
        self.assertEqual(leg["js_entries"],
                         {"/api/local": None})

    def test_js_fetch_failure_counted(self):
        router = ApifRouter({APPJS_URL: F(500)})
        leg = bot.apifull_crawl_leg(
            DOMAIN, fetch=router,
            crawl_fetch=crawl_router(), **NO_SLEEP)
        self.assertEqual(leg["js_files"], 0)
        self.assertEqual(leg["js_failed"], 1)
        self.assertEqual(leg["js_entries"], {})

    def test_js_cap_twenty(self):
        scripts = "".join(
            f"<script src=\"/j{i}.js\"></script>"
            for i in range(21))
        home = ("<html><body>" + scripts
                + "</body></html>")
        routes = {"https://example.com/robots.txt":
                      C(404, "", "text/plain"),
                  "https://example.com/":
                      C(200, home)}
        fetch = ApifRouter({})
        leg = bot.apifull_crawl_leg(
            DOMAIN, fetch=fetch,
            crawl_fetch=CrawlRouter(routes),
            **NO_SLEEP)
        self.assertEqual(leg["js_total"], 21)
        self.assertTrue(leg["js_capped"])
        self.assertEqual(len(fetch.calls), 20)
        self.assertEqual(leg["js_failed"], 20)

    def test_crawl_failed_state(self):
        def boom(_url, timeout=None):
            raise OSError("down")
        leg = bot.apifull_crawl_leg(
            DOMAIN, fetch=spec_router(),
            crawl_fetch=boom, **NO_SLEEP)
        self.assertEqual(leg["state"], "failed")
        self.assertEqual(leg["fetched_ok"], 0)


# ------------------------------------------------ merge

class MergeTest(unittest.TestCase):

    def setUp(self):
        self.res = bot.apifull_collect(
            DOMAIN, **full_kwargs())

    def test_counts_exact(self):
        self.assertEqual(
            self.res["merged"]["counts"],
            {"spec": 5, "archive": 6,
             "crawl": 3, "total": 11})

    def test_shared_entry_merged(self):
        entry = self.res["merged"]["entries"][
            ("example.com", "/api/v1/users")]
        self.assertEqual(entry["methods"],
                         ["GET", "POST"])
        self.assertEqual(
            entry["sources"],
            ["spec", "archive", "crawl"])

    def test_id_normalization_merges(self):
        entry = self.res["merged"]["entries"][
            ("example.com", "/api/v1/users/{id}")]
        self.assertEqual(entry["methods"],
                         ["GET", "DELETE"])
        self.assertEqual(entry["sources"],
                         ["spec", "archive"])

    def test_subdomain_entry_keeps_host(self):
        entry = self.res["merged"]["entries"][
            ("api.example.com", "/v1/status")]
        self.assertEqual(entry["sources"],
                         ["archive"])
        self.assertEqual(entry["methods"], [])

    def test_groups_exact(self):
        groups = self.res["merged"]["groups"]
        self.assertEqual(
            [g for g, _items in groups],
            ["api", "data.json", "graphql", "v1"])
        api_items = dict(groups)["api"]
        self.assertEqual(
            [e["path"] for e in api_items],
            ["/api/v1/cart", "/api/v1/orders",
             "/api/v1/orders/{id}",
             "/api/v1/search", "/api/v1/status",
             "/api/v1/users",
             "/api/v1/users/{id}",
             "/api/v2/invoices"])


# ------------------------------------------------ request-log rail

class RequestLogRailTest(unittest.TestCase):

    def test_no_enumerated_endpoint_requested(self):
        fetch = spec_router()
        crawlf = crawl_router()
        index_calls = []

        def wb(domain):
            index_calls.append("wayback")
            return wb_fetch_ok(domain)

        def cc(domain):
            index_calls.append("commoncrawl")
            return cc_fetch_empty(domain)

        res = bot.apifull_collect(
            DOMAIN, fetch=fetch, wayback_fetch=wb,
            cc_fetch=cc, crawl_fetch=crawlf,
            **NO_SLEEP)
        self.assertEqual(
            res["merged"]["counts"]["total"], 11)
        # the spec was found at the FIRST
        # location; the only other fetch is
        # the crawl-discovered JS file
        self.assertEqual(
            fetch.calls, [SPEC_URL, APPJS_URL])
        self.assertEqual(
            crawlf.calls,
            ["https://example.com/robots.txt",
             "https://example.com/",
             "https://example.com/api/v1/users",
             "https://example.com/about"])
        self.assertEqual(
            sorted(index_calls),
            ["commoncrawl", "wayback"])
        requested = fetch.calls + crawlf.calls
        never = [
            "https://example.com/api/v1/cart",
            "https://example.com/api/v2/invoices",
            "https://example.com/api/v1/orders",
            "https://example.com/api/v1/search",
            "https://example.com/data.json",
            "https://example.com/graphql",
            "https://api.example.com/v1/status",
            "https://example.com/api/v1/"
            "orders/{id}",
            "https://example.com/api/v1/"
            "users/{id}"]
        for url in never:
            self.assertNotIn(url, requested)


# ------------------------------------------------ cards

class CardTest(unittest.TestCase):

    def test_full_card(self):
        card = bot.apifull_card_lookup(
            DOMAIN, **full_kwargs())
        self.assertIn(
            "🗺️ التعداد الكامل لسطح API — "
            "example.com", card)
        self.assertIn("✅ وُجدت في /openapi.json",
                      card)
        self.assertIn("«Acme API»", card)
        self.assertIn("7 عملية على 5 مساراً",
                      card)
        self.assertIn("bearerAuth (http)", card)
        self.assertIn("apiKey (apiKey)", card)
        self.assertNotIn("X-Api-Key", card)
        self.assertIn(
            "من المواصفة 5 · من الأرشيف 6 · "
            "من الزحف 3 · مدمجة بعد إزالة "
            "التكرار: 11 نقطة فريدة", card)
        self.assertIn(
            "GET، POST /api/v1/users — "
            "مواصفة، أرشيف، زحف", card)
        self.assertIn(
            "GET، DELETE /api/v1/users/{id} — "
            "مواصفة، أرشيف", card)
        self.assertIn(
            "api.example.com/v1/status — "
            "أرشيف", card)
        for header in ("[api]", "[data.json]",
                       "[graphql]", "[v1]"):
            self.assertIn(header, card)
        self.assertIn(
            "لم تُستدعَ أي نقطة معدودة أبداً",
            card)

    def test_swagger_card_hides_scheme_internals(self):
        router = ApifRouter({
            SPEC_URL: F(200, SWAGGER_TEXT)})
        card = bot.apifull_card_lookup(
            DOMAIN, fetch=router,
            wayback_fetch=cc_fetch_empty,
            cc_fetch=cc_fetch_empty,
            crawl_fetch=crawl_router(),
            **NO_SLEEP)
        self.assertIn("oauth (oauth2)", card)
        self.assertIn("https://api.example.com/v2",
                      card)
        self.assertNotIn("oauth/auth", card)
        self.assertNotIn("authorizationUrl", card)

    def test_absent_spec_card(self):
        card = bot.apifull_card_lookup(
            DOMAIN, fetch=ApifRouter({}),
            wayback_fetch=cc_fetch_empty,
            cc_fetch=cc_fetch_empty,
            crawl_fetch=crawl_router(),
            **NO_SLEEP)
        self.assertIn(
            "لا مواصفة على المسارات المعيارية "
            "الستة", card)

    def test_failed_legs_declared(self):
        def boom(_url, timeout=None):
            raise OSError("down")
        card = bot.apifull_card_lookup(
            DOMAIN, fetch=lambda _u: FE("dns"),
            wayback_fetch=cc_fetch_fail,
            cc_fetch=cc_fetch_fail,
            crawl_fetch=boom, **NO_SLEEP)
        self.assertIn("تعذّر الوصول إلى "
                      "مسارات المواصفة", card)
        self.assertIn("تعذّر فهرسا الأرشيف",
                      card)
        self.assertIn("تعذّر الزحف", card)
        self.assertIn("تعداد فارغ صادق", card)

    def test_empty_census_honest(self):
        card = bot.apifull_card_lookup(
            DOMAIN, fetch=ApifRouter({}),
            wayback_fetch=cc_fetch_empty,
            cc_fetch=cc_fetch_empty,
            crawl_fetch=CrawlRouter({
                "https://example.com/robots.txt":
                    C(404, "", "text/plain"),
                "https://example.com/":
                    C(200, "<html></html>")}),
            **NO_SLEEP)
        self.assertIn(
            "مدمجة بعد إزالة التكرار: 0 نقطة",
            card)
        self.assertIn("تعداد فارغ صادق", card)

    def test_display_cap_overflow_counted(self):
        paths = {f"/api/r{i}": {"get": {}}
                 for i in range(210)}
        big = {"openapi": "3.0.0",
               "info": {"title": "Big",
                        "version": "1"},
               "paths": paths}
        router = ApifRouter({
            SPEC_URL: F(200, json.dumps(big))})
        res = bot.apifull_collect(
            DOMAIN, fetch=router,
            wayback_fetch=cc_fetch_empty,
            cc_fetch=cc_fetch_empty,
            crawl_fetch=crawl_router(),
            **NO_SLEEP)
        # the crawl world adds /api/v1/users
        # and the JS paths on top of the 210
        self.assertEqual(
            res["merged"]["counts"]["spec"], 210)
        card = bot.apifull_card_lookup(
            DOMAIN, fetch=ApifRouter({
                SPEC_URL: F(200, json.dumps(big))}),
            wayback_fetch=cc_fetch_empty,
            cc_fetch=cc_fetch_empty,
            crawl_fetch=crawl_router(),
            **NO_SLEEP)
        block = [ln for ln in card.splitlines()
                 if ln.startswith("[")
                 or ln.startswith("  • ")]
        self.assertEqual(len(block), 200)
        self.assertIn("نقطة إضافية فوق سقف "
                      "العرض", card)

    def test_bad_target(self):
        card = bot.apifull_card_lookup("!!!")
        self.assertTrue(card.startswith("❌"))

    def test_ip_target_refused(self):
        card = bot.apifull_card_lookup(
            "192.0.2.1")
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ privacy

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

    def test_card_touches_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            bot.apifull_card_lookup(
                DOMAIN, **full_kwargs())
        self.assertEqual(log, [])


# ------------------------------------------------ handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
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
        patches = [
            mock.patch.object(
                bot, "_apif_fetch", spec_router()),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                wb_fetch_ok),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                cc_fetch_empty),
            mock.patch.object(
                bot, "_crawl_fetch",
                crawl_router()),
            mock.patch.object(
                bot.time, "sleep", lambda _s: None),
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
                "from": {"id": USER}, "text": text}

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_bare_opens_step(self):
        bot.handle_message(self.msg("/apifull"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "apifull_await_target")
        self.assertTrue(any(
            "التعداد الكامل لسطح API" in t
            for t in self.texts()))

    def test_button_opens_step(self):
        self.cb("apifull_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "apifull_await_target")

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/apifull example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "11 نقطة فريدة" in t
            for t in self.texts()))

    def test_step_flow(self):
        bot.handle_message(self.msg("/apifull"))
        bot.handle_message(self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "11 نقطة فريدة" in t
            for t in self.texts()))

    def test_one_shot_garbage(self):
        bot.handle_message(
            self.msg("/apifull !!!"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_item(self):
        self.assertIn(
            "(94) التعداد الكامل لسطح API",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("apifull_card", callbacks)

    def test_prompt_states_purpose(self):
        self.assertIn("لا يُخزَّن شيء",
                      bot.APIFULL_PROMPT)
        self.assertIn("تُستدعى أبداً",
                      bot.APIFULL_PROMPT)


if __name__ == "__main__":
    unittest.main()
