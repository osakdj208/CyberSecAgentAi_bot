"""Bot v12.36 — «🗄️ النسخ الذكية و DS_Store»
(/exposed expansion 2). Derived backup candidates
come from the host's own labels (deduped against
the fixed tables, <=16) and confirm only by content
signature — including the new «bak» kind (secret /
archive magic / PHP / env structure). The DS_Store
parser is tested against a fixture built BYTE BY
BYTE here from the buddy-allocator layout (header,
root block, address table, TOC, DSDB superblock,
leaf B-tree node) with three planted names of three
different value types; truncation and garbage must
yield the honest «تعذّرت قراءة أسمائه» line, never
a crash and never invented names."""
import io
import os
import struct
import sys
import tempfile
import unittest
import zipfile

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


def build_dsstore(names):
    """A minimal valid .DS_Store, byte by byte."""
    types = [b"blob", b"ustr", b"bool"]
    entries = b""
    for i, name in enumerate(names):
        entries += struct.pack(">I", len(name))
        entries += name.encode("utf-16-be")
        entries += b"Iloc" + types[i % 3]
        t = types[i % 3]
        if t == b"blob":
            entries += struct.pack(">I", 16) + bytes(16)
        elif t == b"ustr":
            entries += struct.pack(">I", 2)
            entries += "hi".encode("utf-16-be")
        else:
            entries += b"\x01"
    node = struct.pack(">II", 0, len(names)) + entries
    node_size = 1
    while node_size < len(node):
        node_size *= 2
    node = node.ljust(node_size, b"\x00")
    dsdb = struct.pack(">IIIII", 1, 1, len(names), 1,
                       node_size).ljust(32, b"\x00")
    root_off, root_size = 2048, 2048
    dsdb_off = root_off + root_size
    node_off = dsdb_off + 32

    def addr(off, size):
        return off | (size.bit_length() - 1)

    addrs = [addr(dsdb_off, 32), addr(node_off, node_size)]
    root = struct.pack(">II", len(addrs), 0)
    root += b"".join(struct.pack(">I", a) for a in addrs)
    root = root.ljust(8 + 256 * 4, b"\x00")
    root += struct.pack(">I", 1) + b"\x04DSDB"
    root += struct.pack(">I", 0)
    root += b"".join(struct.pack(">I", 0)
                     for _ in range(32))
    root = root.ljust(root_size, b"\x00")
    header = struct.pack(">I4sIII", 1, b"Bud1", root_off,
                         root_size, root_off) + bytes(16)
    buf = bytearray(node_off + node_size + 4)
    buf[0:len(header)] = header
    buf[root_off + 4: root_off + 4 + root_size] = root
    buf[dsdb_off + 4: dsdb_off + 4 + 32] = dsdb
    buf[node_off + 4: node_off + 4 + node_size] = node
    return bytes(buf)


def make_zip():
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr("app.py", "print('hi')")
    return bio.getvalue()


PLANTED = ["secret.txt", "backup.sql", "private"]
DSSTORE = build_dsstore(PLANTED)


class DerivedPathsTest(unittest.TestCase):
    def test_candidates_from_labels(self):
        out = bot._derived_backup_paths("www.example.com")
        paths = {p for p, _ in out}
        for expected in ("/example.zip", "/example.tar.gz",
                         "/example.sql", "/example.bak",
                         "/example.com.zip", "/www.zip",
                         "/backup-example.zip",
                         "/example-backup.zip"):
            self.assertIn(expected, paths)
        self.assertLessEqual(len(out), 16)

    def test_fixed_table_dupes_removed(self):
        paths = {p for p, _ in
                 bot._derived_backup_paths("example.com")}
        self.assertNotIn("/backup.zip", paths)
        self.assertNotIn("/dump.sql", paths)
        self.assertNotIn("/db.sql", paths)

    def test_label_and_domain_kinds(self):
        kinds = dict(bot._derived_backup_paths("shop.io"))
        self.assertEqual(kinds["/shop.bak"], "bak")
        self.assertEqual(kinds["/shop.sql.gz"], "gzip")
        self.assertEqual(kinds["/shop.io.zip"], "zip")

    def test_empty_host(self):
        self.assertEqual(bot._derived_backup_paths(""), [])
        self.assertEqual(bot._derived_backup_paths("www."),
                         [])


class BakSignatureTest(unittest.TestCase):
    def sig(self, body):
        if isinstance(body, str):
            body = body.encode()
        return bot._exposed_signature(
            "bak", body, body.decode("utf-8", "replace"))

    def test_php_code_confirmed(self):
        sev, _ev = self.sig('<?php $x = 1;')
        self.assertEqual(sev, bot._SEV_HIGH)

    def test_env_structure_confirmed(self):
        sev, _ev = self.sig("DB_HOST=db\nDB_USER=app\n"
                            "DB_NAME=prod\nDEBUG=false\n")
        self.assertEqual(sev, bot._SEV_HIGH)

    def test_archive_magic_confirmed(self):
        self.assertIsNotNone(self.sig(make_zip()))
        self.assertIsNotNone(self.sig(b"\x1f\x8b" + bytes(40)))

    def test_plain_text_not_confirmed(self):
        self.assertIsNone(self.sig(
            "just some notes about the backup policy"))

    def test_secret_masked(self):
        key = "AKIA" + "K7X9P2QW8ZRT4MNB"
        sev, ev = self.sig(f"aws_key = {key}\n")
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertNotIn(key, ev)


class DsStoreParserTest(unittest.TestCase):
    def test_exact_planted_names(self):
        self.assertEqual(bot.dsstore_names(DSSTORE),
                         PLANTED)

    def test_garbage_is_none(self):
        self.assertIsNone(bot.dsstore_names(b"hello world"))
        self.assertIsNone(bot.dsstore_names(b""))

    def test_truncated_is_none(self):
        self.assertIsNone(bot.dsstore_names(DSSTORE[:40]))
        self.assertIsNone(bot.dsstore_names(DSSTORE[:2100]))

    def test_header_only_is_none(self):
        raw = bytes([0, 0, 0, 1]) + b"Bud1" + bytes(64)
        self.assertIsNone(bot.dsstore_names(raw))

    def test_signature_names_in_evidence(self):
        sev, ev = bot._exposed_signature(
            "dsstore", DSSTORE,
            DSSTORE.decode("utf-8", "replace"))
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIn("3 اسماً", ev)
        for name in PLANTED:
            self.assertIn(name, ev)

    def test_signature_unreadable_line(self):
        raw = bytes([0, 0, 0, 1]) + b"Bud1" + bytes(64)
        sev, ev = bot._exposed_signature(
            "dsstore", raw, raw.decode("utf-8", "replace"))
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIn("تعذّرت قراءة أسمائه", ev)


def resp(status, body, final="https://shop.example/x"):
    if isinstance(body, str):
        body = body.encode()
    return {"status": status, "body": body, "final_url": final}


class CollectIntegrationTest(unittest.TestCase):
    def make_fetch(self, routes):
        def fetch(url):
            if "haris-baseline-" in url:
                return resp(404, "nf", final=url)
            for suffix, r in routes.items():
                if url.endswith(suffix):
                    return r
            return resp(404, "nf", final=url)
        return fetch

    def test_derived_zip_and_dsstore_confirmed(self):
        routes = {
            "/shop.zip": resp(200, make_zip(),
                              final="https://shop.example"
                                    "/shop.zip"),
            "/.DS_Store": resp(200, DSSTORE,
                               final="https://shop.example"
                                     "/.DS_Store"),
        }
        res = bot.exposed_collect(
            "shop.example", fetch=self.make_fetch(routes))
        self.assertTrue(res["ok"])
        self.assertGreater(res["derived_checked"], 0)
        self.assertEqual(
            res["paths_checked"],
            70 + res["derived_checked"])
        confirmed = {f["path"] for f in res["findings"]
                     if f["verdict"] == "confirmed"}
        self.assertEqual(confirmed,
                         {"/shop.zip", "/.DS_Store"})
        ds = [f for f in res["findings"]
              if f["path"] == "/.DS_Store"][0]
        self.assertIn("secret.txt", ds["evidence"])

    def test_clean_host_zero(self):
        res = bot.exposed_collect(
            "shop.example", fetch=self.make_fetch({}))
        self.assertEqual(res["findings"], [])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_bak_registered(self):
        self.assertIn("bak", bot._EXPOSED_LABELS)
        self.assertIn("bak", bot._EXPOSED_FIXES)


if __name__ == "__main__":
    unittest.main()
