"""Bot v12.11 PCAP analyzer:
(1) a PURE-STDLIB parser for pcap + pcapng (Ethernet link
    layer, IPv4, TCP/UDP/ICMP) — no tshark/scapy anywhere;
(2) real summary data: packet count, duration, protocol
    distribution, top talkers/ports, unique DNS queries,
    plaintext HTTP hosts/methods, TLS SNI from ClientHello;
(3) heuristics labeled as indicators, never verdicts;
(4) corrupt/unsupported files are honest errors, never
    crashes; the 15 MB cap is enforced before download.
All fixtures are hand-crafted bytes built in this file."""
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


# ---------- synthetic capture builders ----------
def eth(payload, ethertype=0x0800):
    return (b"\xaa\xbb\xcc\xdd\xee\xff"
            b"\x11\x22\x33\x44\x55\x66"
            + struct.pack(">H", ethertype) + payload)


def ipv4(src, dst, proto, payload):
    total = 20 + len(payload)
    hdr = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0,
        bytes(int(x) for x in src.split(".")),
        bytes(int(x) for x in dst.split(".")))
    return hdr + payload


def tcp(sport, dport, payload=b""):
    return struct.pack(">HHIIHHHH", sport, dport, 1, 1,
                       (5 << 12) | 0x18, 8192, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport,
                       8 + len(payload), 0) + payload


def dns_query(name):
    q = b""
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q


def client_hello(sni):
    name = sni.encode()
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    sni_list = struct.pack(">H", len(entry)) + entry
    ext = struct.pack(">HH", 0, len(sni_list)) + sni_list
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00"
            + struct.pack(">H", 2) + b"\x13\x01"
            + b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def pcap_file(packets, linktype=1, endian="<"):
    magic = (b"\xd4\xc3\xb2\xa1" if endian == "<"
             else b"\xa1\xb2\xc3\xd4")
    out = magic + struct.pack(endian + "HHIIII",
                              2, 4, 0, 0, 65535, linktype)
    for ts, frame in packets:
        out += struct.pack(
            endian + "IIII", int(ts),
            int((ts % 1) * 1_000_000),
            len(frame), len(frame)) + frame
    return out


def pcapng_file(packets, endian="<"):
    bom = (b"\x4d\x3c\x2b\x1a" if endian == "<"
           else b"\x1a\x2b\x3c\x4d")

    def block(btype, body):
        total = 12 + len(body)
        return (struct.pack(endian + "II", btype, total) + body
                + struct.pack(endian + "I", total))

    shb_body = bom + struct.pack(endian + "HHq", 1, 0, -1)
    shb = (b"\x0a\x0d\x0d\x0a"
           + struct.pack(endian + "I", 12 + len(shb_body))
           + shb_body + struct.pack(endian + "I",
                                    12 + len(shb_body)))
    out = shb + block(1, struct.pack(endian + "HHI",
                                     1, 0, 65535))
    for ts, frame in packets:
        ts_us = int(ts * 1_000_000)
        pad = (4 - len(frame) % 4) % 4
        body = struct.pack(endian + "IIIII", 0, ts_us >> 32,
                           ts_us & 0xFFFFFFFF, len(frame),
                           len(frame)) + frame + b"\x00" * pad
        out += block(6, body)
    return out


HTTP_GET = (b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n"
            b"Authorization: Basic dXNlcjpwYXNz\r\n\r\n")

SAMPLE_PACKETS = [
    (1000.0, eth(ipv4("192.168.1.5", "8.8.8.8", 17,
                      udp(53000, 53, dns_query("example.com"))))),
    (1000.5, eth(ipv4("192.168.1.5", "93.184.216.34", 6,
                      tcp(40000, 80, HTTP_GET)))),
    (1001.0, eth(ipv4("192.168.1.5", "93.184.216.35", 6,
                      tcp(40001, 443, client_hello("example.net"))))),
    (1002.5, eth(ipv4("192.168.1.5", "8.8.8.8", 1,
                      b"\x08\x00\x00\x00\x00\x01\x00\x01"))),
    (1002.5, eth(ipv4("192.168.1.5", "10.0.0.9", 6,
                      tcp(40002, 23, b"login:")))),
]
SAMPLE = pcap_file(SAMPLE_PACKETS)


class ClassicPcapTest(unittest.TestCase):
    def setUp(self):
        self.stats = bot.pcap_parse(SAMPLE)

    def test_counts_and_duration(self):
        self.assertNotIn("error", self.stats)
        self.assertEqual(self.stats["packets"], 5)
        self.assertAlmostEqual(
            self.stats["last_ts"] - self.stats["first_ts"], 2.5)

    def test_protocol_distribution(self):
        proto = self.stats["proto"]
        self.assertEqual(proto["TCP"], 3)
        self.assertEqual(proto["UDP"], 1)
        self.assertEqual(proto["ICMP"], 1)

    def test_dns_queries(self):
        self.assertEqual(self.stats["dns_queries"],
                         ["example.com"])

    def test_http_host_method_and_basic_auth(self):
        self.assertEqual(self.stats["http_hosts"],
                         ["example.org"])
        self.assertEqual(self.stats["http_methods"].get("GET"), 1)
        self.assertEqual(self.stats["http_basic_auth"], 1)

    def test_tls_sni(self):
        self.assertEqual(self.stats["sni"], ["example.net"])

    def test_talkers_and_ports(self):
        self.assertIn("8.8.8.8", self.stats["talkers"])
        for port in (53, 80, 443, 23):
            self.assertIn(port, self.stats["dst_ports"])

    def test_cleartext_indicator(self):
        self.assertIn("Telnet", self.stats["cleartext"])
        card = bot.pcap_card(SAMPLE, "sample.pcap")
        self.assertIn("مؤشرات تستحق الانتباه", card)
        self.assertIn("HTTP Basic", card)
        self.assertIn("حُذف فوراً", card)


class PcapngTest(unittest.TestCase):
    def test_ng_dns_packet(self):
        data = pcapng_file([SAMPLE_PACKETS[0]])
        stats = bot.pcap_parse(data)
        self.assertNotIn("error", stats)
        self.assertEqual(stats["packets"], 1)
        self.assertEqual(stats["dns_queries"], ["example.com"])

    def test_ng_big_endian(self):
        data = pcapng_file([SAMPLE_PACKETS[0]], endian=">")
        stats = bot.pcap_parse(data)
        self.assertEqual(stats["packets"], 1)


class CorruptInputTest(unittest.TestCase):
    def test_garbage_is_honest_error(self):
        result = bot.pcap_parse(b"\x00\x01\x02\x03garbage-data")
        self.assertIn("error", result)
        card = bot.pcap_card(b"\x00\x01\x02\x03garbage-data")
        self.assertTrue(card.startswith("❌"))

    def test_empty_and_tiny(self):
        self.assertIn("error", bot.pcap_parse(b""))
        self.assertIn("error", bot.pcap_parse(b"\xd4"))

    def test_header_only_no_packets(self):
        self.assertIn("error", bot.pcap_parse(pcap_file([])))

    def test_unsupported_linktype(self):
        result = bot.pcap_parse(pcap_file(SAMPLE_PACKETS[:1],
                                          linktype=113))
        self.assertIn("error", result)
        self.assertIn("غير مدعوم", result["error"])

    def test_truncated_packet_tail_stops_cleanly(self):
        data = SAMPLE[:-10]          # cut inside the last frame
        result = bot.pcap_parse(data)
        self.assertNotIn("error", result)
        self.assertEqual(result["packets"], 4)


class SniParserTest(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(bot._pcap_tls_sni(
            client_hello("sub.example.net")), "sub.example.net")

    def test_non_tls_is_none(self):
        self.assertIsNone(bot._pcap_tls_sni(b"GET / HTTP/1.1"))
        self.assertIsNone(bot._pcap_tls_sni(b"\x16\x03\x01"))
        self.assertIsNone(bot._pcap_tls_sni(b""))


class HandlerFlowTest(unittest.TestCase):
    CHAT = 99131

    def tearDown(self):
        bot.STATE.pop(self.CHAT, None)

    def _doc_msg(self, size, name="cap.pcap"):
        return {"chat": {"id": self.CHAT},
                "from": {"id": self.CHAT},
                "document": {"file_id": "FID", "file_name": name,
                             "file_size": size}}

    def test_oversize_rejected_before_download(self):
        bot.STATE[self.CHAT] = {"step": "pcap_await_file"}
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda cid, text, markup=None: sent.append(text)), \
                mock.patch.object(bot, "download_pcap_bytes",
                                  side_effect=AssertionError(
                                      "must not download")):
            bot.handle_message(self._doc_msg(
                bot._PCAP_MAX_BYTES + 1))
        self.assertTrue(any("15MB" in t for t in sent))

    def test_valid_document_produces_card(self):
        bot.STATE[self.CHAT] = {"step": "pcap_await_file"}
        cards = []
        with mock.patch.object(bot, "send",
                               lambda cid, text, markup=None: None), \
                mock.patch.object(bot, "download_pcap_bytes",
                                  lambda fid: SAMPLE), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, markup=None:
                        cards.append(text)):
            bot.handle_message(self._doc_msg(len(SAMPLE)))
        self.assertEqual(len(cards), 1)
        self.assertIn("تحليل التقاط شبكة", cards[0])
        self.assertIn("example.com", cards[0])

    def test_wrong_extension_rejected(self):
        bot.STATE[self.CHAT] = {"step": "pcap_await_file"}
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda cid, text, markup=None: sent.append(text)):
            bot.handle_message(self._doc_msg(100, name="x.exe"))
        self.assertTrue(any("امتداد غير مدعوم" in t for t in sent))


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("pcap_tool", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99132},
                                "from": {"id": 99132},
                                "text": "/pcap"})
        self.assertEqual(bot.STATE[99132]["step"],
                         "pcap_await_file")
        self.assertTrue(any("محلّل PCAP" in t for t in sent))
        bot.STATE.pop(99132, None)


if __name__ == "__main__":
    unittest.main()
