import socket
import struct
import unittest

from sentinel.packets import build_rst, checksum


class RstTests(unittest.TestCase):
    def test_ipv4_layout_and_checksums(self):
        pkt = build_rst("1.2.3.4", "10.0.0.2", 443, 50000, seq=111, ack=222)
        self.assertEqual(len(pkt), 40)
        self.assertEqual(pkt[0], 0x45)
        self.assertEqual(pkt[9], 6)
        self.assertEqual(checksum(pkt[:20]), 0)  # checksum IP válido
        sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", pkt[20:34])
        self.assertEqual((sport, dport, seq, ack, flags), (443, 50000, 111, 222, 0x14))
        pseudo = pkt[12:20] + struct.pack("!BBH", 0, 6, 20)
        self.assertEqual(checksum(pseudo + pkt[20:]), 0)  # checksum TCP válido

    def test_ipv6_layout_and_checksum(self):
        pkt = build_rst("2606:4700::1", "fe80::1", 443, 50000, seq=1, ack=2, ipv6=True)
        self.assertEqual(len(pkt), 60)
        self.assertEqual(pkt[6], 6)
        pseudo = pkt[8:40] + struct.pack("!IxxxB", 20, 6)
        self.assertEqual(checksum(pseudo + pkt[40:]), 0)

    def test_seq_wraps_to_32_bits(self):
        pkt = build_rst("1.1.1.1", "2.2.2.2", 1, 2, seq=2**32 + 5, ack=0)
        self.assertEqual(struct.unpack("!I", pkt[24:28])[0], 5)

    def test_addresses(self):
        pkt = build_rst("1.2.3.4", "10.0.0.2", 443, 50000, 0, 0)
        self.assertEqual(socket.inet_ntoa(pkt[12:16]), "1.2.3.4")
        self.assertEqual(socket.inet_ntoa(pkt[16:20]), "10.0.0.2")


if __name__ == "__main__":
    unittest.main()
