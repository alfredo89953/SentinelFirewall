import unittest

from sentinel.parsers import extract_http_host, is_client_hello_start, parse_client_hello
from tests.helpers import build_client_hello


class ClientHelloTests(unittest.TestCase):
    def test_found(self):
        r = parse_client_hello(build_client_hello("chatgpt.com"))
        self.assertEqual((r.status, r.sni, r.ech), ("found", "chatgpt.com", False))

    def test_sni_is_lowercased(self):
        self.assertEqual(parse_client_hello(build_client_hello("ChatGPT.COM")).sni, "chatgpt.com")

    def test_ech_flag(self):
        r = parse_client_hello(build_client_hello("cloudflare-ech.com", ech=True))
        self.assertTrue(r.ech)

    def test_fragmented_hello_is_incomplete_then_found(self):
        hello = build_client_hello("chatgpt.com", pad=1500)
        self.assertEqual(parse_client_hello(hello[:1000]).status, "incomplete")
        self.assertEqual(parse_client_hello(hello).sni, "chatgpt.com")

    def test_every_prefix_never_crashes(self):
        hello = build_client_hello("example.org", pad=200)
        for i in range(len(hello)):
            self.assertIn(parse_client_hello(hello[:i]).status, ("incomplete", "found", "no_sni"))

    def test_not_tls(self):
        self.assertEqual(parse_client_hello(b"GET / HTTP/1.1\r\n").status, "not_tls")

    def test_invalid_sni_rejected(self):
        self.assertEqual(parse_client_hello(build_client_hello("bad host<script>")).status, "no_sni")

    def test_is_client_hello_start(self):
        self.assertTrue(is_client_hello_start(build_client_hello("a.com")))
        self.assertFalse(is_client_hello_start(b"\x17\x03\x03\x00\x10abcdef"))


class HttpHostTests(unittest.TestCase):
    def test_host_with_port_and_case(self):
        req = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM:8080\r\n\r\n"
        self.assertEqual(extract_http_host(req), "example.com")

    def test_non_http(self):
        self.assertIsNone(extract_http_host(b"\x16\x03\x01\x00"))

    def test_invalid_host_rejected(self):
        self.assertIsNone(extract_http_host(b"GET / HTTP/1.1\r\nHost: <img src=x>\r\n\r\n"))

    def test_host_in_body_is_ignored(self):
        req = b"POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\nHost: evil.com"
        self.assertIsNone(extract_http_host(req))


if __name__ == "__main__":
    unittest.main()
