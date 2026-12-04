import unittest

from sentinel.feeds import parse_feed, parse_urlhaus_csv

CSV_COMMENT_HEADER = (
    "################################\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    "################################\n"
    '"1","2026-12-01 10:00:00","http://bad.example/a.exe","online","2026-12-01","malware_download","exe","l","r"\n'
    '"2","2026-12-01 10:00:00","http://old.example/b.exe","offline","2026-11-01","malware_download","exe","l","r"\n'
    '"3","2026-12-01 10:00:00","http://6.6.6.6:8080/c.sh","online","2026-12-01","malware_download","sh","l","r"\n'
)

CSV_PLAIN_HEADER = (
    "id,dateadded,url,url_status\n"
    '1,2026-12-01,http://bad.example/a.exe,online\n'
    '2,2026-12-01,http://old.example/b.exe,offline\n'
)


class FeedTests(unittest.TestCase):
    def test_csv_with_comment_header_only_online(self):
        self.assertEqual(parse_urlhaus_csv(CSV_COMMENT_HEADER), {"bad.example", "6.6.6.6"})

    def test_csv_include_offline(self):
        self.assertIn("old.example", parse_urlhaus_csv(CSV_COMMENT_HEADER, only_online=False))

    def test_csv_with_plain_header(self):
        self.assertEqual(parse_urlhaus_csv(CSV_PLAIN_HEADER), {"bad.example"})

    def test_text_feed(self):
        text = "# comentario\nhttps://phish.example/login\nplain.example\n\n1.2.3.4\n"
        self.assertEqual(parse_feed(text), {"phish.example", "plain.example", "1.2.3.4"})

    def test_dispatch(self):
        self.assertEqual(parse_feed(CSV_PLAIN_HEADER, "urlhaus_csv"), {"bad.example"})


if __name__ == "__main__":
    unittest.main()
