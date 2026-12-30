import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import app

class WatchTests(unittest.TestCase):
    def test_classification(self):
        v = app.classify("Ransomware campaign at an India bank", "global")
        self.assertIn("Ransomware", v[0])
        self.assertIn("India", v[1])
        self.assertEqual(v[3], "High")
        self.assertIsNone(app.classify("Malware in Germany", "global"))
        self.assertIsNone(app.classify("India news", "global"))
        self.assertIsNotNone(app.classify("Malware report", "india"))
        self.assertIsNotNone(app.classify("भारत में डेटा लीक", "global"))

    def test_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"sources.txt"
            p.write_text("telegram | News | https://t.me/Test_News | india\nrss | Bad | http://localhost/rss | global\n")
            sources, errors = app.load_sources(p)
            self.assertEqual(sources[0].address, "test_news")
            self.assertEqual(len(errors), 1)
        with self.assertRaises(ValueError):
            app.validated_address("telegram", "https://t.me/+invite")
        with self.assertRaises(ValueError):
            app.validated_address("onion-rss", "http://not-an-onion.com/feed")

    def test_feed_and_safe_link(self):
        src = app.Source("rss","Test","https://news.example/feed","global")
        xml = b'<rss><channel><item><title>India ransomware news</title><link>https://news.example/reports/1?tracking=a</link><guid>abc</guid></item></channel></rss>'
        rows = app.parse_feed(src,xml)
        self.assertEqual(rows[0][2], "https://news.example/reports/1")
        self.assertEqual(app.same_origin_link(src,"https://other.example/report"), "")
        self.assertEqual(app.same_origin_link(src,"https://news.example/download/records.csv"), "")

    def test_storage_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"DATA",Path(tmp)), patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            src=app.Source("rss","Example","https://news.example/feed","global")
            with app.connect() as c:
                self.assertEqual(app.record(c,src,"1","India data breach secret@example.org","",""),1)
                self.assertEqual(app.record(c,src,"1","India data breach","",""),0)
                self.assertEqual(app.record(c,src,"2","France breach","",""),0)
                r=dict(c.execute("SELECT * FROM events").fetchone())
                self.assertNotIn("secret@example.org",str(r))
                self.assertEqual(r["categories"],"Data breach")
            self.assertEqual(len(app.query_events({})),1)
            app.seed_demo()
            self.assertEqual(len(app.query_events({})),1)
            self.assertEqual(len(app.query_events({"demo":["1"]})),6)

    def test_csv(self):
        self.assertEqual(app.csv_value("=1+2"), "'=1+2")

if __name__ == "__main__":
    unittest.main()
