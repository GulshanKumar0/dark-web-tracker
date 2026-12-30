import tempfile
import json
import os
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


    def test_settings_local_and_masked(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)), patch.object(app,"DATA",Path(tmp)/"data"), patch.dict(os.environ, {}, clear=True):
            response=app.save_settings({"values":{"RANSOMWARE_ENABLED":"1","RANSOMWARE_LIVE_API_KEY":"synthetic-private-test-key","TELEGRAM_API_ID":"12345","TELEGRAM_API_HASH":"fake-tg-hash"}})
            self.assertTrue(response["configured"]["RANSOMWARE_LIVE_API_KEY"])
            self.assertNotIn("synthetic-private-test-key",json.dumps(response))
            self.assertNotIn("fake-tg-hash",json.dumps(response))
            self.assertEqual(app.get_settings()["RANSOMWARE_LIVE_API_KEY"],"synthetic-private-test-key")
            app.save_settings({"values":{"RANSOMWARE_LIVE_API_KEY":""}})
            self.assertEqual(app.get_settings()["RANSOMWARE_LIVE_API_KEY"],"synthetic-private-test-key")
            app.save_settings({"clear":["RANSOMWARE_LIVE_API_KEY"]})
            self.assertFalse(app.public_settings()["configured"]["RANSOMWARE_LIVE_API_KEY"])
            self.assertTrue((Path(tmp)/".env").exists())

    def test_socradar_url_and_key_scope(self):
        valid="https://api.socradar.io/v2/feeds/ransomware-intelligence?limit=50"
        self.assertEqual(app.validate_soc_url(valid), valid)
        self.assertEqual(app.validate_soc_url("https://api.socradar.io/company/{company_id}/incidents/v2","123"),"https://api.socradar.io/company/123/incidents/v2")
        for url in ("https://evil.example/incidents", "https://api.socradar.io.evil.example/incidents", "http://api.socradar.io/incidents", "https://api.socradar.io/incidents?api_key=secret", "https://api.socradar.io/combolist", "https://api.socradar.io/v2/feeds/ransomware-intelligence?limit=1000"):
            with self.assertRaises(ValueError):
                app.validate_soc_url(url)
        response={"data":[{"id":"mock1","title":"India ransomware claim","country":"IN","sector":"Finance","post_url":"https://unsafe.example/dump.zip"},{"id":"mock2","title":"Germany ransomware claim","country":"DE"}]}
        with patch.object(app,"http_json",return_value=response) as request:
            rows=app.fetch_socradar({"SOCRADAR_API_KEY":"fake","SOCRADAR_API_URL":valid,"SOCRADAR_AUTH_MODE":"bearer"})
            self.assertEqual(len(rows),1)
            self.assertNotIn("unsafe.example",str(rows))
            self.assertEqual(request.call_args.args[1],{"Authorization":"Bearer fake"})
            self.assertEqual(request.call_count,1)

    def test_ransomware_india_and_sanitized(self):
        payload={"victims":[{"id":"mock1","country":"IN","activity":"Finance","discovered":"2026-12-30","victim":"Example organization","post_url":"https://unsafe.example/dump.zip","infostealer":"not-stored"},{"id":"mock2","country":"US","activity":"Banking"}]}
        rows=app.ransomware_rows(payload)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][2],app.PRO_REPORTS)
        self.assertIn("ransomware",rows[0][1])
        self.assertNotIn("unsafe.example",str(rows))
        self.assertNotIn("not-stored",str(rows))
        self.assertNotIn("Example organization",str(rows))
        with patch.object(app,"http_json",return_value=payload) as request:
            app.fetch_ransomware({"RANSOMWARE_LIVE_API_KEY":"fake"})
            self.assertTrue(1<=request.call_count<=3)
            for call in request.call_args_list:
                self.assertEqual(call.args[0],app.PRO_API)
                self.assertEqual(call.args[1],{"X-API-KEY":"fake"})
                self.assertEqual(call.args[2]["country"],"IN")

    def test_socradar_scheduled_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)), patch.object(app,"DATA",Path(tmp)), patch.object(app,"DB",Path(tmp)/"test.sqlite"), patch.object(app,"load_sources",return_value=([],[])), patch.object(app,"get_settings",return_value={"SOCRADAR_ENABLED":"1","SOCRADAR_AUTOMATIC":"0"}), patch.object(app,"fetch_socradar",return_value=[]) as request:
            app.scan(automatic=True)
            request.assert_not_called()
            app.scan()
            request.assert_called_once()

    def test_csv(self):
        self.assertEqual(app.csv_value("=1+2"), "'=1+2")

if __name__ == "__main__":
    unittest.main()
