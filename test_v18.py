import datetime as dt
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import app
import india_geo
import operator_identity
import report_index

class UpgradeTests(unittest.TestCase):
    def test_every_state_and_ut(self):
        self.assertEqual(len(india_geo.REGIONS),36)
        for region in india_geo.REGIONS:
            with self.subTest(region=region):
                alias=india_geo.ALIASES[region][0]
                result=app.classify("Public data breach report in "+alias,"global",{"regions":[],"threats":{},"organizations":[]})
                self.assertIsNotNone(result)
                self.assertIn(region,result[1])
        self.assertIn("Assam",india_geo.regions("Gauhati data breach"))
        self.assertIn("Assam",india_geo.regions("অসম data breach"))
        self.assertIsNone(app.classify("Pakistan cyber attack in Punjab","global"))
        self.assertIsNone(app.classify("Ordinary Patna school sports results","global"))

    def test_reviewed_index_is_metadata_only(self):
        root="http://"+"a"*56+".onion/"
        html=b'<html><script><a href="/news/script">India data breach script</a></script><a href="/reports/one">Public report: Assam ransomware attack</a><a href="/news/two">Germany ransomware report</a><a href="/reports/sale">India exam paper available for sale</a><a href="/download/victim.zip">India credentials download</a><a href="https://example.invalid/news/x">India breach report</a></html>'
        rows=report_index.parse_index(root,html)
        self.assertEqual(len(rows),2)
        self.assertEqual(sum(bool(app.classify(r[1],"global")) for r in rows),1)
        with self.assertRaises(ValueError): app.validated_address("onion-report",root+"download/file.zip")
        self.assertEqual(app.validated_address("onion-report",root),root)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"sources.txt";p.write_text("onion-report | Candidate | "+root+" | global",encoding="utf-8")
            sources,errors=app.load_sources(p)
            self.assertEqual(len(sources),1)
            self.assertEqual(sources[0].kind,"onion-report")
            self.assertFalse(errors)
            p.write_text("onion-report | Candidate | "+root+" | india",encoding="utf-8")
            sources,errors=app.load_sources(p)
            self.assertFalse(sources)
            self.assertTrue(errors)

    def test_all_dates_and_identity(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);db=base/"data"/"watch.sqlite3"
            with patch.multiple(app,BASE=base,DATA=base/"data",DB=db,SOURCE_FILE=base/"sources.txt"):
                (base/"sources.txt").write_text("",encoding="utf-8")
                (base/".env").write_text("TELEGRAM_API_HASH=synthetic",encoding="utf-8")
                old=(base/".env").read_bytes()
                self.assertEqual(operator_identity.save_name(base," Gulshan "),"Gulshan")
                self.assertEqual(operator_identity.read_name(base),"Gulshan")
                self.assertEqual((base/".env").read_bytes(),old)
                src=app.Source("rss","Synthetic reports","https://example.invalid/feed","global")
                with app.connect() as c:
                    app.record(c,src,"1","Assam data breach","",app.now())
                    c.execute("UPDATE events SET seen=?",((dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=500)).isoformat(),))
                self.assertEqual(len(app.query_events({})),1)
                self.assertEqual(len(app.query_events({"days":["30"]})),0)
                self.assertEqual(len(app.query_events({"region":["Assam"]})),1)
                self.assertEqual(len(app.query_events({"region":["Bihar"]})),0)
                self.assertEqual(app.dashboard({})["stored"],1)
