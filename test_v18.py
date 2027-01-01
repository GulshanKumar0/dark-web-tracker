import datetime as dt
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import app
import india_geo
import operator_identity
import shared_registry as sr
import report_index

def comment(body,ident=sr.INITIAL_ID+1,user=sr.OWNER_ID,edited=False):
    return {"id":ident,"user":{"id":user},"body":body,"created_at":"2027-01-01T00:00:00Z","updated_at":"2027-01-01T00:00:01Z" if edited else "2027-01-01T00:00:00Z"}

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

    def test_owner_only_full_snapshot(self):
        first=comment(sr.HEADER+"\nrss | Example reporting | https://reports.example.invalid/feed.xml | global")
        forged=comment(sr.HEADER+"\ntelegram | Forged channel | @ExampleReports | global",ident=sr.INITIAL_ID+20,user=42)
        ident,rows=sr.owner_snapshot([first,forged],app.validated_address,0)
        self.assertEqual(ident,first["id"])
        self.assertEqual(rows[0][0],"rss")
        self.assertEqual(len(rows),1)
        with self.assertRaises(ValueError): sr.owner_snapshot([first,comment(first["body"],ident=first["id"]+1,edited=True)],app.validated_address,0)
        with self.assertRaises(ValueError): sr.owner_snapshot([first],app.validated_address,first["id"]+1)
        with self.assertRaises(ValueError): sr.owner_snapshot([forged],app.validated_address,0)
        with self.assertRaises(ValueError): sr.owner_snapshot([comment(sr.HEADER+"\nrss | Invalid | https://reports.example.invalid/feed | india")],app.validated_address,0)
        updated=comment(sr.HEADER,ident=first["id"]+1)
        self.assertEqual(sr.owner_snapshot([first,updated],app.validated_address,0)[1],[])

    def test_sync_and_submit_are_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            initial=comment(sr.HEADER+"\nrss | Authorized reports | https://reports.example.invalid/feed | global")
            def api(path,payload=None):
                if payload is not None:
                    self.assertNotIn("api_key",str(payload))
                    self.assertIn("Candidate source",payload["body"])
                    return {"number":2}
                if path.endswith("/issues/1"):
                    return {"id":sr.ISSUE_ID,"user":{"id":sr.OWNER_ID}}
                return [initial]
            with patch.object(sr,"gh_api",side_effect=api),patch.object(sr,"STATE",{"sources":[],"status":"","last_sync":"","enabled":False}):
                self.assertEqual(sr.active_sources(base),[])
                with self.assertRaises(ValueError): sr.submit({"kind":"rss","label":"Reports","address":"https://example.invalid/feed"},app.validated_address)
                result=sr.submit({"kind":"rss","label":"Reports","address":"https://example.invalid/feed","authorized":True},app.validated_address)
                self.assertEqual(result["number"],2)
                self.assertEqual(sr.active_sources(base),[])
                self.assertEqual(sr.sync(base,app.validated_address,enable=True)["count"],1)
                self.assertEqual(len(sr.active_sources(base)),1)
                with patch.object(sr,"gh_api",side_effect=ValueError("Unavailable")):
                    self.assertEqual(sr.sync(base,app.validated_address)["count"],0)
                    self.assertEqual(sr.active_sources(base),[])
                self.assertFalse(sr.disable(base)["enabled"])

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
