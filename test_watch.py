import tempfile
import asyncio
import datetime as dt
import sys
import types
import threading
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
        payload={"victims":[{"id":"mock1","country":"IN","activity":"Finance","discovered":"2026-12-30","victim":"Example organization","group":"Akira","post_url":"https://unsafe.example/dump.zip","infostealer":"not-stored"},{"id":"mock2","country":"US","activity":"Banking"}]}
        rows=app.ransomware_rows(payload)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][2],app.PRO_REPORTS)
        self.assertIn("ransomware",rows[0][1])
        self.assertNotIn("unsafe.example",str(rows))
        self.assertNotIn("not-stored",str(rows))
        self.assertEqual(rows[0][5],{"victim":"Example organization","actor":"Akira","victim_url":"","group_url":"https://www.ransomware.live/group/akira"})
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

    def test_local_config_and_literal_rules(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)), patch.object(app,"SOURCE_FILE",Path(tmp)/"sources.txt"):
            app.SOURCE_FILE.write_text("# test")
            config=app.configuration()
            rules={"regions":["Example Region"],"threats":{"Malware":["sample threat"]},"organizations":[["Example Organization","Example Org"]]}
            saved=app.save_configuration({"revision":config["revision"],"sources":"telegram | Test | Test_News | global","rules":rules})
            self.assertEqual(saved["rules"],rules)
            self.assertTrue((Path(tmp)/"sources.local.txt").exists())
            self.assertIsNotNone(app.classify("example region sample threat","global"))
            self.assertIsNone(app.classify("example region unrelated","global"))
            self.assertEqual(app.org_token("example org",rules),app.org_token("Example Organization",rules))
            with self.assertRaises(ValueError):
                app.save_configuration({"revision":config["revision"],"sources":"","rules":rules})
            with self.assertRaises(ValueError):
                app.save_configuration({"revision":saved["revision"],"sources":"telegram | Bad | https://t.me/+invalid | global","rules":rules})

    def test_incremental_fingerprints_and_reclassification(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"DATA",Path(tmp)), patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            src=app.Source("onion-rss","Synthetic reporting feed","http://"+("a"*56)+".onion/rss","global")
            rules={"regions":[],"threats":{},"organizations":[]}
            rows=[("1","India ransomware exercise","","2026-12-30"),("2","India exercise","","2026-12-30")]
            with app.connect() as c:
                self.assertEqual(app.store_feed(c,src,rows,("etag","modified",app.rules_revision(src,rules)),rules),(1,2))
                self.assertEqual(app.process_rows(c,src,rows,rules),(0,0))
                self.assertEqual(app.store_feed(c,src,None,None,rules),(0,0))
                revised=[rows[0],("2","India data breach exercise","","2026-12-30")]
                self.assertEqual(app.process_rows(c,src,revised,rules),(1,1))
                self.assertEqual(c.execute("SELECT COUNT(*) FROM fingerprints").fetchone()[0],2)
                self.assertEqual(c.execute("SELECT COUNT(*) FROM events").fetchone()[0],2)
                self.assertNotIn("India exercise",str([tuple(r) for r in c.execute("SELECT * FROM fingerprints")]))
                newrules={"regions":[],"threats":{"Cyber threat":["exercise"]},"organizations":[]}
                self.assertEqual(app.process_rows(c,src,revised,newrules),(0,2))

    def test_conditional_feed_request(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"DATA",Path(tmp)), patch.object(app,"DB",Path(tmp)/"test.sqlite"),patch.object(app,"public_host"):
            src=app.Source("rss","Synthetic reporting feed","https://example.invalid/feed","global")
            rules={"regions":[],"threats":{},"organizations":[]}
            with app.connect() as c:
                c.execute("INSERT INTO feed_cache VALUES(?,?,?,?)",(src.key,'"test-etag"',"Wed, 30 Dec 2026 00:00:00 GMT",app.rules_revision(src,rules)))
            session=MagicMock()
            response=session.get.return_value.__enter__.return_value
            response.status_code=304
            req=types.SimpleNamespace(Session=MagicMock(return_value=MagicMock(__enter__=MagicMock(return_value=session),__exit__=MagicMock())))
            with patch.dict(sys.modules,{"requests":req}):
                self.assertEqual(app.fetch_feed(src,rules),(None,None))
                self.assertEqual(session.get.call_args.kwargs["headers"]["If-None-Match"],'"test-etag"')
                self.assertIn("If-Modified-Since",session.get.call_args.kwargs["headers"])

    def test_cross_platform_candidate_and_no_raw_identity(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"DATA",Path(tmp)), patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            rules={"regions":[],"threats":{},"organizations":[["Example Organization","Example Org"]]}
            stamp=app.now()
            tg=app.Source("telegram","Mock channel","test_news","global")
            onion=app.Source("onion-rss","Mock feed","http://"+("a"*56)+".onion/rss","global")
            ransom=app.Source("ransomware-live","Mock API","api","global")
            soc=app.Source("socradar","Mock SOC","api","global")
            token=app.org_token("Example Organization",rules)
            with app.connect() as c:
                app.record(c,tg,"a","India Example Org ransomware","",""+stamp,rules=rules)
                app.record(c,onion,"b","India Example Organization ransomware","",stamp,rules=rules)
                app.record(c,ransom,"c","India ransomware","",stamp,token,rules=rules)
                app.record(c,soc,"d","India ransomware","",stamp,token,rules=rules)
                app.record(c,soc,"e","India ransomware","",stamp,app.org_token("Other Organization",rules),rules=rules)
                app.record(c,ransom,"f","India ransomware","",stamp,"",rules=rules)
                self.assertNotIn("Example Organization",str([tuple(r) for r in c.execute("SELECT * FROM correlation")]))
            groups=app.groups_for(app.query_events({}))
            self.assertEqual(len(groups),3)
            group=next(g for g in groups if g["correlated"])
            self.assertEqual(len(group["members"]),4)
            self.assertEqual(len(group["platforms"]),4)

    def test_live_telegram_event_and_catchup_dedup(self):
        # No real account, channel or API calls: fake Telethon client and event.
        class Channel:
            username="test_news"
            restricted=False
        class Msg:
            id=4
            message="India ransomware test"
            date=dt.datetime.now(app.UTC)
        src=app.Source("telegram","Synthetic public channel","test_news","global")
        stop=threading.Event()
        class Client:
            async def connect(self): pass
            async def disconnect(self): pass
            async def is_user_authorized(self): return True
            def is_connected(self): return True
            def add_event_handler(self,handler,builder): self.handler=handler
            async def get_entity(self,address): return Channel()
            async def iter_messages(self,entity,**kwargs):
                await self.handler(types.SimpleNamespace(chat_id=123,message=Msg()))
                await self.handler(types.SimpleNamespace(chat_id=999,message=Msg()))
                yield Msg()
                stop.set()
        mods={"telethon":types.SimpleNamespace(events=types.SimpleNamespace(NewMessage=lambda **kw:None),utils=types.SimpleNamespace(get_peer_id=lambda ent:123)),"telethon.tl":types.ModuleType("telethon.tl"),"telethon.tl.types":types.SimpleNamespace(Channel=Channel)}
        with tempfile.TemporaryDirectory() as tmp,patch.object(app,"DATA",Path(tmp)),patch.object(app,"DB",Path(tmp)/"test.sqlite"),patch.object(app,"TG_STOP",stop),patch.object(app,"TG_STATE",{"active":True,"added":0,"received":0}),patch.object(app,"configured_telegram",return_value=[src]),patch.object(app,"tg_client",return_value=Client()),patch.dict(sys.modules,mods):
            asyncio.run(app.live_telegram())
            self.assertEqual(app.TG_STATE["received"],1)
            self.assertEqual(app.TG_STATE["added"],1)
            self.assertEqual(len(app.query_events({})),1)

    def test_v13_attribution_refresh_and_search(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)),patch.object(app,"DATA",Path(tmp)),patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            src=app.Source("ransomware-live","Ransomware.live","api","global")
            rules={"regions":[],"threats":{},"organizations":[]}
            stamp=app.now()
            payload={"victims":[{"id":"synthetic1","victim":"Example Finance Ltd","group":"Akira","country":"IN","activity":"Finance","discovered":stamp,"post_url":"https://unsafe.example/leak.zip","attacker_url":"http://invalid.onion/","description":"Do not save raw notes"}]}
            newrow=app.ransomware_rows(payload)[0]
            with app.connect() as c:
                self.assertEqual(app.process_rows(c,src,[newrow[:5]],rules),(1,1))
                first_seen=c.execute("SELECT seen FROM events").fetchone()[0]
                self.assertEqual(c.execute("SELECT COUNT(*) FROM attribution").fetchone()[0],0)
                self.assertEqual(app.process_rows(c,src,[newrow],rules),(0,1))
                self.assertEqual(app.process_rows(c,src,[newrow],rules),(0,0))
                self.assertEqual(c.execute("SELECT COUNT(*) FROM events").fetchone()[0],1)
                self.assertEqual(c.execute("SELECT seen FROM events").fetchone()[0],first_seen)
            row=app.query_events({"q":["example finance"]})[0]
            self.assertEqual(row["victim"],"Example Finance Ltd")
            self.assertEqual(row["actor"],"Akira")
            self.assertEqual(row["research_url"],"https://attack.mitre.org/groups/G1024/")
            self.assertEqual(len(app.query_events({"q":["akira"]})),1)
            self.assertNotIn("unsafe.example",str(row))
            self.assertNotIn("invalid.onion",str(row))
            self.assertNotIn("raw notes",str(row))

    def test_attribution_safety_and_socradar(self):
        for label in ("victim@example.com", "http://invalid.onion","bad\nlabel","123456789012","<script>"):
            self.assertEqual(app.safe_name(label),"")
        self.assertEqual(app.safe_name("Example & Co. Ltd"),"Example & Co. Ltd")
        self.assertEqual(app.research_reference("Black Basta")[0],"https://attack.mitre.org/software/S1070/")
        self.assertEqual(app.research_reference("Unknown sample")[0],"https://attack.mitre.org/groups/")
        self.assertEqual(app.research_reference(""),("",""))
        rows=app.socradar_rows({"data":[{"id":"demo","country":"IN","victim":{"name":"Example Co."},"threat_actor":"Play","sector":"Finance","post_url":"https://invalid.example/download.zip"}]},"https://api.socradar.io/v2/feeds/ransomware-intelligence?limit=50")
        self.assertEqual(rows[0][5],{"victim":"Example Co.","actor":"Play","victim_url":"","group_url":""})
        self.assertNotIn("invalid.example",str(rows))

    def test_provider_report_references_and_migration(self):
        import base64
        ident=base64.urlsafe_b64encode(b"Example Finance Ltd@Akira").decode()
        stamp=app.now()
        item={"id":ident,"victim":"Example Finance Ltd","group":"Akira","country":"IN","activity":"Finance","discovered":stamp,"post_url":"https://not-a-provider.example/data","group_url":"http://invalid.onion/"}
        row=app.ransomware_rows({"victims":[item]})[0]
        self.assertEqual(row[5]["victim_url"],"https://www.ransomware.live/id/"+ident)
        self.assertEqual(row[5]["group_url"],"https://www.ransomware.live/group/akira")
        self.assertEqual(app.ransomware_victim_reference(item,"Different company","Akira"),"")
        self.assertNotIn("not-a-provider",str(row))
        self.assertNotIn("invalid.onion",str(row))
        with tempfile.TemporaryDirectory() as tmp,patch.object(app,"BASE",Path(tmp)),patch.object(app,"DATA",Path(tmp)),patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            src=app.Source("ransomware-live","Ransomware.live","api","global")
            rules=app.load_rules()
            old=(*row[:5],{"victim":row[5]["victim"],"actor":row[5]["actor"]})
            with app.connect() as c:
                self.assertEqual(app.process_rows(c,src,[old],rules),(1,1))
                self.assertEqual(app.process_rows(c,src,[row],rules),(0,1))
                self.assertEqual(app.process_rows(c,src,[row],rules),(0,0))
            result=app.query_events({})[0]
            self.assertEqual(result["victim_url"],row[5]["victim_url"])
            self.assertEqual(result["group_url"],row[5]["group_url"])
            self.assertEqual(result["research_url"],"https://attack.mitre.org/groups/G1024/")

    def test_provider_url_allowlist(self):
        bad=["http://www.ransomware.live/id/abcd","https://ransomware.live.evil.example/id/abcd","https://attacker.invalid/id/abcd","https://www.ransomware.live@evil.example/id/abcd","https://www.ransomware.live:443/id/abcd","https://www.ransomware.live/id/abcd?key=secret","https://www.ransomware.live/id/abcd#anything","https://www.ransomware.live/id/../abcd","https://www.ransomware.live/id/%2Fabcd","https://www.ransomware.live/download/abcd"]
        for url in bad:
            self.assertEqual(app.provider_reference(url,"ransomware-live","victim"),"",url)
        self.assertEqual(app.provider_reference("https://www.ransomware.live/groups","ransomware-live","group"),"")
        self.assertEqual(app.provider_reference("https://www.ransomware.live/group/example","ransomware-live","group"),"https://www.ransomware.live/group/example")
        self.assertEqual(app.provider_reference("https://platform.socradar.com/incidents/example","socradar","victim"),"https://platform.socradar.com/incidents/example")
        self.assertEqual(app.provider_attribution({"post_url":"https://www.ransomware.live/id/abcd"},"ransomware-live","Example","Akira")["victim_url"],"")
        info=app.provider_attribution({"report_url":"https://platform.socradar.com/incidents/example","group_profile_url":"https://platform.socradar.com/threat-actors/example"},"socradar","Example","Group")
        self.assertEqual(info["victim_url"],"https://platform.socradar.com/incidents/example")
        self.assertEqual(info["group_url"],"https://platform.socradar.com/threat-actors/example")

    def test_csv(self):
        self.assertEqual(app.csv_value("=1+2"), "'=1+2")

if __name__ == "__main__":
    unittest.main()
