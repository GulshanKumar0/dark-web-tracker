import asyncio
import datetime as dt
import tempfile
import unittest
import types as pytypes
import sys
from pathlib import Path
from unittest.mock import patch
import app
import exam_intel as ei


class ExamIntelTests(unittest.TestCase):
    def test_exam_aliases_and_multilingual(self):
        samples = {
            "NEET UG paper leak reported":"NEET",
            "UGC NET question paper was allegedly leaked":"UGC NET",
            "UPSC exam fraud reported":"UPSC",
            "APSC question paper leak probe":"State PSC",
            "BPSC पेपर लीक की खबर":"State PSC",
            "CBSE exam answer key leaked":"CBSE",
            "WBPSC paper out news":"State PSC",
            "Gujarat state board question paper leak investigation":"State boards",
            "RRB NTPC paper leak probe":"Railway recruitment",
            "IBPS exam paper leak allegation":"Bank recruitment",
            "JEE-Main paper leak claim":"JEE",
            "India में परीक्षा पेपर लीक की खबर":"Indian examination (unspecified)",
            "APSC প্ৰশ্নকাকত ফাদিল":"State PSC",
            "WBPSC প্রশ্নপত্র ফাঁস":"State PSC",
            "TNPSC வினாத்தாள் கசிவு":"State PSC",
        }
        for text, label in samples.items():
            with self.subTest(text=text):
                result=ei.match(text)
                self.assertIsNotNone(result)
                self.assertIn(label,result["exams"])
                self.assertIn(ei.CATEGORY,app.classify(text,"global")[0])
    def test_non_leaks_and_denials(self):
        for text in ("NEET admit card released","CBSE previous year question papers",
                     "Indian newspaper leak about policy","exam paper leak in France",
                     "paper release calendar","India bank data leak"):
            self.assertIsNone(ei.match(text),text)
        self.assertEqual(ei.match("UPSC no paper leak reported")["priority"],"Review")
        self.assertEqual(ei.match("NEET police investigate paper leak")["priority"],"High")
        self.assertFalse(ei.match("NEET leaked paper for sale DM me")["reference_ok"])
    def test_no_raw_or_seller_links_and_dedup(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app,"DATA",Path(folder)),patch.object(app,"DB",Path(folder)/"x.sqlite"),patch.object(app,"BASE",Path(folder)):
            src=app.Source("telegram","Public report","publicnews","global")
            with app.connect() as c:
                data=("1","NEET paper leak police probe secret@example.org","https://t.me/publicnews/1",app.now())
                self.assertEqual(app.process_rows(c,src,[data],app.load_rules()),(1,1))
                self.assertEqual(app.process_rows(c,src,[data],app.load_rules()),(0,0))
                app.record(c,src,"2","NEET leaked paper for sale DM me", "https://t.me/publicnews/2",app.now())
            rows=app.query_events({"category":[ei.CATEGORY]})
            self.assertEqual(len(rows),2)
            self.assertTrue(all("Unverified exam report" in r["evidence_type"] for r in rows))
            self.assertTrue(all("NEET" in r["headline"] for r in rows))
            self.assertNotIn("secret@example.org",str(rows))
            self.assertTrue(next(r for r in rows if "solicitation" in r["headline"])["link"]=="")
            self.assertEqual(len(app.query_events({"q":["NEET"]})),2)

    def test_global_search_uses_quota_and_public_broadcast_only(self):
        # Mock only the Telegram boundary: no network, user account or paid call.
        class Channel:
            def __init__(self,id,username,broadcast=True,restricted=False):
                self.id=id;self.username=username;self.broadcast=broadcast;self.restricted=restricted
        class Req:
            def __init__(self,**kw): self.kw=kw
        class Check(Req): pass
        class Search(Req): pass
        tl=pytypes.ModuleType("telethon.tl")
        tl.functions=pytypes.SimpleNamespace(channels=pytypes.SimpleNamespace(CheckSearchPostsFloodRequest=Check,SearchPostsRequest=Search))
        tl.types=pytypes.SimpleNamespace(Channel=Channel,InputPeerEmpty=lambda:None)
        tele=pytypes.ModuleType("telethon");tele.tl=tl
        calls=[]
        def msg(id,chan,text):
            return pytypes.SimpleNamespace(id=id,peer_id=pytypes.SimpleNamespace(channel_id=chan),message=text,date=dt.datetime.now(dt.timezone.utc))
        async def client(request):
            calls.append(request)
            if isinstance(request,Check):
                return pytypes.SimpleNamespace(query_is_free=False,remains=1)
            return pytypes.SimpleNamespace(chats=[Channel(1,"publicnews"),Channel(2,None),Channel(3,"publicgroup",False),Channel(4,"restrictednews",True,True)],
                 messages=[msg(1,1,"NEET paper leak investigation"),msg(2,2,"UPSC paper leak news"),msg(3,3,"CBSE paper leak news"),msg(4,4,"JEE paper leak news"),msg(5,1,"NEET admit card released")])
        with tempfile.TemporaryDirectory() as folder,patch.object(app,"DATA",Path(folder)),patch.object(app,"DB",Path(folder)/"x.sqlite"),patch.object(app,"BASE",Path(folder)),patch.dict(sys.modules,{"telethon":tele,"telethon.tl":tl}),patch.object(app,"configured_telegram",return_value=[]),patch.object(app,"TG_STOP",__import__("threading").Event()):
            self.assertEqual(asyncio.run(app.global_exam_search(client,ei.QUERIES[0])),1)
            self.assertEqual(asyncio.run(app.global_exam_search(client,ei.QUERIES[0])),0)
            self.assertEqual(len(app.query_events({})),1)
            self.assertNotIn("allow_paid_stars",calls[1].kw)
            self.assertEqual(calls[1].kw["limit"],50)
            async def noquota(request):
                self.assertIsInstance(request,Check)
                return pytypes.SimpleNamespace(query_is_free=False,remains=0)
            with self.assertRaisesRegex(ValueError,"no Stars spent"):
                asyncio.run(app.global_exam_search(noquota,ei.QUERIES[0]))

    def test_opt_in_subscribed_public_live_only(self):
        import threading
        class Channel:
            def __init__(self,username,broadcast=True,restricted=False,left=False):
                self.username=username;self.broadcast=broadcast;self.restricted=restricted;self.left=left
        class Event:
            def __init__(self,ident,chat,text):
                self.chat_id=ident;self.chat=chat
                self.message=pytypes.SimpleNamespace(id=1,message=text,date=dt.datetime.now(dt.timezone.utc))
            async def get_chat(self): return self.chat
        stop=threading.Event()
        src=app.Source("telegram","Configured reporting","configurednews","global")
        class Client:
            async def connect(self): pass
            async def disconnect(self): pass
            async def is_user_authorized(self): return True
            def is_connected(self): return True
            def add_event_handler(self,handler,builder): self.handler=handler
            async def get_entity(self,address): return Channel(address)
            async def iter_messages(self,entity,**kwargs):
                for event in [Event(2,Channel("publicnews"),"BPSC paper leak news"),Event(3,Channel(None),"NEET paper leak news"),Event(4,Channel("publicgroup",False),"NEET paper leak news"),Event(5,Channel("restrictednews",True,True),"NEET paper leak news"),Event(6,Channel("leftnews",True,False,True),"NEET paper leak news"),Event(7,Channel("othernews"),"India ransomware")]:
                    await self.handler(event)
                stop.set()
                if False: yield None
        mods={"telethon":pytypes.SimpleNamespace(events=pytypes.SimpleNamespace(NewMessage=lambda **kw:None),utils=pytypes.SimpleNamespace(get_peer_id=lambda ent:1)),"telethon.tl":pytypes.ModuleType("telethon.tl"),"telethon.tl.types":pytypes.SimpleNamespace(Channel=Channel)}
        with tempfile.TemporaryDirectory() as folder,patch.object(app,"DATA",Path(folder)),patch.object(app,"DB",Path(folder)/"x.sqlite"),patch.object(app,"BASE",Path(folder)),patch.object(app,"TG_STOP",stop),patch.object(app,"TG_STATE",{"active":True,"watch_public":True,"received":0,"added":0}),patch.object(app,"configured_telegram",return_value=[src]),patch.object(app,"tg_client",return_value=Client()),patch.dict(sys.modules,mods):
            asyncio.run(app.live_telegram())
            rows=app.query_events({})
            self.assertEqual(len(rows),1)
            self.assertIn("State PSC",rows[0]["headline"])
            self.assertEqual(app.TG_STATE["discovered"],1)

    def test_installed_telegram_support(self):
        try:
            from telethon.tl import functions, types
        except ImportError:
            self.skipTest("Telethon not installed in local unit-test environment")
        # Check real generated TL API compatibility in the Windows build runner.
        functions.channels.CheckSearchPostsFloodRequest(query="paper leak news")
        functions.channels.SearchPostsRequest(query="paper leak news",offset_rate=0,offset_peer=types.InputPeerEmpty(),offset_id=0,limit=50)

if __name__=="__main__": unittest.main()
