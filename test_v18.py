import datetime as dt
import base64
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import app
import india_geo
import operator_identity
import report_index

class UpgradeTests(unittest.TestCase):
    def test_tor_diagnostics_prefer_browser_and_allow_manual_port(self):
        with patch.object(app, "probe_tor_socks", side_effect=lambda port: port == 9150) as probe:
            result=app.tor_diagnostics("auto")
            self.assertTrue(result["available"])
            self.assertEqual(result["port"],9150)
            self.assertEqual([c.args[0] for c in probe.call_args_list],[9150,9050])
            self.assertFalse(app.tor_diagnostics("9050")["available"])
        with patch.object(app, "probe_tor_socks", side_effect=lambda port: port == 9050):
            self.assertEqual(app.tor_diagnostics("auto")["port"],9050)
        with patch.object(app, "probe_tor_socks", return_value=False), patch.object(app,"get_settings",return_value={"TOR_PROXY_PORT":"auto"}):
            with self.assertRaisesRegex(app.TorProxyError,"No SOCKS5 listener"):
                app.onion_proxy()
        with self.assertRaises(app.TorProxyError):
            app.tor_diagnostics("1234")

    def test_tor_probe_only_loopback_and_handshake(self):
        from unittest.mock import MagicMock
        conn=MagicMock()
        conn.recv.side_effect=[b"\x05",b"\x00"]
        manager=MagicMock()
        manager.__enter__.return_value=conn
        with patch.object(app.socket,"create_connection",return_value=manager) as create:
            self.assertTrue(app.probe_tor_socks(9150))
            create.assert_called_once_with(("127.0.0.1",9150),timeout=1.5)
            conn.sendall.assert_called_once_with(b"\x05\x01\x00")
            with self.assertRaises(ValueError):
                app.probe_tor_socks(1234)
        with patch.object(app.socket,"create_connection",side_effect=OSError):
            self.assertFalse(app.probe_tor_socks(9050))

    def test_tor_setting_preserves_secrets_and_errors_are_safe(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/".env").write_text("TELEGRAM_API_HASH=synthetic-secret\n",encoding="utf-8")
            with patch.multiple(app,BASE=base,DATA=base/"data"):
                data=app.save_settings({"values":{"TOR_PROXY_PORT":"9150"}})
                self.assertEqual(data["values"]["TOR_PROXY_PORT"],"9150")
                self.assertNotIn("synthetic-secret",str(data))
                self.assertIn("synthetic-secret",(base/".env").read_text())
                with self.assertRaises(ValueError):
                    app.save_settings({"values":{"TOR_PROXY_PORT":"malicious.example:9050"}})
                with patch.object(app,"probe_tor_socks",return_value=True):
                    self.assertEqual(app.onion_proxy(),"socks5h://127.0.0.1:9150")
        src=app.Source("onion-rss","Synthetic reporting feed","http://"+"a"*56+".onion/rss","global")
        detail=app.source_error_detail(src,ConnectionError("secret-invalid-url"))
        self.assertIn("source connection failed",detail)
        self.assertNotIn("secret-invalid-url",detail)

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

    def test_plain_onion_index_paste_local_only(self):
        # Synthetic v3 address: valid checksum, no real service or connection.
        key=bytes(range(32));version=b"\x03"
        host=base64.b32encode(key+hashlib.sha3_256(b".onion checksum"+key+version).digest()[:2]+version).decode().lower()+".onion"
        url="http://"+host+"/reports"
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); source=base/"sources.txt"
            source.write_text("# Keep existing source\ntelegram | Synthetic reports | Synthetic_News | global\n",encoding="utf-8")
            (base/".env").write_text("TELEGRAM_API_HASH=synthetic",encoding="utf-8")
            with patch.multiple(app,BASE=base,SOURCE_FILE=source),patch.object(app,"fetch_feed") as fetch:
                original=app.configuration()
                raw=original["sources"]+url+"\n"
                payload={"revision":original["revision"],"sources":raw,"rules":original["rules"]}
                with self.assertRaisesRegex(ValueError,"Confirm the new onion URLs"):
                    app.save_configuration(payload)
                self.assertFalse((base/"sources.local.txt").exists())
                payload["reviewed_onion_indexes"]=True
                saved=app.save_configuration(payload)
                self.assertIn("onion-report | Reviewed onion index ",saved["sources"])
                self.assertIn(url+" | global",saved["sources"])
                self.assertTrue(saved["sources"].startswith(original["sources"]))
                self.assertEqual((base/".env").read_text(),"TELEGRAM_API_HASH=synthetic")
                srcs,errs=app.load_sources()
                self.assertFalse(errs)
                self.assertEqual(srcs[-1].kind,"onion-report")
                self.assertEqual(srcs[-1].address,url)
                self.assertEqual(srcs[-1].scope,"global")
                fetch.assert_not_called()
                payload["revision"]=saved["revision"]
                payload["sources"]=saved["sources"]+url+"/\n"
                with self.assertRaisesRegex(ValueError,"Duplicate source; already listed on line 3"):
                    app.save_configuration(payload)
                self.assertEqual(app.configuration()["sources"],saved["sources"])
                for unsafe in ("http://"+host+"/", "http://"+host+"/download/file.zip", "http://"+host+"/market", "http://"+host+"/reports?token=x", "http://"+("a"*56)+".onion/reports", "https://example.invalid/reports"):
                    with self.subTest(url=unsafe):
                        payload["sources"]=saved["sources"]+unsafe+"\n"
                        with self.assertRaisesRegex(ValueError,"Source line 4:"):
                            app.save_configuration(payload)
                self.assertEqual(app.configuration()["sources"],saved["sources"])
                fetch.assert_not_called()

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
