import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import sys
import types
import app
import banking_intel as bi

RULES={"regions":[],"threats":{},"organizations":[]}

class BankingIntelligenceTests(unittest.TestCase):
    def test_marketplace_signal_only_for_defensive_reporting(self):
        signal=bi.MARKETPLACE_SIGNAL
        text="Researchers reported a cybercrime marketplace investigation affecting India"
        self.assertNotIn(signal,bi.threat_signals(text))
        self.assertIn(signal,bi.threat_signals(text,include_marketplace=True))
        self.assertIsNone(app.classify(text,"global",RULES))
        self.assertIn("Cyber threat",app.classify(text,"global",RULES,include_marketplace=True)[0])
        for other in ("Researchers report on an Indian clothing marketplace",
                      "Dark web marketplace directory",
                      "Police reported a darknet marketplace disruption in Germany"):
            self.assertIsNone(app.classify(other,"global",RULES,include_marketplace=True))
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(app,BASE=Path(tmp),DATA=Path(tmp),DB=Path(tmp)/"test.sqlite",SOURCE_FILE=Path(tmp)/"sources.txt"):
            app.SOURCE_FILE.write_text("# synthetic sources",encoding="utf-8")
            publisher=app.Source("rss","Approved public news","https://www.bleepingcomputer.com/feed/","global")
            untrusted=app.Source("rss","Approved public news","https://example.invalid/rss","global")
            onion=app.Source("onion-rss","Approved public news","http://"+"a"*56+".onion/rss","global")
            provider=app.Source("socradar","Licensed metadata","api","global")
            stamp=app.now()
            payload={"incidents":[{"id":"1","title":"Researchers reported a darknet marketplace takedown","country":"IN","post_url":"http://"+"a"*56+".onion/listing"},
                                   {"id":"2","title":"Researchers reported a darknet marketplace takedown","country":"DE"}]}
            provider_rows=app.socradar_rows(payload,"https://api.socradar.io/incidents")
            self.assertEqual(len(provider_rows),1)
            self.assertNotIn(".onion",str(provider_rows))
            with app.connect() as c:
                self.assertEqual(app.record(c,publisher,"safe",text,"https://www.bleepingcomputer.com/news/security/synthetic-report",stamp,public_title="Unarchived details private@example.invalid",rules=RULES),1)
                self.assertEqual(app.record(c,untrusted,"untrusted",text,"",stamp,rules=RULES),0)
                self.assertEqual(app.record(c,onion,"onion",text,"",stamp,rules=RULES),0)
                self.assertEqual(app.record(c,provider,"provider",text,"http://"+"a"*56+".onion/listing",stamp,rules=RULES),1)
            rows=app.query_events({"signal":[signal]})
            self.assertEqual(len(rows),2)
            self.assertTrue(all(r["headline"]=="Marketplace-related threat report" for r in rows))
            self.assertNotIn(".onion",str(rows))
            self.assertNotIn("private@example.invalid",str(rows))
            self.assertEqual(app.dashboard({})["signal_counts"][signal],2)


    def test_regression_missed_incidents(self):
        cases = [
            ("Axis Bank detects cybersecurity incident","Axis Bank",None),
            ("Bandhan Bank reports cyber incident","Bandhan Bank",None),
            ("Bank of Maharashtra cyber heist","Bank of Maharashtra","Financial theft"),
            ("Bank of India credentials of a few customers are suspected to be compromised","Bank of India","Credential compromise"),
            ("Kotak Mahindra Bank identifies suspicious activity in parts of its cloud infrastructure","Kotak Mahindra Bank","Cloud infrastructure breach"),
            ("Jio Payments Bank third-party vendor incident","Jio Payments Bank","Third-party vendor incident"),
            ("Jio Payments Bank vendor system affected by a cyber incident","Jio Payments Bank","Third-party vendor incident"),
            ("Indian Bank detects malicious traffic from bots","Indian Bank","Malicious bot traffic"),
            ("CSB Bank reports unauthorised transactions","CSB Bank","Unauthorised transactions"),
            ("Punjab & Sind Bank cyber-security incident","Punjab & Sind Bank",None),
            ("State Bank of India customer records exposed","State Bank of India",None),
        ]
        for title,bank,signal in cases:
            with self.subTest(title=title):
                result=app.classify(title,"global",RULES)
                self.assertIsNotNone(result)
                self.assertIn("Finance",result[2])
                self.assertIn(bank,bi.mentioned_banks(title))
                if signal:self.assertIn(signal,bi.threat_signals(title))

    def test_avoid_obvious_false_matches_and_nested_names(self):
        for title in ["Axis Bank reports quarterly profits","HDFC Bank appoints director","Foreign bank reports cyber heist","SBI botanical research project","Foreign healthcare vendor release notes"]:
            with self.subTest(title=title):self.assertIsNone(app.classify(title,"global",RULES))
        self.assertEqual(bi.mentioned_banks("South Indian Bank detects cyber incident"),["South Indian Bank"])
        self.assertEqual(bi.mentioned_banks("State Bank of India detects cyber incident"),["State Bank of India"])
        self.assertNotIn("Unauthorised transactions",bi.threat_signals("Bank of India reports unauthorized access attempts"))

    def test_default_sources_and_cert_address_validation(self):
        sources,errors=app.load_sources(Path(__file__).with_name("sources.txt"))
        self.assertFalse(errors)
        self.assertEqual(len(sources),8)
        self.assertEqual(len(set(s.key for s in sources)),8)
        self.assertEqual(app.validated_address("cert-in",bi.CERT_INDEX),bi.CERT_INDEX)
        for url in ["https://example.com/","https://www.cert-in.org.in/s2cMainServlet?pageid=OTHER"]:
            with self.assertRaises(ValueError):app.validated_address("cert-in",url)

    def test_cert_index_public_metadata_only(self):
        fixture=b"""<html><body><ul>
        <li><a href="/s2cMainServlet?VLCODE=CIAD-2026-0046&pageid=PUBVLNOTES02">CERT-In Advisory CIAD-2026-0046</a>
        (October 09, 2026)<br>Threat Actors Exploiting Payment and Disbursement APIs for Unauthorized Fund Transfers in BFSI Entities</li>
        <li><a>CERT-In Advisory CIAD-2026-0058</a> (November 04, 2026)<br>Escalation of AI-Driven Attacks on BFSI Entities</li>
        </ul><footer>Navigation and unrelated information</footer><script>private raw text</script></body></html>"""
        rows=bi.parse_cert_index(fixture)
        self.assertEqual(len(rows),2)
        self.assertIn("Unauthorized Fund Transfers",rows[0][1])
        self.assertNotIn("Navigation",rows[1][1])
        self.assertIn("CIAD-2026-0046",rows[0][2])
        self.assertTrue(rows[0][3].startswith("2026-10-09"))
        self.assertNotIn("private raw text",str(rows))
        self.assertIsNotNone(app.classify(rows[0][1],"india",RULES))
        with self.assertRaises(ValueError):bi.parse_cert_index(b"<html>Access denied</html>")

    def test_search_filter_privacy_and_legacy_migration(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)),patch.object(app,"DATA",Path(tmp)),patch.object(app,"DB",Path(tmp)/"test.sqlite"):
            src=app.Source("rss","ET BFSI","https://bfsi.economictimes.indiatimes.com/rss/lateststories","global")
            private="private@example.org"
            xml=f"""<rss><channel><item><title>Axis Bank reports credential compromise {private}</title><description>raw detail that must not be stored</description><guid>x1</guid><link>https://bfsi.economictimes.indiatimes.com/news/1</link></item></channel></rss>""".encode()
            rows=app.parse_feed(src,xml)
            with app.connect() as c:
                # Simulate a previously collected record with no metadata.
                c.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",("old","old","Legacy","rss","",app.now(),"Cyber threat","India","Finance","Review","Keyword match","",0))
                self.assertEqual(app.process_rows(c,src,rows,RULES),(1,1))
                self.assertEqual(app.process_rows(c,src,rows,RULES),(0,0))
                # Unknown RSS and Telegram should not store arbitrary titles.
                tg=app.Source("telegram","Reporting","public_news","global")
                app.record(c,tg,"t1","Axis Bank cyber incident","","",public_title="raw private telegram text",rules=RULES)
            result=app.query_events({"q":["Axis Bank"],"signal":["Credential compromise"]})
            self.assertEqual(len(result),1)
            r=result[0]
            self.assertIn("Axis Bank",r["headline"])
            self.assertIn("[redacted]",r["headline"])
            self.assertEqual(r["evidence_type"],"Public news report")
            self.assertEqual(r["victim"],"")
            self.assertEqual(r["institutions"],"Axis Bank")
            self.assertNotIn(private,str(r))
            self.assertNotIn("raw detail",str(r))
            self.assertEqual(len(app.query_events({})),3)
            self.assertFalse(app.query_events({"q":["raw private telegram text"]}))
            self.assertEqual(app.query_events({"kind":["telegram"]})[0]["headline"],"")
            self.assertEqual(app.query_events({"q":["Legacy"]})[0]["headline"],"")
            self.assertFalse(app.query_events({"signal":["Financial theft"]}))

    def test_official_link_allowlist(self):
        nse=app.Source("rss","NSE","https://nsearchives.nseindia.com/content/RSS/Online_announcements.xml","india")
        official="https://nsearchives.nseindia.com/corporate/AXIS_20261227.pdf"
        self.assertEqual(app.same_origin_link(nse,official),official)
        self.assertEqual(app.same_origin_link(nse,"https://untrusted.example/corporate/AXIS.pdf"),"")
        self.assertEqual(app.same_origin_link(nse,"https://nsearchives.nseindia.com/corporate/records.zip"),"")
        rbi=app.Source("rss","RBI","https://rbi.org.in/pressreleases_rss.xml","india")
        self.assertEqual(app.same_origin_link(rbi,"https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=123"),"https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=123")

    def test_cert_fetch_bounded_no_follow_and_source_health(self):
        fixture=b"<li><a>CERT-In Advisory CIAD-2026-0046</a> (October 09, 2026)<br>Unauthorized Fund Transfers in BFSI Entities</li>"
        session=MagicMock()
        response=session.get.return_value.__enter__.return_value
        response.status_code=200
        response.is_redirect=False
        response.headers={"Content-Type":"text/html; charset=utf-8"}
        response.iter_content.return_value=[fixture]
        req=types.SimpleNamespace(Session=MagicMock(return_value=MagicMock(__enter__=MagicMock(return_value=session),__exit__=MagicMock())))
        src=app.Source("cert-in","CERT-In",bi.CERT_INDEX,"india")
        with tempfile.TemporaryDirectory() as tmp, patch.object(app,"BASE",Path(tmp)),patch.object(app,"DATA",Path(tmp)),patch.object(app,"DB",Path(tmp)/"test.sqlite"),patch.object(app,"public_host"),patch.dict(sys.modules,{"requests":req}):
            rows,cache=app.fetch_feed(src,RULES)
            self.assertEqual(len(rows),1)
            self.assertEqual(session.get.call_count,1)
            self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
            with app.connect() as c: app.store_feed(c,src,rows,cache,RULES)
            r=app.query_events({"kind":["cert-in"]})[0]
            self.assertEqual(r["evidence_type"],"Security advisory")
            self.assertIn("Unauthorised transactions",r["signals"])

    def test_rule_revision_changes_existing_fingerprints(self):
        src=app.Source("rss","Test","https://example.invalid/feed","global")
        current=app.rules_revision(src,RULES)
        with patch.object(bi,"ENGINE_REVISION","older"):
            self.assertNotEqual(app.rules_revision(src,RULES),current)

if __name__=="__main__":unittest.main()
