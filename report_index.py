"""Bounded metadata extraction from an owner-reviewed public report index.

No link traversal, login, JavaScript, files, personal records or raw page retention.
"""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin

# Allow only paths signalling an ordinary reporting/advisory item, not a file,
# trading post, user profile, search endpoint, or arbitrary off-site reference.
REPORT_PATH=re.compile(r"/(?:news|reports?|advisories|advisory|articles?|bulletins?|alerts?)/[A-Za-z0-9/_-]{1,220}/?(?:\.html?)?$",re.I)
UNSAFE=re.compile(r"\b(?:for sale|selling|buy now|purchase|download|dump|database for sale|combo list|credentials for sale|telegram me|contact me|sample records|leaked files|paper available|price|payment|password list)\b",re.I)

class IndexParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchor=None; self.parts=[]; self.items=[]; self.ignore=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style","template","noscript"):
            self.ignore+=1
        if self.ignore: return
        if tag=="a" and len(self.items)<250:
            self.anchor=dict(attrs).get("href","");self.parts=[]
    def handle_data(self,data):
        if not self.ignore and self.anchor is not None and sum(map(len,self.parts))<1200:
            self.parts.append(data[:1200])
    def handle_endtag(self,tag):
        if tag in ("script","style","template","noscript") and self.ignore:
            self.ignore-=1
        if self.ignore: return
        if tag=="a" and self.anchor is not None:
            title=" ".join(" ".join(self.parts).split())[:500]
            self.items.append((title,self.anchor))
            self.anchor=None;self.parts=[]

def parse_index(address,blob):
    parser=IndexParser()
    parser.feed(blob.decode("utf-8",errors="replace"))
    origin=urlsplit(address)
    result=[];seen=set()
    for title,href in parser.items:
        if len(title)<12 or UNSAFE.search(title) or len(href)>500: continue
        try:
            p=urlsplit(urljoin(address,href))
        except ValueError: continue
        if (p.scheme,p.netloc.lower())!=(origin.scheme,origin.netloc.lower()) or p.username or p.password or p.query or p.fragment:
            continue
        if not REPORT_PATH.fullmatch(p.path) or UNSAFE.search(p.path) or p.path in seen:
            continue
        seen.add(p.path)
        # Title is transient classification input only; never archived verbatim.
        result.append((p.geturl(),title,p.geturl(),""))
    return result
