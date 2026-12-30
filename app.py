"""India Cyber Watch: consent-based public threat-reporting monitor."""
from __future__ import annotations
import argparse
import asyncio
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import shutil
import sys
import threading
import time
import webbrowser
from contextlib import contextmanager
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from html import unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlsplit, parse_qs
from xml.etree import ElementTree as ET

ASSETS = Path(__file__).resolve().parent
FROZEN = bool(getattr(sys, "frozen", False))
BASE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "IndiaCyberWatch" if FROZEN else ASSETS
DATA = BASE / "data"
DB = DATA / "watch.sqlite3"
SOURCE_FILE = BASE / "sources.txt"

def initialize_workspace():
    """Keep writable configuration and local data outside a packaged executable."""
    BASE.mkdir(parents=True, exist_ok=True)
    if FROZEN and not SOURCE_FILE.exists():
        shutil.copyfile(ASSETS / "sources.txt", SOURCE_FILE)

UTC = dt.timezone.utc
MAX_BYTES = 2_000_000
MAX_ITEMS = 250
TELEGRAM_BATCH = 200
TOR_PROXY = "socks5h://127.0.0.1:9050"
CATEGORIES = {
    "Ransomware": r"\bransomware\b|\bransom\s+attack\b|\bdouble extortion\b|रैनसमवेयर",
    "Data breach": r"\bdata\s+(?:breach|leak|exposure|theft)\b|\b(?:breached|exposed|leaked)\s+(?:database|records|data)\b|डेटा\s*लीक",
    "Financial fraud": r"\b(?:fraud|phishing|smishing|vishing|scam|upi fraud|banking trojan)\b|धोखाधड़ी|फर्जीवाड़ा",
    "Malware": r"\b(?:malware|trojan|infostealer|spyware|botnet|worm|malicious app|malicious campaign)\b|मैलवेयर",
    "Cyber threat": r"\b(?:cyberattack|cyber attack|cyber threat|ddos|cyber espionage|security incident|zero-day)\b|साइबर\s*हमल",
}
INDIA = {
    "India": r"\bindia(?:n|ns)?\b|भारत|भारतीय|\bCERT[- ]?In\b|\bNCIIPC\b",
    "Delhi NCR": r"\b(?:new delhi|delhi|noida|gurugram|gurgaon)\b",
    "Assam": r"\b(?:assam|guwahati)\b",
    "Bihar": r"\b(?:bihar|patna)\b",
    "Maharashtra": r"\b(?:maharashtra|mumbai|pune)\b",
    "Karnataka": r"\b(?:karnataka|bengaluru|bangalore)\b",
    "Tamil Nadu": r"\b(?:tamil nadu|chennai|coimbatore)\b",
    "Telangana": r"\b(?:telangana|hyderabad)\b",
    "West Bengal": r"\b(?:west bengal|kolkata)\b",
    "Gujarat": r"\b(?:gujarat|ahmedabad|surat)\b",
    "Other Indian regions": r"\b(?:uttar pradesh|rajasthan|kerala|odisha|punjab|haryana|jharkhand|chhattisgarh|madhya pradesh|andhra pradesh|uttarakhand|himachal pradesh|jammu and kashmir|ladakh|meghalaya|manipur|mizoram|nagaland|tripura|sikkim|arunachal pradesh|goa)\b",
    "Indian digital services": r"\b(?:aadhaar|uidai|digilocker|irctc|npc i|npci|upi fraud|sbi bank|rbi|india post)\b",
    "Indian domain": r"\b(?:[a-z0-9-]+\.)+(?:gov\.in|nic\.in|ac\.in)\b",
}
SECTORS = {
    "Government": r"\b(?:government|ministry|municipal|public sector|gov\.in|nic\.in)\b",
    "Finance": r"\b(?:bank|banking|financial|finance|payment|fintech|upi|insurance)\b",
    "Healthcare": r"\b(?:hospital|healthcare|medical|clinic|patient)\b",
    "Education": r"\b(?:university|school|college|education)\b",
    "Critical infrastructure": r"\b(?:energy|power grid|electricity|telecom|transport|railway|airport)\b",
    "Technology": r"\b(?:software|technology|it services|telecom|cloud)\b",
}
LOCK = threading.Lock()
STATUS_LOCK = threading.Lock()
STATE = {"running": False, "last_scan": None, "added": 0, "interval": 900, "error": ""}

@dataclass(frozen=True)
class Source:
    kind: str
    label: str
    address: str
    scope: str
    @property
    def key(self):
        return hashlib.sha256((self.kind + "|" + self.address.lower()).encode()).hexdigest()[:24]

def now():
    return dt.datetime.now(UTC).isoformat(timespec="seconds")

def clean_text(s):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]*>", " ", s or ""))).strip()[:20000]

def classify(text, scope):
    matches = [k for k, v in CATEGORIES.items() if re.search(v, text, re.I)]
    regions = [k for k, v in INDIA.items() if re.search(v, text, re.I)]
    if not matches or not (regions or scope == "india"):
        return None
    sectors = [k for k, v in SECTORS.items() if re.search(v, text, re.I)] or ["Unspecified"]
    priority = "High" if "Ransomware" in matches or "Data breach" in matches else "Review"
    return matches, regions or ["India-focused source"], sectors, priority, "Keyword match" if regions else "Source scope"

def validated_address(kind, address):
    address = address.strip()
    if kind == "telegram":
        if address.startswith("https://t.me/"):
            p = urlsplit(address)
            if p.netloc.lower() != "t.me" or p.query or p.fragment:
                raise ValueError("Use a public Telegram username, not an invite URL.")
            address = p.path.strip("/")
        address = address.lstrip("@")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{4,31}", address):
            raise ValueError("Invalid public Telegram username.")
        return address.lower()
    p = urlsplit(address)
    if p.username or p.password or not p.hostname or p.fragment or p.query:
        raise ValueError("Use a plain feed URL without credentials, query, or fragment.")
    if kind == "onion-rss":
        if p.scheme not in ("http", "https") or not re.fullmatch(r"[a-z2-7]{56}\.onion", p.hostname):
            raise ValueError("Expected a v3 onion RSS/Atom endpoint.")
    elif kind == "rss":
        if p.scheme != "https" or p.hostname.endswith(".onion"):
            raise ValueError("Expected a public HTTPS RSS/Atom endpoint.")
    else:
        raise ValueError("Unknown source type.")
    if p.port not in (None, 80 if p.scheme == "http" else 443):
        raise ValueError("Nonstandard ports are not supported.")
    return address

def load_sources(path=None):
    path = path or (BASE / "sources.local.txt" if (BASE / "sources.local.txt").exists() else SOURCE_FILE)
    sources, errors, seen = [], [], set()
    for n, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        try:
            kind, label, address, scope = [s.strip() for s in raw.split("|")]
            if not label or len(label) > 80 or scope not in ("global", "india"):
                raise ValueError("Provide a label and scope global or india.")
            src = Source(kind, label, validated_address(kind, address), scope)
            if src.key not in seen:
                sources.append(src)
                seen.add(src.key)
        except ValueError as ex:
            errors.append(f"Line {n}: {ex}")
    return sources, errors

@contextmanager
def connect():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS events(
      key TEXT PRIMARY KEY, source_key TEXT, source TEXT, kind TEXT, published TEXT, seen TEXT,
      categories TEXT, regions TEXT, sectors TEXT, priority TEXT, basis TEXT, link TEXT, demo INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS health(
      source_key TEXT PRIMARY KEY, source TEXT, kind TEXT, checked TEXT, status TEXT, detail TEXT, cursor INTEGER DEFAULT 0
    );
    """)
    try:
        with c:
            yield c
    finally:
        c.close()

def public_host(host):
    if not host or host.lower() == "localhost":
        raise ValueError("Local addresses are not supported.")
    for val in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(val[4][0]).is_global:
            raise ValueError("Private or reserved addresses are not supported.")

def fetch_feed(src):
    import requests
    p = urlsplit(src.address)
    proxy = {"http": TOR_PROXY, "https": TOR_PROXY} if src.kind == "onion-rss" else {}
    if src.kind == "rss":
        public_host(p.hostname)
    with requests.Session() as session:
        session.trust_env = False
        url = src.address
        # Never follow redirects to another host, private infrastructure, or downloads.
        for attempt in range(3):
            with session.get(url, proxies=proxy, timeout=(10, 20), allow_redirects=False,
                             stream=True, headers={"User-Agent": "IndiaCyberWatch/1.0", "Accept": "application/rss+xml,application/atom+xml,application/xml,text/xml"}) as r:
                if r.is_redirect:
                    target = urljoin(url, r.headers.get("Location", ""))
                    t = urlsplit(target)
                    if (t.scheme, t.netloc) != (p.scheme, p.netloc) or t.username or t.password or t.query or t.fragment:
                        raise ValueError("Cross-origin or unsupported redirect blocked.")
                    url = target
                    continue
                r.raise_for_status()
                mime = r.headers.get("Content-Type", "").split(";")[0].lower()
                if mime not in ("application/rss+xml", "application/atom+xml", "application/xml", "text/xml", "application/rdf+xml"):
                    raise ValueError("Source did not return an RSS/Atom XML content type.")
                blob = bytearray()
                for chunk in r.iter_content(32768):
                    blob.extend(chunk)
                    if len(blob) > MAX_BYTES:
                        raise ValueError("Feed size limit exceeded.")
                if re.search(br"<!\s*(?:DOCTYPE|ENTITY)", blob, re.I):
                    raise ValueError("XML declarations with entities are not supported.")
                return parse_feed(src, bytes(blob))
        raise ValueError("Too many redirects.")

def iso_date(value):
    try:
        d = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        try:
            d = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return ""
    if d is None:
        return ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=UTC)
    return d.astimezone(UTC).isoformat(timespec="seconds")

def same_origin_link(src, value):
    try:
        target = urljoin(src.address, value)
        p, origin = urlsplit(target), urlsplit(src.address)
        if (p.scheme, p.netloc.lower()) == (origin.scheme, origin.netloc.lower()) and p.path and not p.username and not p.password:
            # Strip tracking parameters, fragments, and obvious download paths.
            if re.search(r"\b(?:download|dump|attachment)\b|\.(?:zip|rar|7z|sql|csv|exe|bin|pdf|torrent|gz)$", p.path, re.I):
                return ""
            return p._replace(query="", fragment="").geturl()[:700]
    except ValueError:
        pass
    return ""

def parse_feed(src, blob):
    root = ET.fromstring(blob)
    def tag(e):
        return e.tag.rsplit("}", 1)[-1]
    def val(el, names):
        for child in el:
            if tag(child) in names:
                return "".join(child.itertext())
        return ""
    rows = []
    for el in root.iter():
        if tag(el) not in ("entry", "item"):
            continue
        title = val(el, ("title",))
        body = val(el, ("description", "summary", "content", "encoded"))
        link = val(el, ("link",))
        for child in el:
            if tag(child) == "link" and child.get("href") and child.get("rel", "alternate") == "alternate":
                link = child.get("href")
                break
        ident = val(el, ("guid", "id")) or link or title
        published = iso_date(val(el, ("pubDate", "published", "updated", "date")))
        rows.append((ident, clean_text(title + " " + body), same_origin_link(src, link) if link else "", published))
        if len(rows) >= MAX_ITEMS:
            break
    return rows

def record(c, src, ident, content, link, published, demo=False):
    result = classify(content, src.scope)
    if not result:
        return 0
    cats, regions, sectors, priority, basis = result
    key = hashlib.sha256((src.key + "|" + str(ident)).encode()).hexdigest()
    # Raw messages, attachments, personal records, author IDs and credentials are never stored.
    cur = c.execute("""INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (key, src.key, src.label, src.kind, published or "", now(), ", ".join(cats),
         ", ".join(regions), ", ".join(sectors), priority, basis, link, int(demo)))
    return cur.rowcount

def tg_client():
    from telethon import TelegramClient
    api_id, api_hash = os.environ.get("TELEGRAM_API_ID"), os.environ.get("TELEGRAM_API_HASH")
    if not api_id or not api_hash:
        raise ValueError("Set TELEGRAM_API_ID and TELEGRAM_API_HASH locally.")
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    return TelegramClient(str(DATA / "telegram"), int(api_id), api_hash)

async def telegram_login():
    client = tg_client()
    try:
        await client.start()
        print("Telegram session saved locally. Never share the session file.")
    finally:
        await client.disconnect()

async def fetch_telegram(src, cursor):
    from telethon.tl.types import Channel
    client = tg_client()
    try:
        await client.connect()
        if not await client.is_user_authorized():
            raise ValueError("Run python app.py --telegram-login first.")
        entity = await client.get_entity(src.address)
        if not isinstance(entity, Channel) or not entity.username or entity.username.lower() != src.address:
            raise ValueError("Only explicitly configured public channels/groups are supported.")
        if getattr(entity, "restricted", False):
            raise ValueError("Restricted channel; skipped.")
        # Initial scan: latest bounded batch. Later scans: oldest unseen first, no intentional skips.
        kwargs = {"limit": TELEGRAM_BATCH}
        if cursor:
            kwargs.update(min_id=cursor, reverse=True)
        rows, newest = [], cursor
        async for msg in client.iter_messages(entity, **kwargs):
            newest = max(newest, msg.id)
            if msg.message:
                rows.append((str(msg.id), clean_text(msg.message),
                             f"https://t.me/{src.address}/{msg.id}", msg.date.astimezone(UTC).isoformat(timespec="seconds") if msg.date else ""))
        return rows, newest
    finally:
        await client.disconnect()

def scan():
    if not LOCK.acquire(blocking=False):
        return
    try:
        with STATUS_LOCK:
            STATE.update(running=True, error="", added=0)
        sources, errors = load_sources()
        with STATUS_LOCK:
            STATE["error"] = "; ".join(errors)
        total = 0
        for src in sources:
            with connect() as c:
                old = c.execute("SELECT cursor FROM health WHERE source_key=?", (src.key,)).fetchone()
                cursor = old["cursor"] if old else 0
            try:
                if src.kind == "telegram":
                    rows, cursor = asyncio.run(fetch_telegram(src, cursor))
                else:
                    rows = fetch_feed(src)
                with connect() as c:
                    count = sum(record(c, src, *row) for row in rows)
                    c.execute("INSERT OR REPLACE INTO health VALUES (?,?,?,?,?,?,?)",
                              (src.key, src.label, src.kind, now(), "OK", f"{len(rows)} entries checked; {count} new matches", cursor))
                total += count
            except Exception as e:
                # Avoid printing API credentials, raw responses, or private server details.
                detail = str(e)[:150] if type(e) is ValueError else type(e).__name__ + ": source unavailable"
                with connect() as c:
                    c.execute("INSERT OR REPLACE INTO health VALUES (?,?,?,?,?,?,?)",
                              (src.key, src.label, src.kind, now(), "Error", detail, old["cursor"] if old else 0))
        with STATUS_LOCK:
            STATE["added"] = total
    except Exception as e:
        with STATUS_LOCK:
            STATE["error"] = type(e).__name__ + ": scan could not finish"
    finally:
        with STATUS_LOCK:
            STATE.update(running=False, last_scan=now())
        LOCK.release()

def schedule(interval):
    while True:
        scan()
        time.sleep(interval)

def seed_demo():
    src = Source("demo", "Synthetic examples", "demo", "india")
    examples = [
        ("Ransomware exercise in Assam government", "1"),
        ("India bank phishing simulation", "2"),
        ("Mock data breach in a Delhi university", "3"),
        ("Example malware campaign affecting Mumbai hospital", "4"),
        ("India cyber attack drill in energy sector", "5"),
    ]
    with connect() as c:
        for content, ident in examples:
            record(c, src, ident, content, "", now(), demo=True)

def query_events(params):
    include_demo = params.get("demo", ["0"])[0] == "1"
    q = params.get("q", [""])[0].strip().lower()[:100]
    category = params.get("category", [""])[0]
    kind = params.get("kind", [""])[0]
    days = params.get("days", ["30"])[0]
    try:
        days = max(1, min(365, int(days)))
    except ValueError:
        days = 30
    since = (dt.datetime.now(UTC)-dt.timedelta(days=days)).isoformat()
    clauses, values = ["seen >= ?"], [since]
    if not include_demo:
        clauses.append("demo=0")
    if q:
        clauses.append("instr(lower(source || ' ' || categories || ' ' || regions || ' ' || sectors), ?) > 0")
        values.append(q)
    if category:
        clauses.append("instr(categories, ?) > 0")
        values.append(category)
    if kind:
        clauses.append("kind = ?")
        values.append(kind)
    with connect() as c:
        return [dict(row) for row in c.execute("SELECT * FROM events WHERE " + " AND ".join(clauses) + " ORDER BY seen DESC, published DESC LIMIT 10000", values)]

def dashboard(params):
    events = query_events(params)
    sources, errors = load_sources()
    with connect() as c:
        h = {row["source_key"]:dict(row) for row in c.execute("SELECT * FROM health")}
    health = [h.get(s.key, {"source":s.label,"kind":s.kind,"status":"Pending","checked":"","detail":"Not scanned yet"}) for s in sources]
    with STATUS_LOCK:
        state = STATE.copy()
    return {"workspace": str(BASE), "packaged": FROZEN, "events":events[:1000], "matching":len(events), "high":sum(e["priority"]=="High" for e in events),
            "category_counts":{cat:sum(cat in e["categories"].split(", ") for e in events) for cat in CATEGORIES},
            "source_counts":{kind:sum(e["kind"]==kind for e in events) for kind in ("rss","telegram","onion-rss","demo")},
            "health":health, "state":state, "config_errors":errors}

def csv_value(value):
    v = str(value or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else v

class Handler(BaseHTTPRequestHandler):
    def allowed(self):
        return self.headers.get("Host", "").partition(":")[0] in ("127.0.0.1", "localhost")
    def reply(self, code, data, mime="application/json", additional=None):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        for k,v in (additional or {}).items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if not self.allowed():
            return self.reply(403, {"error":"Local access only"})
        p = urlsplit(self.path)
        params = parse_qs(p.query)
        try:
            if p.path == "/":
                return self.reply(200, (ASSETS/"web"/"index.html").read_bytes(),"text/html; charset=utf-8")
            if p.path in ("/style.css","/dashboard.js"):
                return self.reply(200, (ASSETS/"web"/p.path[1:]).read_bytes(),
                                  "text/css" if p.path.endswith(".css") else "text/javascript")
            if p.path == "/api/dashboard":
                return self.reply(200, dashboard(params))
            if p.path == "/export.csv":
                out = io.StringIO()
                writer = csv.writer(out)
                fields = ("source","kind","published","seen","categories","regions","sectors","priority","basis","link","demo")
                writer.writerow(fields)
                for row in query_events(params):
                    writer.writerow([csv_value(row[k]) for k in fields])
                # Onion and Telegram links are report references only.
                return self.reply(200, out.getvalue().encode("utf-8-sig"),"text/csv; charset=utf-8",
                                  {"Content-Disposition":'attachment; filename="india-threat-matches.csv"'})
        except Exception:
            return self.reply(500, {"error":"Local dashboard error. Check sources.txt and local database."})
        return self.reply(404, {"error":"Not found"})
    def do_POST(self):
        origin = self.headers.get("Origin", "")
        if not self.allowed() or origin != "http://" + self.headers.get("Host", "") or self.headers.get("X-Watch-Action") != "scan":
            return self.reply(403, {"error":"Local dashboard only"})
        if self.path == "/api/open-sources":
            try:
                local_file = BASE / "sources.local.txt"
                if not local_file.exists():
                    shutil.copyfile(SOURCE_FILE, local_file)
                if sys.platform == "win32":
                    os.startfile(str(local_file))
                else:
                    return self.reply(400, {"error":"Open sources.local.txt in your text editor."})
                return self.reply(200, {"status":"Source configuration opened"})
            except OSError:
                return self.reply(500, {"error":"Unable to open source configuration; edit sources.local.txt manually."})
        if self.path != "/api/scan":
            return self.reply(404, {"error":"Not found"})
        threading.Thread(target=scan, daemon=True).start()
        return self.reply(202, {"status":"Scan requested"})
    def log_message(self, *_):
        pass

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--interval", type=int, default=900, help="Scan interval seconds; minimum 60")
    p.add_argument("--demo", action="store_true", help="Seed labeled synthetic examples")
    p.add_argument("--offline", action="store_true", help="Disable scheduled network collection")
    p.add_argument("--automatic", action="store_true", help="Automatically scan on startup, including in the Windows executable")
    p.add_argument("--once", action="store_true", help="Scan once and exit")
    p.add_argument("--telegram-login", action="store_true", help="Authorize Telegram locally")
    args = p.parse_args()
    initialize_workspace()
    if args.telegram_login:
        asyncio.run(telegram_login()); return
    with connect():
        pass
    if args.demo:
        seed_demo()
    if args.once:
        scan()
        print(json.dumps(STATE, indent=2)); return
    automatic = not args.offline and (not FROZEN or args.automatic)
    STATE["interval"] = max(60, args.interval) if automatic else 0
    if automatic:
        threading.Thread(target=schedule, args=(STATE["interval"],), daemon=True).start()
    url = f"http://127.0.0.1:{args.port}/"
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"India Cyber Watch: {url}\nConfiguration directory: {BASE}\nClick Run in the dashboard to scan.")
    if os.environ.get("WATCH_NO_BROWSER") != "1":
        threading.Timer(1, lambda:webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()

if __name__ == "__main__":
    main()
