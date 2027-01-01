"""India Cyber Watch: consent-based public threat-reporting monitor."""
from __future__ import annotations
import argparse
import asyncio
import base64
import binascii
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
import subprocess
import threading
import time
import webbrowser
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from collections import defaultdict
import unicodedata
from email.utils import parsedate_to_datetime
from html import unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlsplit, parse_qs, parse_qsl
from xml.etree import ElementTree as ET
import banking_intel as bi
import exam_intel as ei
import startup_lock
import india_geo as geo
import report_index
import operator_identity
import queue

ASSETS = Path(__file__).resolve().parent
FROZEN = bool(getattr(sys, "frozen", False))
BASE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "IndiaCyberWatch" if FROZEN else ASSETS
DATA = BASE / "data"
DB = DATA / "watch.sqlite3"
SOURCE_FILE = BASE / "sources.txt"

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

TG_STOP = threading.Event()
TG_LOCK = threading.Lock()
TG_THREAD = None
TG_LOGIN = None
TG_STATE = {"active": False, "status": "Stopped", "channels": 0, "received": 0, "added": 0, "search_status": "Ready for a public-post search", "search_busy": False, "search_added": 0, "watch_public": False, "discovered": 0}
TG_SEARCH = queue.Queue(maxsize=1)
FEED_STOP = threading.Event()
FEED_THREAD = None
OFFLINE = False
OPERATOR = "Local operator"
REPORT_INDEX_KINDS = {"onion-report","web-report"}

def initialize_workspace():
    """Keep writable configuration and local data outside a packaged executable."""
    BASE.mkdir(parents=True, exist_ok=True)
    if FROZEN and not SOURCE_FILE.exists():
        shutil.copyfile(ASSETS / "sources.txt", SOURCE_FILE)
    elif FROZEN and not (BASE / "sources.local.txt").exists():
        # Only migrate the exact stock v1.5 configuration; never replace customized lists.
        try:
            if digest(SOURCE_FILE.read_text(encoding="utf-8-sig")) == "0cfc00c42e31913b029b8a6f14341e2a39b96f08e4c0bedb6280538f05f17528":
                tmp=SOURCE_FILE.with_suffix(".upgrade.tmp")
                shutil.copyfile(ASSETS / "sources.txt", tmp)
                os.replace(tmp, SOURCE_FILE)
        except OSError:
            pass

UTC = dt.timezone.utc
MAX_BYTES = 2_000_000
MAX_ITEMS = 250
TELEGRAM_BATCH = 200
TOR_MODES = ("auto", "9150", "9050")
ONION_KINDS = {"onion-rss", "onion-report"}
PRO_API = "https://api-pro.ransomware.live/victims/"
PRO_REPORTS = "https://www.ransomware.live/"
SOC_REPORTS = "https://ransomware.socradar.io/"
SECRET_KEYS = {"RANSOMWARE_LIVE_API_KEY", "SOCRADAR_API_KEY", "TELEGRAM_API_HASH"}
PUBLIC_DEFAULTS = {
    "RANSOMWARE_ENABLED": "0",
    "SOCRADAR_ENABLED": "0",
    "SOCRADAR_AUTOMATIC": "0",
    "SOCRADAR_API_URL": "",
    "SOCRADAR_COMPANY_ID": "",
    "SOCRADAR_AUTH_MODE": "bearer",
    "TELEGRAM_API_ID": "",
    "TOR_PROXY_PORT": "auto",
}
CONFIG_KEYS = set(PUBLIC_DEFAULTS) | SECRET_KEYS
CONFIG_LOCK = threading.RLock()
API_SOURCE_KINDS = {"ransomware-live", "socradar"}
CATEGORIES = {
    ei.CATEGORY: r"(?!)",
    "Ransomware": r"\bransomware\b|\bransom\s+attack\b|\bdouble extortion\b|रैनसमवेयर",
    "Data breach": r"\bdata\s+(?:breach|leak|exposure|theft)\b|\b(?:breached|exposed|leaked)\s+(?:database|records|data)\b|\b(?:customer\s+)?(?:records|data|database)\s+(?:(?:were|was|are)\s+)?(?:breached|exposed|leaked|stolen)\b|डेटा\s*लीक",
    "Financial fraud": r"\b(?:fraud|phishing|smishing|vishing|scam|upi fraud|banking trojan)\b|धोखाधड़ी|फर्जीवाड़ा",
    "Malware": r"\b(?:malware|trojan|infostealer|spyware|botnet|worm|malicious app|malicious campaign)\b|मैलवेयर",
    "Cyber threat": r"\b(?:cyber[\s-]*(?:attack[s]?|incident[s]?|threat[s]?|breach|heist)|cybersecurity\s+(?:incident[s]?|breach|attack[s]?|alert[s]?)|cyber\s+security\s+(?:incident[s]?|breach|attack[s]?)|ddos|cyber espionage|security incident|zero-day|unauthori[sz]ed access|compromised\s+(?:systems?|infrastructure)|ai[\s-]*driven\s+attacks?|threat actors?\s+exploiting|abuse\s+of\s+business\s+payment\s+workflows)\b|साइबर\s*हमल",
}
INDIA = {
    "Indian digital services": r"\b(?:aadhaar|uidai|digilocker|irctc|npci|upi fraud|sbi bank|rbi|india post|nciipc)\b",
    "Indian domain": r"\b(?:[a-z0-9-]+\.)+(?:gov\.in|nic\.in|ac\.in)\b",
}
def india_regions(text):
    return geo.regions(text)+[k for k,v in INDIA.items() if re.search(v,text,re.I)]

SECTORS = {
    "Government": r"\b(?:government|ministry|municipal|public sector|gov\.in|nic\.in)\b",
    "Finance": r"\b(?:banks?|banking|financial|finance|payments?|fintech|upi|insurance|bfsi|nbfcs?|lender[s]?)\b",
    "Healthcare": r"\b(?:hospital|healthcare|medical|clinic|patient)\b",
    "Education": r"\b(?:university|school|college|education)\b",
    "Critical infrastructure": r"\b(?:energy|power grid|electricity|telecom|transport|railway|airport)\b",
    "Technology": r"\b(?:software|technology|it services|telecom|cloud)\b",
    "Manufacturing": r"\b(?:manufacturing|industrial|factory|automotive)\b",
    "Retail": r"\b(?:retail|wholesale|e-commerce|commerce|consumer goods)\b",
    "Construction": r"\b(?:construction|real estate|engineering)\b",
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

def load_rules():
    path = BASE / "keywords.local.json"
    if not path.exists():
        return {"regions": [], "threats": {}, "organizations": []}
    try:
        return validate_rules(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return {"regions": [], "threats": {}, "organizations": []}

def validate_rules(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid keyword configuration.")
    def phrases(vals, limit=100):
        if not isinstance(vals, list) or len(vals)>limit:
            raise ValueError("Too many keywords.")
        result = []
        for v in vals:
            if not isinstance(v,str) or not 2<=len(v.strip())<=100 or any(ord(ch)<32 for ch in v):
                raise ValueError("Use literal phrases of 2–100 characters.")
            if v.strip() not in result:
                result.append(v.strip())
        return result
    threats = data.get("threats", {})
    if not isinstance(threats,dict) or set(threats)-set(CATEGORIES):
        raise ValueError("Choose an existing threat category.")
    orgs = data.get("organizations", [])
    if not isinstance(orgs,list) or len(orgs)>100:
        raise ValueError("Too many watched organizations.")
    result = []
    used = set()
    for org in orgs:
        aliases = phrases(org, 10)
        if not aliases or any(len(a)<4 for a in aliases):
            raise ValueError("Enter specific organization names or aliases (4+ characters).")
        normalized = {normalize_org(a) for a in aliases}
        if used & normalized:
            raise ValueError("Organization aliases must not overlap.")
        used |= normalized
        result.append(aliases)
    return {"regions":phrases(data.get("regions", [])), "threats":{k:phrases(v) for k,v in threats.items()}, "organizations":result}

def literal_match(text, phrase):
    return bool(re.search(r"(?<!\w)"+re.escape(phrase)+r"(?!\w)", text, re.I))

def normalize_org(value):
    return " ".join(re.findall(r"\w+",unicodedata.normalize("NFKC",value).casefold()))

def org_token(name, rules):
    norm = normalize_org(name)
    if len(norm)<4:
        return ""
    for aliases in rules["organizations"]:
        if norm in {normalize_org(a) for a in aliases}:
            norm=normalize_org(aliases[0])
            break
    return digest("org:"+norm)

def watched_tokens(text,rules):
    return {org_token(aliases[0],rules) for aliases in rules["organizations"] if any(literal_match(text,a) for a in aliases)}

def marketplace_reporting_source(src):
    # Trust the known publisher endpoint, not arbitrary source labels or onion URLs.
    return (src.kind == "socradar"
            or (src.kind == "cert-in" and src.address == bi.CERT_INDEX)
            or (src.kind == "rss" and urlsplit(src.address).hostname in bi.HEADLINE_HOSTS))


def classify(text, scope, rules=None, *, include_marketplace=False):
    rules = load_rules() if rules is None else rules
    signals = bi.threat_signals(text, include_marketplace=include_marketplace)
    extra_categories = bi.signal_categories(signals)
    matches = [k for k, v in CATEGORIES.items() if k in extra_categories or re.search(v, text, re.I) or any(literal_match(text,p) for p in rules["threats"].get(k,[]))]
    banks = bi.mentioned_banks(text)
    regions = india_regions(text)
    exam = ei.match(text, scope, bool(regions))
    if exam and ei.CATEGORY not in matches:
        matches.append(ei.CATEGORY)
    if exam and not regions:
        regions.append("Indian examination")
    if banks and not regions:
        regions.append("India banking institution")
    if any(literal_match(text,p) for p in rules["regions"]):
        regions.append("Custom India keyword")
    if not matches or not (regions or scope == "india"):
        return None
    sectors = [k for k, v in SECTORS.items() if (k == "Finance" and banks) or re.search(v, text, re.I)] or ["Unspecified"]
    if exam and "Education" not in sectors:
        sectors = [x for x in sectors if x != "Unspecified"] + ["Education"]
    priority = "High" if (exam and exam["priority"] == "High") or "Ransomware" in matches or "Data breach" in matches or any(x in signals for x in ("Financial theft","Unauthorised transactions")) else "Review"
    return matches, regions or ["India-focused source"], sectors, priority, "Keyword match" if regions else "Source scope"

def validated_address(kind, address):
    address = address.strip()
    if not address or len(address)>700 or any(ord(ch)<33 or ord(ch)>126 for ch in address) or any(ch in address for ch in ("\x60","|","<",">","\\","\"")):
        raise ValueError("Use a plain, bounded source address.")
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
    if kind == "cert-in":
        if address != bi.CERT_INDEX:
            raise ValueError("Use the fixed official CERT-In advisory index URL.")
        return address
    p = urlsplit(address)
    if p.username or p.password or not p.hostname or p.fragment or p.query:
        raise ValueError("Use a plain feed URL without credentials, query, or fragment.")
    if kind in ("onion-rss","onion-report"):
        if p.scheme not in ("http", "https") or not re.fullmatch(r"[a-z2-7]{56}\.onion", p.hostname):
            raise ValueError("Expected a valid v3 onion reporting address.")
    elif kind in ("rss","web-report"):
        if p.scheme != "https" or p.hostname.endswith(".onion"):
            raise ValueError("Expected a public HTTPS RSS/Atom endpoint.")
    else:
        raise ValueError("Unknown source type.")
    if p.port not in (None, 80 if p.scheme == "http" else 443):
        raise ValueError("Nonstandard ports are not supported.")
    if kind in REPORT_INDEX_KINDS and (not re.fullmatch(r"/[A-Za-z0-9_./-]*",p.path or "/") or re.search(r"(?i)(?:download|dump|attachment|\.(?:zip|rar|7z|sql|csv|exe|bin|pdf|torrent|gz)$)",p.path) or any(part in (".","..") for part in p.path.split("/"))):
        raise ValueError("Use a public text reporting index, not a file or download address.")
    return address

def parse_source_line(raw):
    """Parse the existing explicit, locally reviewed configuration format."""
    fields=[v.strip() for v in raw.split("|")]
    if len(fields)!=4:
        raise ValueError("Use kind | label | address | india/global, or paste a reviewed onion index URL in the dashboard.")
    kind,label,address,scope=fields
    if not label or len(label)>80:
        raise ValueError("Provide a source label of 1–80 characters.")
    if scope not in ("global","india"):
        raise ValueError("Scope must be india or global.")
    if kind in REPORT_INDEX_KINDS and scope!="global":
        raise ValueError("Public reporting indexes require global scope for India relevance matching.")
    return Source(kind,label,validated_address(kind,address),scope)

def plain_onion_source(raw):
    """Recognize a direct URL to a reviewed reporting index, not arbitrary sites.

    This is an input shortcut only: no network access or source discovery.
    Require an explicit index path so a generic onion homepage cannot be enabled
    by accidentally pasting its address. Do not infer that a site is authorized.
    """
    address=validated_address("onion-report",raw.strip())
    p=urlsplit(address)
    # Verify the Tor v3 hostname checksum and version, not just its alphabet.
    decoded=base64.b32decode(p.hostname[:-6].upper())
    if len(decoded)!=35 or decoded[-1]!=3 or decoded[32:34]!=hashlib.sha3_256(b".onion checksum"+decoded[:32]+decoded[-1:]).digest()[:2]:
        raise ValueError("Invalid v3 onion address checksum; check the copied URL.")
    # Only allow direct paths identifying ordinary reporting indexes.
    if not re.fullmatch(r"/(?:news|reports?|advisories|advisory|articles?|bulletins?|alerts?)(?:/index\.html?)?/?",p.path,re.I):
        raise ValueError("Paste the direct authorized public reporting index URL (not a generic onion homepage, marketplace, or download).")
    return Source("onion-report","Reviewed onion index "+p.hostname[:12],address,"global")

def looks_like_plain_url(raw):
    return "|" not in raw and raw.strip().lower().startswith(("http://","https://"))

def source_config_identity(src):
    """Keep stored event keys unchanged; recognize equivalent source URLs on save."""
    if src.kind in REPORT_INDEX_KINDS:
        p=urlsplit(src.address)
        return (src.kind,p.scheme,p.hostname,p.port or (80 if p.scheme=="http" else 443),p.path.rstrip("/").lower() or "/")
    return src.key

def load_sources(path=None):
    path = path or (BASE / "sources.local.txt" if (BASE / "sources.local.txt").exists() else SOURCE_FILE)
    sources, errors, seen = [], [], set()
    for n, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        try:
            src = parse_source_line(raw)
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
    CREATE TABLE IF NOT EXISTS fingerprints(
      source_key TEXT NOT NULL, item_key TEXT NOT NULL, fingerprint TEXT NOT NULL, checked TEXT NOT NULL,
      PRIMARY KEY(source_key,item_key)
    );
    CREATE TABLE IF NOT EXISTS feed_cache(
      source_key TEXT PRIMARY KEY, etag TEXT, modified TEXT, revision TEXT
    );
    CREATE TABLE IF NOT EXISTS correlation(
      event_key TEXT PRIMARY KEY, org_token TEXT NOT NULL, incident_date TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS attribution(
      event_key TEXT PRIMARY KEY, victim TEXT NOT NULL, actor TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS provider_refs(
      event_key TEXT PRIMARY KEY, victim_url TEXT NOT NULL, group_url TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS report_meta(
      event_key TEXT PRIMARY KEY, headline TEXT NOT NULL, institutions TEXT NOT NULL,
      signals TEXT NOT NULL, evidence_type TEXT NOT NULL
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

def env_values():
    """Read only supported dotenv keys; never evaluate/expand the file."""
    path = BASE / ".env"
    values = {}
    if path.exists():
        if path.stat().st_size > 32000:
            raise ValueError("Local .env exceeds the settings size limit.")
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, raw = line.split("=", 1)
            key, raw = key.strip(), raw.strip()
            if key not in CONFIG_KEYS:
                continue
            if raw.startswith('"'):
                try:
                    raw = json.loads(raw)
                except ValueError:
                    raise ValueError("Invalid quoted setting in local .env.") from None
            if isinstance(raw, str):
                values[key] = raw
    return values

def get_settings():
    with CONFIG_LOCK:
        values = dict(PUBLIC_DEFAULTS)
        values.update(env_values())
        for key in CONFIG_KEYS:
            if key in os.environ:
                values[key] = os.environ[key]
        return values

def enabled(v, key):
    return str(v.get(key, "")).lower() in {"1", "true", "yes", "on"}

def validate_soc_url(value, company_id=""):
    """Send keys only to an official SOCRadar API host and read-only metadata routes."""
    if not value:
        raise ValueError("Enter the GET endpoint from your SOCRadar API Reference.")
    if "{company_id}" in value:
        if not re.fullmatch(r"[0-9]{1,18}", company_id):
            raise ValueError("Enter a numeric SOCRadar Company ID for this endpoint.")
        value = value.replace("{company_id}", company_id)
    try:
        p = urlsplit(value)
        if p.scheme != "https" or p.hostname not in {"api.socradar.io", "api.socradar.com", "platform.socradar.com"} or p.username or p.password or p.port not in (None, 443) or p.fragment:
            raise ValueError("Use an official SOCRadar HTTPS API URL.")
        path = p.path.lower()
        if not re.fullmatch(r"/[a-z0-9_/-]+", path) or "//" in path:
            raise ValueError("Unsupported SOCRadar API path.")
        if not re.search(r"(?:ransomware[-_/](?:intelligence|news|victims)|(?:^|/)(?:incidents|alerts)(?:/|$))", path):
            raise ValueError("Use a ransomware intelligence, incident, or alert metadata endpoint.")
        if re.search(r"(?:credentials|password|combolist|stealer|blackmarket|pii|downloads?|attachments?)", path):
            raise ValueError("Raw sensitive-data or attachment endpoints are not supported.")
        allowed = {"country", "country_code", "limit", "page", "page_size", "offset", "start_date", "end_date", "year", "month", "company_id", "severity", "status"}
        for key, value in parse_qsl(p.query, keep_blank_values=True):
            if key not in allowed or len(value) > 100 or not re.fullmatch(r"[A-Za-z0-9_ .:+-]*", value):
                raise ValueError("Use supported non-secret filter parameters only, never include API keys in the URL.")
            if key in {"limit", "page_size"} and (not value.isdigit() or not 1 <= int(value) <= 100):
                raise ValueError("SOCRadar page size must be between 1 and 100.")
        return p.geturl()
    except ValueError:
        raise

def validate_config(key, raw):
    if key not in CONFIG_KEYS or not isinstance(raw, str):
        raise ValueError("Unsupported setting.")
    raw = raw.strip()
    if len(raw) > 2048 or any(ord(c) < 32 for c in raw):
        raise ValueError("Invalid setting value.")
    if key.endswith("_ENABLED") or key == "SOCRADAR_AUTOMATIC":
        if raw not in ("0", "1"):
            raise ValueError("Invalid toggle value.")
    if key in {"SOCRADAR_COMPANY_ID", "TELEGRAM_API_ID"} and raw and not re.fullmatch(r"[0-9]{1,18}", raw):
        raise ValueError("Company ID and Telegram API ID must be numeric.")
    if key == "TOR_PROXY_PORT" and raw not in TOR_MODES:
        raise ValueError("Choose Auto, 9150, or 9050 for the local Tor proxy.")
    if key == "SOCRADAR_AUTH_MODE" and raw not in ("bearer", "x-api-key", "api-key"):
        raise ValueError("Unsupported SOCRadar authentication mode.")
    return raw

def save_settings(payload):
    """Atomically save explicitly changed settings without echoing secrets."""
    if not isinstance(payload, dict) or not isinstance(payload.get("values", {}), dict) or not isinstance(payload.get("clear", []), list):
        raise ValueError("Invalid settings payload.")
    with CONFIG_LOCK:
        values = env_values()
        for key, val in payload.get("values", {}).items():
            val = validate_config(key, val)
            if key not in SECRET_KEYS or val:
                values[key] = val
        for key in payload.get("clear", []):
            if key not in SECRET_KEYS:
                raise ValueError("Unsupported clear action.")
            values.pop(key, None)
        # Validate the URL separately, including a possible company-ID placeholder.
        if values.get("SOCRADAR_API_URL"):
            validate_soc_url(values["SOCRADAR_API_URL"], values.get("SOCRADAR_COMPANY_ID", os.environ.get("SOCRADAR_COMPANY_ID", "")))
        BASE.mkdir(parents=True, exist_ok=True)
        path = BASE / ".env"
        # Create a private temporary file; never put settings into git or SQLite.
        import tempfile
        fd, tmp = tempfile.mkstemp(prefix=".env.", dir=BASE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write("# Local credentials. Do not share or commit this file.\n")
                for key in sorted(values):
                    file.write(key + "=" + json.dumps(values[key], ensure_ascii=True) + "\n")
            os.replace(tmp, path)
            if os.name != "nt":
                os.chmod(path, 0o600)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return public_settings()

def public_settings():
    v = get_settings()
    # Secrets never appear in the settings response or dashboard data.
    public = {k: v.get(k, default) for k, default in PUBLIC_DEFAULTS.items()}
    if public["TOR_PROXY_PORT"] not in TOR_MODES:
        public["TOR_PROXY_PORT"] = "auto"
    if public["SOCRADAR_API_URL"]:
        try:
            validate_soc_url(public["SOCRADAR_API_URL"], public["SOCRADAR_COMPANY_ID"])
        except ValueError:
            public["SOCRADAR_API_URL"] = ""
    return {"values": public,
            "configured": {k: bool(v.get(k)) for k in SECRET_KEYS},
            "environment_overrides": sorted(k for k in CONFIG_KEYS if k in os.environ),
            "config_path": str(BASE / ".env"),
            "telegram_session": (DATA / "telegram.session").is_file()}

def api_sources(settings):
    sources = []
    if enabled(settings, "RANSOMWARE_ENABLED"):
        sources.append(Source("ransomware-live", "Ransomware.live", PRO_REPORTS, "global"))
    if enabled(settings, "SOCRADAR_ENABLED"):
        sources.append(Source("socradar", "SOCRadar", SOC_REPORTS, "global"))
    return sources

def http_json(url, headers, params=None):
    """Bounded, verified HTTPS request. No redirects, automatic retries or raw logs."""
    import requests
    with requests.Session() as session:
        session.trust_env = False
        with session.get(url, headers={"Accept": "application/json", "User-Agent": "IndiaCyberWatch/1.1", **headers},
                         params=params, timeout=(8, 25), stream=True, allow_redirects=False) as res:
            if res.status_code in (401, 403):
                raise ValueError("API key rejected or missing endpoint permission.")
            if res.status_code == 404:
                raise ValueError("API endpoint not found; check the provider's API Reference.")
            if res.status_code == 429:
                raise ValueError("API rate limit reached; try again later.")
            if res.is_redirect:
                raise ValueError("API redirect blocked to protect credentials.")
            if not 200 <= res.status_code < 300:
                raise ValueError("Provider API returned HTTP " + str(res.status_code) + ".")
            blob = bytearray()
            for chunk in res.iter_content(32768):
                blob.extend(chunk)
                if len(blob) > MAX_BYTES:
                    raise ValueError("API response exceeded the size limit. Use a smaller page.")
            try:
                return json.loads(blob)
            except (ValueError, UnicodeError):
                raise ValueError("API response was not valid JSON.") from None

def json_rows(payload, names):
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if not isinstance(payload, dict) or payload.get("is_success") is False or payload.get("success") is False:
        raise ValueError("Provider did not return a successful report list.")
    for name in names:
        child = payload.get(name)
        if isinstance(child, list):
            return [r for r in child if isinstance(r, dict)]
        if isinstance(child, dict):
            try:
                return json_rows(child, names)
            except ValueError:
                continue
    raise ValueError("Unexpected report response; check your API endpoint and access.")

def primitive(row, *names):
    for name in names:
        val = row.get(name)
        if isinstance(val, (str, int, float)) and val:
            return str(val)[:500]
    return ""

def india_marker(row):
    # Explicit country metadata or recognized India keywords only.
    vals = []
    for k in ("country", "country_code", "countryCode", "victim_country", "target_country", "location", "countries"):
        v = row.get(k)
        if isinstance(v, list):
            vals.extend(str(x).strip().lower() for x in v if isinstance(x, (str, int)))
        elif isinstance(v, dict):
            vals.extend(str(v.get(x, "")).strip().lower() for x in ("code", "name", "country_code"))
        elif isinstance(v, str):
            vals.append(v.strip().lower())
    if any(v in {"in", "ind", "india", "bharat", "भारत"} for v in vals):
        return "India"
    return ""

def event_id(row, *fallback):
    ident = primitive(row, "id", "victim_id", "alarm_id", "incident_id", "uuid")
    if not ident:
        ident = "|".join(fallback) if any(fallback) else ""
    return hashlib.sha256(ident.encode("utf-8")).hexdigest() if ident else ""

def report_date(row):
    return iso_date(primitive(row, "discovered", "published", "published_at", "first_seen", "created_at", "date", "attackdate", "attack_date"))

# Public defensive research references only. Never read actor URLs from provider data.
ACTOR_RESEARCH = {
    "akira": ("groups/G1024/", "MITRE group profile"),
    "play": ("groups/G1040/", "MITRE group profile"),
    "playcrypt": ("software/S1162/", "MITRE malware profile"),
    "blackbasta": ("software/S1070/", "MITRE malware profile"),
    "lockbit": ("software/S1202/", "MITRE related malware profile"),
    "lockbit3": ("software/S1202/", "MITRE malware profile"),
    "lockbit30": ("software/S1202/", "MITRE malware profile"),
    "lockbit2": ("software/S1199/", "MITRE malware profile"),
    "lockbit20": ("software/S1199/", "MITRE malware profile"),
    "blackcat": ("software/S1068/", "MITRE malware profile"),
    "alphv": ("software/S1068/", "MITRE malware profile"),
    "noberus": ("software/S1068/", "MITRE malware profile"),
    "clop": ("software/S0611/", "MITRE malware profile"),
    "cl0p": ("software/S0611/", "MITRE malware profile"),
}

def safe_name(value):
    # Accept bounded display labels only, not account/contact details, URLs, payloads or claims.
    if not isinstance(value,str) or len(value)>160 or any(ord(c)<32 for c in value):
        return ""
    value = value.strip()
    if not value or any(x in value.casefold() for x in ("http:", "https:", ".onion", "@", "www.", "://")):
        return ""
    if not all(c.isalnum() or c in " .,&'’()-_+!·" for c in value) or re.search(r"\d[\d ()-]{8,}\d",value):
        return ""
    return value if any(c.isalpha() for c in value) else ""

def structured_name(row, *fields):
    for field in fields:
        val=row.get(field)
        if isinstance(val,dict):
            val=val.get("name") or val.get("label")
        name=safe_name(val)
        if name:
            return name
    return ""

def research_reference(actor):
    key="".join(c for c in actor.casefold() if c.isalnum())
    if not key:
        return "", ""
    path,label=ACTOR_RESEARCH.get(key,("groups/","MITRE group directory"))
    return "https://attack.mitre.org/"+path,label

def provider_reference(value, kind, field):
    """Accept only HTTPS provider-hosted report/profile paths, never leak-site links."""
    if not isinstance(value,str) or len(value)>1000 or any(ord(c)<33 or ord(c)>126 for c in value):
        return ""
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9_=/.-]+",value):
        return ""
    try:
        url=urlsplit(value)
    except ValueError:
        return ""
    if url.netloc != url.hostname or url.query or url.fragment or any(part in (".","..") for part in url.path.split("/")):
        return ""
    if kind=="ransomware-live" and url.hostname in ("www.ransomware.live","ransomware.live"):
        pattern=r"/id/[A-Za-z0-9_-]{4,768}={0,2}/?" if field=="victim" else r"/groups?/[A-Za-z0-9_-]{1,100}/?"
    elif kind=="socradar" and url.hostname in ("platform.socradar.com","ransomware.socradar.io"):
        pattern=r"/(?:incidents|alerts|reports)/[A-Za-z0-9_-]{1,160}/?" if field=="victim" else r"/(?:groups|threat-actors)/[A-Za-z0-9_-]{1,100}/?"
    else:
        return ""
    return value if re.fullmatch(pattern,url.path) else ""

def ransomware_victim_reference(item,victim,actor):
    # The public reporting permalink uses the API record's base64 victim@group ID.
    # Verify its decoded identity before building the reference; arbitrary IDs are not links.
    ident=item.get("id")
    if not victim or not actor or not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9_-]{4,768}={0,2}",ident):
        return ""
    try:
        decoded=base64.b64decode(ident+"="*((-len(ident))%4),altchars=b"-_",validate=True).decode("utf-8")
    except (ValueError,binascii.Error,UnicodeDecodeError):
        return ""
    if decoded.casefold()!=(victim+"@"+actor).casefold():
        return ""
    return provider_reference(PRO_REPORTS+"id/"+ident,"ransomware-live","victim")

def provider_attribution(item,kind,victim,actor):
    def first(field,keys):
        for key in keys:
            result=provider_reference(item.get(key),kind,field)
            if result:
                return result
        return ""
    victim_url=first("victim",("victim_report_url","provider_report_url","report_url","reference_url","source_url")) if victim else ""
    if kind=="ransomware-live" and not victim_url:
        victim_url=ransomware_victim_reference(item,victim,actor)
    group_url=first("group",("group_profile_url","group_report_url","provider_group_url","group_url")) if actor else ""
    # Public group profiles use /group/<provider group identifier>. Use only the
    # provider's own exact slug-like group field, not guessed aliases or name rewrites.
    raw_group=item.get("group")
    if kind=="ransomware-live" and not group_url and isinstance(raw_group,str) and raw_group==actor and re.fullmatch(r"[A-Za-z0-9_-]{1,100}",raw_group):
        group_url=provider_reference(PRO_REPORTS+"group/"+raw_group.lower(),kind,"group")
    return {"victim":victim,"actor":actor,"victim_url":victim_url,"group_url":group_url}

def ransomware_rows(payload):
    rows = []
    for item in json_rows(payload, ("victims", "data", "results"))[:1000]:
        if not india_marker(item):
            continue
        date = report_date(item)
        name = structured_name(item, "victim", "victim_name", "organization", "organization_name", "company_name", "name")
        actor = structured_name(item, "group", "group_name", "threat_actor", "actor", "ransomware_group")
        ident = event_id(item, name, actor, date)
        if not ident:
            continue
        # Do not ingest the post_url, screenshot, infostealer, extortion details or raw files.
        sector = primitive(item, "activity", "sector", "industry", "victim_sector")
        content = "India ransomware " + sector + " " + " ".join(primitive(item,k) for k in ("state","province","city","location"))
        rows.append((ident, content, PRO_REPORTS, date, org_token(name,load_rules()), provider_attribution(item,"ransomware-live",name,actor)))
    return rows

def fetch_ransomware(settings):
    key = settings.get("RANSOMWARE_LIVE_API_KEY")
    if not key:
        raise ValueError("Enter a Ransomware.live API PRO key in Settings.")
    end = dt.datetime.now(UTC).date()
    start = end - dt.timedelta(days=29)
    month = start.replace(day=1)
    all_rows = {}
    while month <= end:
        payload = http_json(PRO_API, {"X-API-KEY": key}, {"country":"IN","year":str(month.year),"month":f"{month.month:02d}"})
        for row in ransomware_rows(payload):
            if not row[3] or row[3][:10] >= start.isoformat():
                all_rows[row[0]] = row
        month = (month.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    return list(all_rows.values())

def socradar_rows(payload, url):
    rows = []
    is_ransom = "ransomware" in urlsplit(url).path.lower()
    for item in json_rows(payload, ("data","incidents","alerts","victims","results","items"))[:1000]:
        marker = india_marker(item)
        # Only use bounded metadata fields transiently for classification.
        words = " ".join(primitive(item, k) for k in ("title","name","category","type","incident_main_type","incident_sub_type","description","summary","sector","industry","activity","victim_sector","country","country_name"))
        content = clean_text(" ".join((marker, "ransomware" if is_ransom else "", words)))
        if not classify(content, "global", include_marketplace=True):
            continue
        date = report_date(item)
        ident = event_id(item, primitive(item,"title","name","victim"), primitive(item,"group","threat_actor"), date)
        if not ident:
            continue
        # Keep only allowlisted provider-hosted references; never follow incident-data links.
        victim=structured_name(item,"victim","victim_name","organization","organization_name","company_name","target_organization")
        actor=structured_name(item,"group","group_name","threat_actor","actor","ransomware_group")
        rows.append((ident, content, SOC_REPORTS if is_ransom else "https://platform.socradar.com/", date, org_token(victim,load_rules()),provider_attribution(item,"socradar",victim,actor)))
    return rows

def fetch_socradar(settings):
    key = settings.get("SOCRADAR_API_KEY")
    if not key:
        raise ValueError("Enter a scoped SOCRadar API key in Settings.")
    url = validate_soc_url(settings.get("SOCRADAR_API_URL",""), settings.get("SOCRADAR_COMPANY_ID",""))
    mode = settings.get("SOCRADAR_AUTH_MODE", "bearer")
    if mode not in ("bearer", "x-api-key", "api-key"):
        raise ValueError("Choose a supported SOCRadar authentication method.")
    headers = {"Authorization":"Bearer " + key} if mode == "bearer" else {("X-API-KEY" if mode == "x-api-key" else "API-Key"):key}
    return socradar_rows(http_json(url, headers), url)

def public_host(host):
    if not host or host.lower() == "localhost":
        raise ValueError("Local addresses are not supported.")
    for val in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(val[4][0]).is_global:
            raise ValueError("Private or reserved addresses are not supported.")

def rules_revision(src, rules):
    return digest(json.dumps([bi.ENGINE_REVISION,ei.REVISION,geo.REVISION,src.scope,src.label,rules, dt.datetime.now(UTC).year if src.kind=="cert-in" else None],ensure_ascii=False,sort_keys=True))

class TorProxyError(ValueError):
    """A safe, local proxy configuration diagnostic."""


def probe_tor_socks(port):
    """Check a fixed loopback SOCKS5 handshake only; never request an external URL."""
    if port not in (9150, 9050):
        raise ValueError("Unsupported local Tor port.")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5) as conn:
            conn.settimeout(1.5)
            conn.sendall(b"\x05\x01\x00")
            reply = b""
            while len(reply) < 2:
                part = conn.recv(2 - len(reply))
                if not part:
                    break
                reply += part
            return reply == b"\x05\x00"
    except OSError:
        return False


def tor_diagnostics(mode):
    """Prefer Tor Browser in auto mode; only probe the two supported loopback ports."""
    if mode not in TOR_MODES:
        raise TorProxyError("Invalid Tor proxy setting. Choose Auto, 9150, or 9050.")
    ports = (9150, 9050) if mode == "auto" else (int(mode),)
    results = [{"port": port, "available": probe_tor_socks(port)} for port in ports]
    port = next((r["port"] for r in results if r["available"]), None)
    detail = (f"Local SOCKS5 listener responded on 127.0.0.1:{port}. Source reachability is not tested."
              if port else "No SOCKS5 listener responded on selected port(s). Keep Tor running and check the setting.")
    return {"available": port is not None, "port": port, "checks": results, "detail": detail}


def onion_proxy():
    result = tor_diagnostics(get_settings().get("TOR_PROXY_PORT", "auto"))
    if not result["available"]:
        raise TorProxyError(result["detail"])
    return f"socks5h://127.0.0.1:{result['port']}"


def source_error_detail(src, error):
    # Do not include raw response bodies, URLs, credentials, or request exception strings.
    if isinstance(error, TorProxyError):
        return str(error)
    if type(error) is ValueError and src.kind != "telegram":
        return str(error)[:150]
    if src.kind in ONION_KINDS:
        name = type(error).__name__
        if name == "InvalidSchema":
            return "SOCKS support is unavailable in this build."
        if name in ("ConnectTimeout", "ReadTimeout", "Timeout"):
            return "Onion request timed out. Check Tor and the reviewed reporting source."
        if name in ("ConnectionError", "ProxyError"):
            return "Local SOCKS check passed, but the source connection failed. Check Tor readiness and source availability."
        if name == "HTTPError":
            response = getattr(error, "response", None)
            status = getattr(response, "status_code", None)
            if isinstance(status, int) and 100 <= status <= 599:
                return f"Reporting source returned HTTP {status}."
    return type(error).__name__ + ": source unavailable"


def fetch_feed(src, rules=None):
    rules=load_rules() if rules is None else rules
    revision=rules_revision(src,rules)
    with connect() as c:
        cache=c.execute("SELECT * FROM feed_cache WHERE source_key=?", (src.key,)).fetchone()
    headers={"User-Agent":"IndiaCyberWatch/2.0.0","Accept":"text/html" if src.kind=="cert-in" or src.kind in REPORT_INDEX_KINDS else "application/rss+xml,application/atom+xml,application/xml,text/xml"}
    if src.kind!="cert-in" and cache and cache["revision"]==revision:
        if cache["etag"] and not re.search(r"[\r\n]",cache["etag"]): headers["If-None-Match"]=cache["etag"]
        if cache["modified"] and not re.search(r"[\r\n]",cache["modified"]): headers["If-Modified-Since"]=cache["modified"]
    import requests
    p = urlsplit(validated_address(src.kind,src.address))
    proxy = {}
    if src.kind in ONION_KINDS:
        local_proxy = onion_proxy()
        proxy = {"http": local_proxy, "https": local_proxy}
    if src.kind in ("rss","cert-in","web-report"):
        public_host(p.hostname)
    with requests.Session() as session:
        session.trust_env = False
        url = bi.cert_index_url(dt.datetime.now(UTC).year) if src.kind=="cert-in" else src.address
        # Never follow redirects to another host, private infrastructure, or downloads.
        for attempt in range(3):
            with session.get(url, proxies=proxy, timeout=(10, 20), allow_redirects=False,
                             stream=True, headers=headers) as r:
                if r.status_code==304:
                    return None, None
                if r.is_redirect:
                    if src.kind=="cert-in" or src.kind in REPORT_INDEX_KINDS:
                        raise ValueError("Reporting index redirect blocked; request a reviewed updated URL.")
                    target = urljoin(url, r.headers.get("Location", ""))
                    t = urlsplit(target)
                    allowed_official_alias=(
                        src.kind=="rss" and src.address in bi.OFFICIAL_FEEDS and t.scheme=="https" and t.port in (None,443) and t.path==p.path
                        and any(p.hostname in hosts and t.hostname in hosts for hosts in (
                            {"rbi.org.in","www.rbi.org.in"},
                            {"nsearchives.nseindia.com","archives.nseindia.com"},
                            {"www.bseindia.com","beta.bseindia.com"},
                        ))
                    )
                    if ((t.scheme, t.netloc) != (p.scheme, p.netloc) and not allowed_official_alias) or t.username or t.password or t.query or t.fragment:
                        raise ValueError("Cross-origin or unsupported redirect blocked.")
                    if allowed_official_alias and t.hostname!=p.hostname:
                        public_host(t.hostname)
                    url = target
                    continue
                r.raise_for_status()
                mime = r.headers.get("Content-Type", "").split(";")[0].lower()
                if src.kind=="cert-in" or src.kind in REPORT_INDEX_KINDS:
                    if mime not in ("text/html","application/xhtml+xml"):
                        raise ValueError("Source did not return a public HTML reporting index.")
                elif mime not in ("application/rss+xml", "application/atom+xml", "application/xml", "text/xml", "application/rdf+xml"):
                    raise ValueError("Source did not return an RSS/Atom XML content type.")
                blob = bytearray()
                for chunk in r.iter_content(32768):
                    blob.extend(chunk)
                    if len(blob) > MAX_BYTES:
                        raise ValueError("Feed size limit exceeded.")
                if src.kind in REPORT_INDEX_KINDS:
                    return report_index.parse_index(src.address,bytes(blob)),(r.headers.get("ETag","")[:500],r.headers.get("Last-Modified","")[:100],revision)
                if src.kind=="cert-in":
                    try:
                        rows=bi.parse_cert_index(bytes(blob))
                    except ValueError:
                        today=dt.datetime.now(UTC)
                        previous=bi.cert_index_url(today.year-1)
                        if today.month==1 and today.day<=14 and url!=previous:
                            url=previous
                            continue
                        raise
                    return rows,("","",revision)
                if re.search(br"<!\s*(?:DOCTYPE|ENTITY)", blob, re.I):
                    raise ValueError("XML declarations with entities are not supported.")
                return parse_feed(src, bytes(blob)), (r.headers.get("ETag","")[:500],r.headers.get("Last-Modified","")[:100],revision)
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
        if src.kind=="rss" and src.address in bi.OFFICIAL_FEEDS and p.scheme=="https" and not p.username and not p.password and p.port in (None,443):
            if origin.hostname in ("nsearchives.nseindia.com","archives.nseindia.com") and p.hostname in ("nsearchives.nseindia.com","nsearchives.nseindia.in","archives.nseindia.com") and re.fullmatch(r"/corporate/[A-Za-z0-9_.%()-]{1,240}\.pdf",p.path,re.I):
                return p._replace(query="",fragment="").geturl()[:700]
            if origin.hostname=="www.bseindia.com" and p.hostname=="www.bseindia.com" and re.fullmatch(r"/xml-data/corpfiling/Attach(?:His|Live)/[A-Za-z0-9_.%()-]{1,240}\.pdf",p.path,re.I):
                return p._replace(query="",fragment="").geturl()[:700]
            if origin.hostname in ("rbi.org.in","www.rbi.org.in") and p.hostname in ("rbi.org.in","www.rbi.org.in") and re.fullmatch(r"/Scripts/(?:BS_PressReleaseDisplay|NotificationUser|BS_ViewMasDirections)\.aspx",p.path,re.I) and re.fullmatch(r"(?:prid|id)=\d+",p.query,re.I):
                return p._replace(fragment="").geturl()[:700]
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
    if root.tag.rsplit("}",1)[-1].lower() not in ("rss","feed","rdf"):
        raise ValueError("Source did not return an RSS/Atom feed.")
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
        public_title=bi.headline(clean_text(title)) if src.kind=="rss" and urlsplit(src.address).hostname in bi.HEADLINE_HOSTS else ""
        rows.append((ident, clean_text(title + " " + body), same_origin_link(src, link) if link else "", published,"",None,False,public_title))
        if len(rows) >= (1000 if src.address in bi.OFFICIAL_FEEDS else MAX_ITEMS):
            break
    return rows

def record(c, src, ident, content, link, published, organization="", attribution=None, demo=False, public_title="", rules=None):
    rules=load_rules() if rules is None else rules
    market_source = marketplace_reporting_source(src)
    result = classify(content, src.scope, rules, include_marketplace=market_source)
    if not result:
        return 0
    cats, regions, sectors, priority, basis = result
    signals=bi.threat_signals(content, include_marketplace=market_source)
    marketplace=bi.MARKETPLACE_SIGNAL in signals
    if marketplace:
        # Link only to the established publisher's reporting reference or fixed
        # provider landing page; never retain direct market, seller or listing URLs.
        if src.kind == "rss":
            link = same_origin_link(src, link) if link else ""
        elif src.kind == "socradar":
            link = "https://platform.socradar.com/"
        elif src.kind == "cert-in":
            try:
                p = urlsplit(link)
                if p.scheme != "https" or p.hostname != bi.CERT_HOST or p.username or p.password:
                    link = ""
            except ValueError:
                link = ""
    exam=ei.match(content,src.scope,bool(india_regions(content)))
    # Never expose links to suspected sellers or unreviewed paper-file offers.
    if src.kind in REPORT_INDEX_KINDS and report_index.UNSAFE.search(content):
        return 0
    if exam and src.kind in ("telegram","onion-rss","onion-report","web-report") and not exam["reference_ok"]:
        link=""
    key = digest(src.key+"|"+str(ident))
    cur = c.execute("""INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (key, src.key, src.label, src.kind, published or "", now(), ", ".join(cats),
         ", ".join(regions), ", ".join(sectors), priority, basis, link, int(demo)))
    # Separate mentions and source evidence from provider-supplied victim attribution.
    # Only whitelisted publisher headlines are retained; never retain raw messages.
    banks=bi.mentioned_banks(content)
    allowed_headline=src.kind=="cert-in" or (src.kind=="rss" and urlsplit(src.address).hostname in bi.HEADLINE_HOSTS)
    title=bi.headline(public_title) if allowed_headline and public_title else ""
    evidence=("Security advisory" if src.kind=="cert-in" else
              bi.OFFICIAL_FEEDS.get(src.address,"Public news report") if src.kind=="rss" else
              "Provider claim" if src.kind in API_SOURCE_KINDS else
              "Synthetic example" if demo else "Unverified public report")
    if marketplace:
        title="Marketplace-related threat report"
    if exam:
        title="Exam integrity: " + " / ".join(exam["exams"]) + " — " + exam["status"]
        evidence="Unverified exam report: " + exam["status"]
    c.execute("INSERT OR REPLACE INTO report_meta VALUES(?,?,?,?,?)",
              (key,title,", ".join(banks),", ".join(signals),evidence))
    tokens = watched_tokens(content,rules)
    if organization:
        tokens.add(organization)
    # Only unambiguous, explicit organization matches with a reliable publication date.
    c.execute("DELETE FROM correlation WHERE event_key=?",(key,))
    if len(tokens)==1 and published and not demo:
        c.execute("INSERT INTO correlation VALUES(?,?,?)",(key,next(iter(tokens)),published[:10]))
    if not cur.rowcount:
        c.execute("UPDATE events SET source=?,categories=?,regions=?,sectors=?,priority=?,basis=?,link=?,published=? WHERE key=?",
                  (src.label,", ".join(cats),", ".join(regions),", ".join(sectors),priority,basis,link,published or "",key))
    if (src.kind in API_SOURCE_KINDS or demo) and isinstance(attribution,dict):
        victim=safe_name(attribution.get("victim"))
        actor=safe_name(attribution.get("actor"))
        c.execute("INSERT OR REPLACE INTO attribution VALUES(?,?,?)",(key,victim,actor))
        victim_url=provider_reference(attribution.get("victim_url"),src.kind,"victim") if victim and not demo else ""
        group_url=provider_reference(attribution.get("group_url"),src.kind,"group") if actor and not demo else ""
        c.execute("INSERT OR REPLACE INTO provider_refs VALUES(?,?,?)",(key,victim_url,group_url))
    return cur.rowcount

def process_rows(c, src, rows, rules):
    added=changed=0
    revision=rules_revision(src,rules)
    for row in rows:
        ident,content,link,published,*extra=row
        item=digest(str(ident))
        fingerprint=digest(json.dumps([revision,content,link,published,*extra],ensure_ascii=False))
        old=c.execute("SELECT fingerprint FROM fingerprints WHERE source_key=? AND item_key=?",(src.key,item)).fetchone()
        if old and old["fingerprint"]==fingerprint:
            continue
        changed+=1
        added+=record(c,src,*row,rules=rules)
        c.execute("INSERT OR REPLACE INTO fingerprints VALUES(?,?,?,?)",(src.key,item,fingerprint,now()))
    return added,changed

def store_feed(c,src,rows,cache,rules):
    if rows is None:
        return 0,0
    added,changed=process_rows(c,src,rows,rules)
    if cache:
        c.execute("INSERT OR REPLACE INTO feed_cache VALUES(?,?,?,?)",(src.key,*cache))
    return added,changed

def groups_for(events):
    # Candidate clusters only: same exact organization fingerprint, same primary category,
    # same demo flag, dated within a 3-day anchor window; no fuzzy victim guesses.
    buckets=defaultdict(list)
    singles=[]
    for e in events:
        if e.get("org_token") and e.get("incident_date"):
            buckets[(e["org_token"],e["categories"].split(", ")[0])].append(e)
        else:
            singles.append([e])
    for bucket in buckets.values():
        cluster=[]; anchor=None
        for e in sorted(bucket,key=lambda v:(v["incident_date"],v["key"])):
            try: date=dt.date.fromisoformat(e["incident_date"])
            except ValueError: singles.append([e]); continue
            if anchor is None or (date-anchor).days>3:
                if cluster: singles.append(cluster)
                cluster=[]; anchor=date
            cluster.append(e)
        if cluster: singles.append(cluster)
    groups=[]
    # Do not consolidate separate reports from one platform alone.
    singles=[group for members in singles for group in ([members] if len({v["kind"] for v in members})>1 else [[v] for v in members])]
    for members in singles:
        members.sort(key=lambda v:v["seen"],reverse=True)
        kinds=sorted({v["kind"] for v in members})
        # A group may represent repeated reporting, never independently confirmed attacks.
        groups.append({"id":min(v["key"] for v in members),"members":members,"platforms":kinds,
                       "correlated":len(kinds)>1,"seen":members[0]["seen"],
                       "priority":"High" if any(v["priority"]=="High" for v in members) else "Review"})
    return sorted(groups,key=lambda g:g["seen"],reverse=True)

def tg_client():
    from telethon import TelegramClient
    settings = get_settings()
    api_id, api_hash = settings.get("TELEGRAM_API_ID"), settings.get("TELEGRAM_API_HASH")
    if not api_id or not api_hash:
        raise ValueError("Save Telegram API ID and hash in Settings, or set the environment variables locally.")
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

def set_tg_status(**updates):
    with STATUS_LOCK:
        TG_STATE.update(updates)

def configured_telegram():
    return [src for src in load_sources()[0] if src.kind=="telegram"]

def telegram_row(src,msg):
    return (str(msg.id),clean_text(msg.message),f"https://t.me/{src.address}/{msg.id}",
            msg.date.astimezone(UTC).isoformat(timespec="seconds") if msg.date else "")

async def global_exam_search(client, query):
    """Manual Telegram public-post search. A quota check precedes every request.
    Never pass allow_paid_stars, join chats, fetch media or read private conversations.
    """
    from telethon.tl import functions, types
    check=getattr(functions.channels,"CheckSearchPostsFloodRequest",None)
    search=getattr(functions.channels,"SearchPostsRequest",None)
    if not check or not search:
        raise ValueError("Update Telethon to a version supporting public-post search.")
    quota=await client(check(query=query))
    if not (getattr(quota,"query_is_free",False) or getattr(quota,"remains",0)>0):
        raise ValueError("Telegram free search quota unavailable; no Stars spent. Try again later.")
    result=await client(search(query=query,offset_rate=0,offset_peer=types.InputPeerEmpty(),offset_id=0,limit=50))
    chats={chat.id:chat for chat in result.chats if isinstance(chat,types.Channel) and getattr(chat,"broadcast",False)
           and getattr(chat,"username",None) and not getattr(chat,"restricted",False)}
    added=0
    rules=load_rules()
    with connect() as c:
        for msg in result.messages:
            if TG_STOP.is_set(): break
            peer=getattr(msg,"peer_id",None)
            chat=chats.get(getattr(peer,"channel_id",None))
            if chat is None or not getattr(msg,"message",None) or not getattr(msg,"id",None): continue
            content=clean_text(msg.message)
            exam=ei.match(content)
            if not exam: continue
            try: username=validated_address("telegram",chat.username)
            except ValueError: continue
            # Reuse configured source identity to avoid a second record for the same post.
            src=next((s for s in configured_telegram() if s.address==username),None) or Source("telegram","Public Telegram search",username,"global")
            row=telegram_row(src,msg)
            # Do not expose a new seller channel's name or reference in findings.
            if not exam["reference_ok"]:
                src=Source("telegram","Public Telegram search (reference withheld)",username,"global")
            n,_=process_rows(c,src,[row],rules)
            added+=n
    return added

def request_exam_search(query):
    if OFFLINE: raise ValueError("Offline mode: public search disabled.")
    if query not in ei.QUERIES: raise ValueError("Choose an exam-integrity search phrase.")
    if not TG_THREAD or not TG_THREAD.is_alive() or TG_STOP.is_set():
        raise ValueError("Start Telegram live and sign in first.")
    with STATUS_LOCK:
        if TG_STATE["search_busy"]: raise ValueError("A public search is already in progress.")
        TG_STATE.update(search_busy=True,search_status="Search queued",search_added=0)
    try: TG_SEARCH.put_nowait(query)
    except queue.Full:
        set_tg_status(search_busy=False,search_status="Search already queued")
        raise ValueError("A public search is already queued.")

async def service_exam_search(client):
    try: query=TG_SEARCH.get_nowait()
    except queue.Empty: return
    try:
        set_tg_status(search_status="Searching public posts")
        added=await asyncio.wait_for(global_exam_search(client,query),timeout=45)
        set_tg_status(search_status=f"Search finished: {added} new candidate reports",search_added=added)
        with STATUS_LOCK: TG_STATE["added"]+=added
    except ValueError as e:
        set_tg_status(search_status=str(e))
    except Exception:
        set_tg_status(search_status="Telegram search unavailable or rate-limited; no paid search authorized")
    finally:
        set_tg_status(search_busy=False)
        TG_SEARCH.task_done()

async def live_telegram():
    from telethon import events, utils
    from telethon.tl.types import Channel
    client=tg_client()
    active={}
    discovered=set()
    async def on_message(event):
        if TG_STOP.is_set() or not event.message.message:
            return
        src=active.get(event.chat_id)
        # A removed source is no longer processed as a configured feed.
        current={s.key:s for s in configured_telegram()}
        src=current.get(src.key) if src else None
        if not src:
            if not TG_STATE.get("watch_public",False) or not ei.match(clean_text(event.message.message)):
                return
            # Opt-in: only a public, unrestricted broadcast channel already delivering
            # account updates. No DMs, private chats, groups or automatic joining.
            try:
                chat=await event.get_chat()
                if not isinstance(chat,Channel) or not getattr(chat,"broadcast",False) or getattr(chat,"restricted",False) or getattr(chat,"left",False):
                    return
                username=validated_address("telegram",chat.username or "")
            except (AttributeError,ValueError):
                return
            src=Source("telegram","Public Telegram live",username,"global")
            discovered.add(event.chat_id)
            set_tg_status(discovered=len(discovered))
        try:
            with connect() as c:
                added,_=process_rows(c,src,[telegram_row(src,event.message)],load_rules())
            with STATUS_LOCK:
                TG_STATE["received"]+=1
                TG_STATE["added"]+=added
        except Exception:
            set_tg_status(status="Local write error")
    client.add_event_handler(on_message,events.NewMessage(incoming=True))
    try:
        await client.connect()
        if not await client.is_user_authorized():
            raise ValueError("Sign in to Telegram first.")
        while not TG_STOP.is_set():
            if not client.is_connected():
                raise ConnectionError("Disconnected")
            sources=configured_telegram()
            active.clear()
            for src in sources:
                if TG_STOP.is_set(): break
                try:
                    entity=await client.get_entity(src.address)
                    if not isinstance(entity,Channel) or not entity.username or entity.username.lower()!=src.address or getattr(entity,"restricted",False):
                        raise ValueError("Not an eligible public reporting source.")
                    active[utils.get_peer_id(entity)]=src
                    # Catch-up with the same session, separate from live-event writes.
                    # Live events do not advance the catch-up cursor and cannot skip intervening reports.
                    with connect() as c:
                        old=c.execute("SELECT cursor FROM health WHERE source_key=?",(src.key,)).fetchone()
                    cursor=old["cursor"] if old else 0
                    kwargs={"limit":TELEGRAM_BATCH}
                    if cursor: kwargs.update(min_id=cursor,reverse=True)
                    rows=[]
                    async for msg in client.iter_messages(entity,**kwargs):
                        if TG_STOP.is_set(): break
                        cursor=max(cursor,msg.id)
                        if msg.message: rows.append(telegram_row(src,msg))
                    with connect() as c:
                        added,changed=process_rows(c,src,rows,load_rules())
                        c.execute("INSERT OR REPLACE INTO health VALUES(?,?,?,?,?,?,?)",(src.key,src.label,src.kind,now(),"OK",f"Live + catch-up; {changed} new/changed; {added} new matches",cursor))
                    with STATUS_LOCK:
                        TG_STATE["added"]+=added
                except Exception as e:
                    with connect() as c:
                        c.execute("INSERT INTO health VALUES(?,?,?,?,?,?,0) ON CONFLICT(source_key) DO UPDATE SET checked=excluded.checked,status=excluded.status,detail=excluded.detail",
                                  (src.key,src.label,src.kind,now(),"Error",type(e).__name__+": source unavailable"))
            set_tg_status(status="Listening" if active else "Public search ready (no configured channels)",channels=len(active))
            # Joined public channels send live updates; authorized public non-member feeds
            # can still be checked in the periodic bounded catch-up. Never auto-join.
            for _ in range(60):
                if TG_STOP.is_set() or not client.is_connected(): break
                await service_exam_search(client)
                await asyncio.sleep(0.5)
    finally:
        await client.disconnect()

def telegram_worker():
    try:
        while not TG_STOP.is_set():
            try:
                set_tg_status(status="Connecting",channels=0)
                asyncio.run(live_telegram())
            except ValueError:
                set_tg_status(status="Check Telegram credentials and sign-in",channels=0)
                break
            except Exception:
                set_tg_status(status="Disconnected; retrying in 30 seconds",channels=0)
                TG_STOP.wait(30)
    finally:
        while not TG_SEARCH.empty():
            try: TG_SEARCH.get_nowait(); TG_SEARCH.task_done()
            except queue.Empty: break
        set_tg_status(active=False,channels=0,search_busy=False,search_status="Ready for a public-post search",status="Stopped" if TG_STOP.is_set() else "Check Telegram credentials and sign-in")
        TG_LOCK.release()

def start_telegram_live(watch_public=False):
    global TG_THREAD
    if OFFLINE: raise ValueError("Offline mode: background monitoring is disabled.")
    if TG_THREAD and TG_THREAD.is_alive(): return
    settings=get_settings()
    if not settings.get("TELEGRAM_API_ID") or not settings.get("TELEGRAM_API_HASH"):
        raise ValueError("Save Telegram API ID and hash first.")
    if not TG_LOCK.acquire(blocking=False): raise ValueError("Wait for Telegram scanning or sign-in to finish.")
    if TG_LOGIN is not None and TG_LOGIN.poll() is None:
        TG_LOCK.release(); raise ValueError("Finish Telegram sign-in first.")
    TG_STOP.clear()
    set_tg_status(active=True,status="Connecting",channels=0,received=0,added=0,search_busy=False,search_status="Ready for a public-post search",search_added=0,watch_public=watch_public,discovered=0)
    TG_THREAD=threading.Thread(target=telegram_worker,daemon=True)
    TG_THREAD.start()

def source_path():
    path=BASE/"sources.local.txt"
    return path if path.exists() else SOURCE_FILE

def configuration():
    path=source_path()
    try: raw=path.read_text(encoding="utf-8-sig")
    except OSError: raw=""
    rules=load_rules()
    return {"sources":raw,"rules":rules,"recommended_sources":bi.recommended_source_lines(),"revision":digest(raw+json.dumps(rules,sort_keys=True,ensure_ascii=False))}

def save_configuration(payload):
    if not isinstance(payload,dict): raise ValueError("Invalid configuration.")
    with CONFIG_LOCK:
        if payload.get("revision")!=configuration()["revision"]:
            raise ValueError("Configuration changed; reload before saving.")
        raw=payload.get("sources")
        rules=validate_rules(payload.get("rules"))
        if not isinstance(raw,str) or len(raw)>50000 or len(raw.splitlines())>300:
            raise ValueError("Limit source list to 300 lines.")
        seen={}
        normalized=[]
        for n,line in enumerate(raw.splitlines(),1):
            if not line.strip() or line.lstrip().startswith("#"):
                normalized.append(line)
                continue
            try:
                if looks_like_plain_url(line):
                    if payload.get("reviewed_onion_indexes") is not True:
                        raise ValueError("Confirm the new onion URLs are authorized public reporting indexes before saving.")
                    src=plain_onion_source(line)
                    normalized.append(f"{src.kind} | {src.label} | {src.address} | {src.scope}")
                else:
                    src=parse_source_line(line)
                    normalized.append(line)
                identity=source_config_identity(src)
                if identity in seen:
                    raise ValueError(f"Duplicate source; already listed on line {seen[identity]}.")
                seen[identity]=n
            except ValueError as exc:
                raise ValueError(f"Source line {n}: {exc}") from None
        # Keep the original spacing and comments; only expand successfully reviewed bare URLs.
        if any(looks_like_plain_url(v) for v in raw.splitlines()):
            raw="\n".join(normalized)+("\n" if raw.endswith(("\n","\r")) else "")
        BASE.mkdir(parents=True,exist_ok=True)
        for path,value in ((BASE/"sources.local.txt",raw),(BASE/"keywords.local.json",json.dumps(rules,ensure_ascii=False,indent=2))):
            temp=path.with_suffix(path.suffix+".tmp")
            temp.write_text(value,encoding="utf-8")
            os.replace(temp,path)
        return configuration()

def scan(automatic=False):
    if not LOCK.acquire(blocking=False):
        return
    try:
        with STATUS_LOCK:
            STATE.update(running=True, error="", added=0)
        sources, errors = load_sources()
        settings = get_settings()
        rules = load_rules()
        sources = sources + api_sources(settings)
        with STATUS_LOCK:
            STATE["error"] = "; ".join(errors)
        total = 0
        for src in sources:
            if src.kind == "socradar" and automatic and not enabled(settings, "SOCRADAR_AUTOMATIC"):
                continue
            if automatic and (src.kind=="cert-in" or src.address in bi.OFFICIAL_FEEDS or src.address in {r[2] for r in bi.RECOMMENDED_SOURCES}):
                with connect() as c:
                    previous=c.execute("SELECT checked FROM health WHERE source_key=?", (src.key,)).fetchone()
                if previous:
                    try:
                        delay=900 if src.kind=="cert-in" else 300
                        if (dt.datetime.now(UTC)-dt.datetime.fromisoformat(previous["checked"])).total_seconds()<delay:
                            continue
                    except (ValueError,TypeError):
                        pass
            with connect() as c:
                old = c.execute("SELECT cursor FROM health WHERE source_key=?", (src.key,)).fetchone()
                cursor = old["cursor"] if old else 0
            try:
                if src.kind == "telegram":
                    if not TG_LOCK.acquire(blocking=False):
                        continue
                    try:
                        if TG_LOGIN is not None and TG_LOGIN.poll() is None:
                            continue
                        rows, cursor = asyncio.run(fetch_telegram(src, cursor))
                    finally:
                        TG_LOCK.release()
                elif src.kind == "ransomware-live":
                    rows = fetch_ransomware(settings)
                elif src.kind == "socradar":
                    rows = fetch_socradar(settings)
                else:
                    rows, cache = fetch_feed(src,rules)
                with connect() as c:
                    if src.kind in ("rss","onion-rss","cert-in","onion-report","web-report"):
                        count,changed=store_feed(c,src,rows,cache,rules)
                    else:
                        count,changed=process_rows(c,src,rows,rules)
                    detail="Feed unchanged (HTTP 304)" if rows is None else f"{len(rows)} checked; {changed} new/changed; {count} new matches"
                    c.execute("INSERT OR REPLACE INTO health VALUES (?,?,?,?,?,?,?)",
                              (src.key, src.label, src.kind, now(), "OK", detail, cursor))
                total += count
            except Exception as e:
                # Avoid printing API credentials, raw responses, or private server details.
                detail = source_error_detail(src, e)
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
    try:
        while not FEED_STOP.is_set():
            scan(automatic=True)
            if FEED_STOP.wait(interval): break
    finally:
        with STATUS_LOCK: STATE["interval"]=0

def start_schedule(interval):
    global FEED_THREAD
    if OFFLINE: raise ValueError("Offline mode: background monitoring is disabled.")
    if FEED_THREAD and FEED_THREAD.is_alive(): raise ValueError("Stop the current schedule and wait for its scan to finish.")
    if interval not in (60,300,900,1800,3600): raise ValueError("Choose a supported scan interval.")
    FEED_STOP.clear()
    with STATUS_LOCK: STATE["interval"]=interval
    FEED_THREAD=threading.Thread(target=schedule,args=(interval,),daemon=True)
    FEED_THREAD.start()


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
            record(c, src, ident, content, "", now(), attribution={"victim":"Synthetic Example Ltd", "actor":"Synthetic group"} if ident=="1" else None, demo=True)

def query_events(params):
    include_demo = params.get("demo", ["0"])[0] == "1"
    q = params.get("q", [""])[0].strip().lower()[:100]
    category = params.get("category", [""])[0]
    kind = params.get("kind", [""])[0]
    days = params.get("days", ["0"])[0]
    try:
        days = max(0, min(365, int(days)))
    except ValueError:
        days = 0
    since = (dt.datetime.now(UTC)-dt.timedelta(days=days)).isoformat()
    clauses, values = (["seen >= ?"], [since]) if days else (["1=1"], [])
    region=params.get("region",[""])[0]
    if region in geo.REGIONS or region in ("India","Delhi NCR","Other Indian regions","Indian examination","India banking institution","India-focused source","Custom India keyword"):
        clauses.append("instr(', ' || regions || ', ', ?) > 0")
        values.append(", "+region+", ")
    if not include_demo:
        clauses.append("demo=0")
    if q:
        clauses.append("instr(lower(source || ' ' || categories || ' ' || regions || ' ' || sectors || ' ' || coalesce(attribution.victim,'') || ' ' || coalesce(attribution.actor,'') || ' ' || coalesce(report_meta.headline,'') || ' ' || coalesce(report_meta.institutions,'') || ' ' || coalesce(report_meta.signals,'') || ' ' || coalesce(report_meta.evidence_type,'')), ?) > 0")
        bank_alias=bi.search_bank_name(q)
        if bank_alias and bank_alias.casefold()!=q:
            clauses[-1]="("+clauses[-1]+" OR instr(lower(coalesce(report_meta.institutions,'')), ?) > 0)"
            values.extend((q,bank_alias.casefold()))
        else:
            values.append(q)
    if category:
        clauses.append("instr(categories, ?) > 0")
        values.append(category)
    signal=params.get("signal",[""])[0]
    if signal in bi.SIGNALS:
        clauses.append("instr(coalesce(report_meta.signals,''), ?) > 0")
        values.append(signal)
    if kind:
        clauses.append("kind = ?")
        values.append(kind)
    with connect() as c:
        rows=[dict(row) for row in c.execute("SELECT events.*,correlation.org_token,correlation.incident_date,coalesce(attribution.victim,'') AS victim,coalesce(attribution.actor,'') AS actor,coalesce(provider_refs.victim_url,'') AS victim_url,coalesce(provider_refs.group_url,'') AS group_url,coalesce(report_meta.headline,'') AS headline,coalesce(report_meta.institutions,'') AS institutions,coalesce(report_meta.signals,'') AS signals,coalesce(report_meta.evidence_type,'') AS evidence_type FROM events LEFT JOIN correlation ON events.key=correlation.event_key LEFT JOIN attribution ON events.key=attribution.event_key LEFT JOIN provider_refs ON events.key=provider_refs.event_key LEFT JOIN report_meta ON events.key=report_meta.event_key WHERE " + " AND ".join(clauses) + " ORDER BY seen DESC, published DESC", values)]
    for row in rows:
        row["research_url"],row["research_label"]=research_reference(row["actor"])
        row["victim_url"]=provider_reference(row["victim_url"],row["kind"],"victim") if row["victim"] and not row["demo"] else ""
        row["group_url"]=provider_reference(row["group_url"],row["kind"],"group") if row["actor"] and not row["demo"] else ""
        if row["demo"]:
            row["research_url"]=row["research_label"]=""
    return rows

def dashboard(params):
    events = query_events(params)
    sources, errors = load_sources()
    sources = sources + api_sources(get_settings())
    with connect() as c:
        h = {row["source_key"]:dict(row) for row in c.execute("SELECT * FROM health")}
        stored=c.execute("SELECT COUNT(*) FROM events WHERE demo=0").fetchone()[0]
    health = [h.get(s.key, {"source":s.label,"kind":s.kind,"status":"Pending","checked":"","detail":"Not scanned yet"}) for s in sources]
    with STATUS_LOCK:
        state = STATE.copy()
        tg = TG_STATE.copy()
    groups=groups_for(events)
    try: page=max(1,int(params.get("page",["1"])[0]))
    except (ValueError,TypeError): page=1
    pages=max(1,(len(groups)+99)//100)
    page=min(page,pages)
    return {"operator":OPERATOR,"stored":stored,"region_options":list(geo.REGIONS)+["India","Delhi NCR","Other Indian regions","Indian examination","India banking institution","India-focused source","Custom India keyword"],"page":page,"pages":pages,"workspace": str(BASE), "packaged": FROZEN, "events":events[:1000], "matching":len(events), "high":sum(e["priority"]=="High" for e in events),
            "category_counts":{cat:sum(cat in e["categories"].split(", ") for e in events) for cat in CATEGORIES},
            "signal_counts":{name:sum(name in e["signals"].split(", ") for e in events) for name in bi.SIGNALS},
            "source_counts":{kind:sum(e["kind"]==kind for e in events) for kind in ("rss","cert-in","telegram","onion-rss","onion-report","web-report","ransomware-live","socradar","demo")},
            "health":health, "state":state, "telegram_live":tg,"exam_queries":ei.QUERIES,"groups":groups[(page-1)*100:page*100],"incidents":len(groups),"correlated":sum(g["correlated"] for g in groups),"config_errors":errors}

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
            if p.path == "/api/settings":
                return self.reply(200, public_settings())
            if p.path == "/api/configuration":
                return self.reply(200, configuration())
            if p.path == "/export.csv":
                out = io.StringIO()
                writer = csv.writer(out)
                fields = ("source","kind","published","seen","categories","regions","sectors","priority","basis","link","demo","victim","actor","research_url","research_label","victim_url","group_url")
                writer.writerow((*fields,"incident_id","headline","institutions","signals","evidence_type"))
                for g in groups_for(query_events(params)):
                    for row in g["members"]:
                        writer.writerow([csv_value(row[k]) for k in fields]+[g["id"]]+[csv_value(row[k]) for k in ("headline","institutions","signals","evidence_type")])
                # Onion and Telegram links are report references only.
                return self.reply(200, out.getvalue().encode("utf-8-sig"),"text/csv; charset=utf-8",
                                  {"Content-Disposition":'attachment; filename="india-threat-matches.csv"'})
        except Exception:
            return self.reply(500, {"error":"Local dashboard error. Check sources.txt and local database."})
        return self.reply(404, {"error":"Not found"})
    def do_POST(self):
        global TG_LOGIN, OPERATOR
        origin = self.headers.get("Origin", "")
        if not self.allowed() or origin != "http://" + self.headers.get("Host", "") or self.headers.get("X-Watch-Action") != "scan":
            return self.reply(403, {"error":"Local dashboard only"})
        if self.path == "/api/operator":
            try:
                count=int(self.headers.get("Content-Length","0"))
                if not 0<count<=4000 or self.headers.get("Content-Type","").split(";")[0]!="application/json":
                    raise ValueError("Invalid local request.")
                payload=json.loads(self.rfile.read(count))
                if not isinstance(payload,dict): raise ValueError("Invalid request.")
                OPERATOR=operator_identity.save_name(BASE,payload.get("name"))
                return self.reply(200,{"operator":OPERATOR})
            except (ValueError,TypeError,OSError) as e:
                return self.reply(400,{"error":str(e)[:180] if type(e) is ValueError else "Could not update local display name."})
        if self.path in ("/api/configuration","/api/monitor"):
            try:
                count=int(self.headers.get("Content-Length","0"))
                if not 0<count<=180000 or self.headers.get("Content-Type","").split(";")[0]!="application/json":
                    raise ValueError("Invalid local request.")
                payload=json.loads(self.rfile.read(count))
                if not isinstance(payload,dict): raise ValueError("Invalid request.")
                if self.path=="/api/configuration":
                    return self.reply(200,save_configuration(payload))
                action=payload.get("action")
                if action=="telegram-start": start_telegram_live(payload.get("watch_public") is True)
                elif action=="exam-search": request_exam_search(payload.get("query"))
                elif action=="telegram-stop":
                    TG_STOP.set()
                    if TG_STATE["active"]: set_tg_status(status="Stopping")
                elif action=="schedule-start": start_schedule(int(payload.get("interval",300)))
                elif action=="schedule-stop": FEED_STOP.set()
                else: raise ValueError("Unknown monitoring action.")
                return self.reply(200,{"status":"Monitoring control updated"})
            except ValueError as e:
                return self.reply(400,{"error":str(e)[:180]})
            except (TypeError,OSError):
                return self.reply(400,{"error":"Could not update local configuration."})
        if self.path == "/api/tor-diagnostics":
            try:
                count = int(self.headers.get("Content-Length", "0"))
                if not 0 < count <= 1000 or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    raise ValueError("Invalid local diagnostics request.")
                payload = json.loads(self.rfile.read(count))
                if not isinstance(payload, dict):
                    raise ValueError("Invalid local diagnostics request.")
                return self.reply(200, tor_diagnostics(payload.get("mode")))
            except (ValueError, TypeError):
                return self.reply(400, {"error":"Choose Auto, 9150, or 9050."})
        if self.path == "/api/settings":
            try:
                count = int(self.headers.get("Content-Length", "0"))
                if not 0 < count <= 16000 or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    return self.reply(400, {"error":"Invalid settings request"})
                payload = json.loads(self.rfile.read(count))
                return self.reply(200, save_settings(payload))
            except (ValueError, TypeError, OSError):
                # Do not echo arbitrary input or keys back to the UI.
                return self.reply(400, {"error":"Could not save settings. Check numeric IDs, the official read-only SOCRadar endpoint, and allowed authentication fields."})
        if self.path == "/api/telegram-login":
            try:
                settings = get_settings()
                if not settings.get("TELEGRAM_API_ID") or not settings.get("TELEGRAM_API_HASH"):
                    return self.reply(400, {"error":"Save Telegram API ID and hash first."})
                if sys.platform != "win32":
                    return self.reply(400, {"error":"Run python app.py --telegram-login in your local terminal."})
                if LOCK.locked() or TG_LOCK.locked() or (TG_LOGIN is not None and TG_LOGIN.poll() is None):
                    return self.reply(409, {"error":"Stop live monitoring and wait for the scan or login to finish."})
                cmd = [sys.executable, "--telegram-login"] if FROZEN else [sys.executable, str(ASSETS / "app.py"), "--telegram-login"]
                TG_LOGIN = subprocess.Popen(cmd, creationflags=subprocess.CREATE_NEW_CONSOLE)
                return self.reply(200, {"status":"Complete authentication in the new terminal window."})
            except OSError:
                return self.reply(500, {"error":"Could not open the local Telegram login window."})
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

def startup_gui_child(password_only=False):
    """Run both Tk dialogs on this isolated process's main thread, then exit."""
    import gc
    try:
        if not startup_lock.unlock(ASSETS / startup_lock.FILENAME):
            return 1
        gc.collect()
        if not password_only:
            BASE.mkdir(parents=True, exist_ok=True)
            if operator_identity.welcome(BASE) is None:
                return 1
        gc.collect()
        return 0
    except Exception:
        print("Could not complete the startup dialog. Please restart India Cyber Watch.", file=sys.stderr)
        return 1

def run_startup_gui(password_only=False):
    """The long-lived HTTP server never creates or owns any Tcl/Tk objects."""
    cmd = [sys.executable, "--startup-gui-child"]
    if password_only:
        cmd.append("--startup-password-only")
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    try:
        return subprocess.run(cmd, env=env, creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),
                              check=False).returncode == 0
    except OSError:
        return False

def main():
    global OFFLINE, OPERATOR
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--interval", type=int, default=900, help="Scan interval seconds; minimum 60")
    p.add_argument("--demo", action="store_true", help="Seed labeled synthetic examples")
    p.add_argument("--offline", action="store_true", help="Disable scheduled network collection")
    p.add_argument("--automatic", action="store_true", help="Automatically scan on startup, including in the Windows executable")
    p.add_argument("--once", action="store_true", help="Scan once and exit")
    p.add_argument("--telegram-login", action="store_true", help="Authorize Telegram locally")
    p.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--startup-gui-child", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--startup-password-only", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    # Internal child never starts a server, reads API settings, or scans.
    if args.startup_gui_child:
        return startup_gui_child(args.startup_password_only) if FROZEN else 1
    if args.startup_password_only:
        return 1
    # Authenticate before touching settings, data, network, or the local HTTP server.
    if FROZEN:
        authorized = (startup_lock.unlock(ASSETS / startup_lock.FILENAME, password_stdin=True)
                      if args.password_stdin else run_startup_gui(args.telegram_login))
        if not authorized:
            print("Startup cancelled or authorization failed.")
            return 1
    OFFLINE=args.offline
    initialize_workspace()
    OPERATOR=operator_identity.read_name(BASE)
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
        FEED_STOP.clear()
        global FEED_THREAD
        FEED_THREAD=threading.Thread(target=schedule,args=(STATE["interval"],),daemon=True)
        FEED_THREAD.start()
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
        TG_STOP.set()
        FEED_STOP.set()
        httpd.server_close()

if __name__ == "__main__":
    sys.exit(main() or 0)
