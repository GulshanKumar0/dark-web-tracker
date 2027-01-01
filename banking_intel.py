"""Bounded public banking intelligence classification; no raw message retention."""
import datetime as dt
import re
from html.parser import HTMLParser

ENGINE_REVISION = "signals-2.0.0"
CERT_INDEX = "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST"
CERT_HOST = "www.cert-in.org.in"
# Only the fixed, public advisory index is fetched. No article or document crawling.
def cert_index_url(year):
    return f"https://{CERT_HOST}/s2cMainServlet?pageid=PUBADVLIST02&year={int(year)}"

BANK_ALIASES = {
    "State Bank of India": ("State Bank of India", "SBI"),
    "Punjab National Bank": ("Punjab National Bank", "PNB"),
    "Bank of Baroda": ("Bank of Baroda",),
    "Bank of India": ("Bank of India", "BOI"),
    "Canara Bank": ("Canara Bank",),
    "Union Bank of India": ("Union Bank of India",),
    "Indian Bank": ("Indian Bank",),
    "Central Bank of India": ("Central Bank of India",),
    "Indian Overseas Bank": ("Indian Overseas Bank",),
    "UCO Bank": ("UCO Bank",),
    "Bank of Maharashtra": ("Bank of Maharashtra",),
    "Punjab & Sind Bank": ("Punjab & Sind Bank", "Punjab and Sind Bank"),
    "Axis Bank": ("Axis Bank",),
    "Bandhan Bank": ("Bandhan Bank",),
    "Kotak Mahindra Bank": ("Kotak Mahindra Bank", "Kotak Bank"),
    "HDFC Bank": ("HDFC Bank",),
    "ICICI Bank": ("ICICI Bank",),
    "IndusInd Bank": ("IndusInd Bank",),
    "Yes Bank": ("Yes Bank",),
    "IDFC FIRST Bank": ("IDFC FIRST Bank",),
    "Federal Bank": ("Federal Bank",),
    "CSB Bank": ("CSB Bank",),
    "RBL Bank": ("RBL Bank",),
    "South Indian Bank": ("South Indian Bank",),
    "Karnataka Bank": ("Karnataka Bank",),
    "Karur Vysya Bank": ("Karur Vysya Bank",),
    "City Union Bank": ("City Union Bank",),
    "DCB Bank": ("DCB Bank",),
    "Jammu & Kashmir Bank": ("Jammu & Kashmir Bank", "Jammu and Kashmir Bank", "J&K Bank"),
    "Tamilnad Mercantile Bank": ("Tamilnad Mercantile Bank",),
    "Dhanlaxmi Bank": ("Dhanlaxmi Bank",),
    "Jio Payments Bank": ("Jio Payments Bank",),
    "Airtel Payments Bank": ("Airtel Payments Bank",),
    "Paytm Payments Bank": ("Paytm Payments Bank",),
    "India Post Payments Bank": ("India Post Payments Bank", "IPPB"),
    "Fino Payments Bank": ("Fino Payments Bank",),
    "AU Small Finance Bank": ("AU Small Finance Bank",),
    "Ujjivan Small Finance Bank": ("Ujjivan Small Finance Bank",),
    "Equitas Small Finance Bank": ("Equitas Small Finance Bank",),
    "Jana Small Finance Bank": ("Jana Small Finance Bank",),
    "ESAF Small Finance Bank": ("ESAF Small Finance Bank",),
    "Utkarsh Small Finance Bank": ("Utkarsh Small Finance Bank",),
    "Suryoday Small Finance Bank": ("Suryoday Small Finance Bank",),
    "Capital Small Finance Bank": ("Capital Small Finance Bank",),
    "Saraswat Co-operative Bank": ("Saraswat Co-operative Bank", "Saraswat Cooperative Bank", "Saraswat Bank"),
    "National Payments Corporation of India": ("National Payments Corporation of India", "NPCI"),
    "Uttar Pradesh Gramin Bank": ("Uttar Pradesh Gramin Bank",),
    "Assam Gramin Bank": ("Assam Gramin Bank",),
    "Bihar Gramin Bank": ("Bihar Gramin Bank",),
}
# Match longer names first; block nested matches (South Indian Bank is not Indian Bank).
_ALIAS_PATTERNS = sorted(
    [(re.compile(r"(?<!\w)"+re.escape(alias)+r"(?!\w)", re.I), bank, alias)
     for bank, aliases in BANK_ALIASES.items() for alias in aliases],
    key=lambda entry: len(entry[2]), reverse=True)
_AMBIGUOUS = {"SBI", "PNB", "BOI"}
_FINANCE_CONTEXT = re.compile(r"\b(?:banks?|banking|bfsi|nbfcs?|fintech|financial|finance|payment[s]?|upi|customer[s]?|lender[s]?|account[s]?|fund[s]?|transaction[s]?)\b", re.I)

def mentioned_banks(text):
    hits, spans = [], []
    for pattern, bank, alias in _ALIAS_PATTERNS:
        if alias in _AMBIGUOUS and not _FINANCE_CONTEXT.search(text):
            continue
        for m in pattern.finditer(text):
            if any(m.start() < end and start < m.end() for start, end in spans):
                continue
            spans.append(m.span())
            if bank not in hits:
                hits.append(bank)
    return hits

MARKETPLACE_SIGNAL = "Marketplace threat report"
# Defensive coverage of criminal marketplace trends; ordinary commerce is excluded.
# This is opt-in only for established publishers and licensed incident metadata.
MARKETPLACE_CONTEXT = r"\A(?=[\s\S]*\b(?:dark[\s-]*web|dark[\s-]*net|cybercrime|illicit|criminal)\s+(?:online\s+)?market(?:place)?s?\b)(?=[\s\S]*\b(?:repor(?:t|ts|ted|ting)|warning[s]?|advisories|advisory|researcher[s]?|law enforcement|police|authorities|seized|takedown[s]?|disrupt(?:ed|ion)|exposure|breach|compromise|investigation[s]?)\b)"

SIGNALS = {
    MARKETPLACE_SIGNAL: MARKETPLACE_CONTEXT,
    "Financial theft": r"\b(?:cyber[\s-]*(?:heist|theft|robbery)|financial\s+theft|funds?\s+(?:stolen|siphoned|stole)|siphon(?:ed|ing)?\s+(?:off\s+)?(?:funds?|money|(?:rs\.?|inr)\s*|₹|\d)|(?:stole|stolen)\s+(?:funds?|money)|digital\s+heist)\b",
    "Credential compromise": r"\b(?:credentials?\s+(?:(?:were|are|was|possibly|suspected\s+to\s+be)\s+)*(?:compromis(?:ed|e)|stolen|exposed|leaked|theft)|(?:compromised|stolen|exposed|leaked)\s+(?:(?:customer|banking|login|api)\s+){0,2}credentials?|credentials?\s+of\s+(?:a\s+few\s+|some\s+)?customers?[^.!?]{0,55}\bcompromis(?:ed|e)|credential\s+(?:compromise|theft|exposure|stuffing)|(?:otp|password|api\s+key)\s+(?:theft|compromise|leak))\b",
    "Cloud infrastructure breach": r"\b(?:cloud(?:\s+(?:infrastructure|system[s]?|environment[s]?|service[s]?|platform[s]?))?\s+(?:breach|compromise|intrusion|attack|security\s+incident)|(?:suspicious|malicious|unauthori[sz]ed)\s+activity\s+(?:in|on|within|affecting|across|targeting)\s+(?:(?:parts?\s+of\s+)?(?:its|the|their)\s+)?cloud|(?:cloud|hosted)\s+(?:infrastructure|environment).*?\b(?:breached|compromised)\b)".replace(".*?", r"[^.!?]{0,80}"),
    "Third-party vendor incident": r"\b(?:(?:third[\s-]party|vendor|supplier|service\s+provider|supply[\s-]chain)(?:\s+(?:vendor|system[s]?|platform|technology|provider)){0,3}\s+(?:breach|attack|compromise|incident|cyber[\s-]*(?:incident|attack)|security\s+incident|affected\s+by\s+(?:a\s+)?cyber[\s-]*(?:incident|attack))|(?:cyber[\s-]*incident|breach|attack)\s+(?:at|in|affecting|involving)\s+(?:(?:a|an|its|the)\s+)?(?:third[\s-]party|vendor|supplier))\b",
    "Malicious bot traffic": r"\b(?:malicious\s+bot(?:s|\s+traffic)?|malicious\s+traffic\s+(?:from|by)\s+bots|bot\s+(?:attack|traffic\s+surge|abuse)|botnet|automated\s+(?:malicious\s+traffic|attack[s]?))\b",
    "Unauthorised transactions": r"\b(?:unauthori[sz]ed\s+(?:(?:banking|payment|fund[s]?|financial|bulk|digital)\s+){0,2}(?:transactions?|transfers?|withdrawals?)|fraudulent\s+(?:transactions?|transfers?|withdrawals?)|illegal\s+fund\s+transfers?|(?:payment|disbursement)\s+api[s]?\s+abuse)\b",
}
_SIGNAL_CATEGORIES = {
    MARKETPLACE_SIGNAL:"Cyber threat",
    "Financial theft":"Financial fraud", "Credential compromise":"Data breach",
    "Cloud infrastructure breach":"Cyber threat", "Third-party vendor incident":"Cyber threat",
    "Malicious bot traffic":"Cyber threat", "Unauthorised transactions":"Financial fraud",
}
_COMPILED_SIGNALS = {name: re.compile(pat,re.I) for name,pat in SIGNALS.items()}
def threat_signals(text, *, include_marketplace=False):
    return [name for name, pat in _COMPILED_SIGNALS.items()
            if (name != MARKETPLACE_SIGNAL or include_marketplace) and pat.search(text)]

def signal_categories(signals):
    return {_SIGNAL_CATEGORIES[s] for s in signals}

def search_bank_name(query):
    for bank,aliases in BANK_ALIASES.items():
        if any(query.casefold()==alias.casefold() for alias in aliases):
            return bank
    return ""

def finance_context(text):
    return bool(_FINANCE_CONTEXT.search(text))

# Source trust depends on the configured endpoint, not the arbitrary display label.
OFFICIAL_FEEDS = {
    "https://rbi.org.in/pressreleases_rss.xml": "Regulatory publication",
    "https://rbi.org.in/notifications_rss.xml": "Regulatory publication",
    "https://www.rbi.org.in/pressreleases_rss.xml": "Regulatory publication",
    "https://www.rbi.org.in/notifications_rss.xml": "Regulatory publication",
    "https://www.sebi.gov.in/sebirss.xml": "Regulatory publication",
    "https://nsearchives.nseindia.com/content/RSS/Online_announcements.xml": "Exchange filing lead",
    "https://archives.nseindia.com/content/RSS/Online_announcements.xml": "Exchange filing lead",
    "https://www.bseindia.com/data/xml/announcements.xml": "Exchange filing lead",
}
HEADLINE_HOSTS = {
    "www.bleepingcomputer.com", "bleepingcomputer.com", "bfsi.economictimes.indiatimes.com",
    "economictimes.indiatimes.com", "rbi.org.in", "www.rbi.org.in", "www.sebi.gov.in",
    "nsearchives.nseindia.com", "archives.nseindia.com", "www.bseindia.com",
    "cert-in.org.in", CERT_HOST,
}
def headline(text):
    # Only bounded public publisher headlines; redact obvious identifiers and do
    # not retain URLs, logs, raw messages or suspected credentials.
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"https?://\S+|\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b", "[redacted]", text)
    text = re.sub(r"\b(?:\d[ -]?){9,}\d\b", "[redacted]", text)
    text = re.sub(r"\b(?:password|passcode|api[_ -]?key|token|secret)\s*[:=]\s*\S+", "[redacted]", text, flags=re.I)
    text = re.sub(r"\b[A-Za-z0-9_-]{32,}\b", "[redacted]", text)
    return text[:240]

class _TextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts=[]
        self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style"): self.skip+=1
        elif not self.skip and tag in ("br","p","div","li","tr","td"): self.parts.append("\n")
    def handle_endtag(self,tag):
        if tag in ("script","style"): self.skip=max(0,self.skip-1)
        elif not self.skip and tag in ("p","div","li","tr","td"): self.parts.append("\n")
    def handle_data(self,data):
        if not self.skip: self.parts.append(re.sub(r"\s+"," ",data))

_CERT_MARKER=re.compile(r"CERT[- ]In\s+Advisory\s+(CIAD-\d{4}-\d{4,6})",re.I)
_CERT_DATE=re.compile(r"^\s*\(\s*([A-Za-z]+\s+\d{1,2},\s+\d{4})\s*\)\s*")
def parse_cert_index(blob):
    """Extract only identity/date/title metadata from the official list.
    No following links, no downloading documents and no raw body persistence."""
    parser=_TextParser()
    parser.feed(blob.decode("utf-8",errors="replace"))
    text=" ".join(parser.parts)
    markers=list(_CERT_MARKER.finditer(text))
    rows=[]
    for pos,marker in enumerate(markers):
        segment=text[marker.end():markers[pos+1].start() if pos+1<len(markers) else len(text)].strip()
        date=_CERT_DATE.match(segment)
        if not date:
            continue
        try: published=dt.datetime.strptime(date.group(1),"%B %d, %Y").replace(tzinfo=dt.timezone.utc).isoformat(timespec="seconds")
        except ValueError: continue
        title=segment[date.end():].strip().split("\n",1)[0].strip()
        # Reject implausible list fragments / global navigation.
        if not 5<=len(title)<=500:
            continue
        code=marker.group(1).upper()
        link=f"https://{CERT_HOST}/s2cMainServlet?VLCODE={code}&pageid=PUBVLNOTES02"
        rows.append((code,title,link,published,"",None,False,headline(title)))
    if not rows:
        raise ValueError("CERT-In advisory index format changed or no entries were returned.")
    return rows[:250]

RECOMMENDED_SOURCES = (
    ("rss", "RBI press releases", "https://rbi.org.in/pressreleases_rss.xml", "india"),
    ("rss", "RBI notifications", "https://rbi.org.in/notifications_rss.xml", "india"),
    ("rss", "NSE corporate announcements", "https://nsearchives.nseindia.com/content/RSS/Online_announcements.xml", "india"),
    ("rss", "BSE corporate announcements", "https://www.bseindia.com/data/xml/announcements.xml", "india"),
    ("rss", "SEBI announcements", "https://www.sebi.gov.in/sebirss.xml", "india"),
    ("rss", "ET BFSI news", "https://bfsi.economictimes.indiatimes.com/rss/lateststories", "global"),
    ("cert-in", "CERT-In / CSIRT-Fin advisories", CERT_INDEX, "india"),
)
def recommended_source_lines():
    return [" | ".join(row) for row in RECOMMENDED_SOURCES]
