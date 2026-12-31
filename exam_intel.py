"""Bounded India exam-integrity classification. No message bodies or attachments are retained."""
import re
import unicodedata

REVISION = "exam-1.7.0"
CATEGORY = "Exam paper leak"
# Specific Indian examination names establish India relevance without a country word.
EXAMS = {
    "NEET": r"neet(?:[- /]?(?:ug|pg|mds|ss))?|नीट",
    "JEE": r"jee(?:[- ]?(?:main|advanced|adv))?|joint entrance exam(?:ination)?|जेईई",
    "UGC NET": r"ugc[- ]?(?:net|exam)|यूजीसी\s*(?:नेट|परीक्षा)",
    "CSIR NET": r"csir[- ]?(?:ugc[- ]?)?net|सीएसआईआर\s*नेट",
    "CUET": r"cuet(?:[- ]?(?:ug|pg))?|common university entrance test",
    "UPSC": r"upsc|civil services exam(?:ination)?|संघ लोक सेवा आयोग|यूपीएससी",
    "NDA / CDS / CAPF": r"nda|cds|capf|combined defence services",
    "SSC": r"ssc(?:[- ]?(?:cgl|chsl|mts|gd|cpo|stenographer|je))?|staff selection commission|एसएससी",
    "Railway recruitment": r"rrb(?:[- ]?(?:ntpc|alp|je|group d|technician))?|rrc|railway recruitment|रेलवे\s*(?:भर्ती|परीक्षा)",
    "Bank recruitment": r"ibps|sbi\s*(?:po|clerk|ja|so|exam)|rbi\s*(?:grade b|assistant|exam)|bank(?:ing)? recruitment",
    "GATE / CAT / other entrance": r"gate exam|gate\s*20\d\d|cat exam|clat|ailet|mat exam|xat|cmat|nimcet|jam exam|aiims|ini[- ]cet|nift|nid exam|nmat|snap exam|cet exam|viteee|bitsat|mht[- ]cet|kcet|wbjee|comedk",
    "Teacher eligibility / recruitment": r"ctet|tet exam|reet|uptet|btet|stet|htet|aptet|tntet|ktet|assam tet|teacher recruitment|शिक्षक\s*भर्ती",
    "State PSC": r"(?:apsc|appsc|arpsc|bpsc|uppsc|upsssc|rpsc|rssb|rsmssb|mp psc|mppsc|mpsc|gpsc|hpsc|hpssc|hppsc|jkpsc|jkssb|jpsc|kpsc|kerala psc|cgpsc|opsc|ossc|osssc|wbpsc|tnpsc|tspsc|tgpsc|ukpsc|uksssc|ppsc|spsc|m psc|mpsc|npsc|mpsc manipur|mpsc mizoram|meghalaya psc|manipur psc|mizoram psc|nagaland psc|tripura psc|tpsc|goa psc|sikkim psc|state psc|state public service commission|public service commission|राज्य लोक सेवा आयोग)",
    "State recruitment": r"police recruitment|constable(?: recruit(?:ment)?| exam)|sub inspector exam|patwari|lekhpal|vdo exam|gram sevak|forest guard exam|recruitment board|adre|assam direct recruitment|भर्ती\s*परीक्षा|पुलिस\s*भर्ती|पटवारी",
    "CBSE": r"cbse|central board of secondary education|सीबीएसई",
    "CISCE / ICSE / ISC": r"cisce|icse|isc exam|आईसीएसई",
    "State boards": r"bseb|bihar board|up board|upmsp|rbse|bser|mpbse|msbshse|mahahsscboard|gseb|bseh|pseb|hpbose|hpbose|jkbose|jac board|jac exam|cgbse|ubse|wbbse|wbchse|seba|ahsec|asseb|nbse|mbose|tbse|mbse|bosem|cohsem|bse odisha|chse odisha|bseap|bieap|bsetelangana|tsbie|tgbie|kseab|karnataka board|dhse kerala|kerala board|dge tamil nadu|tamil nadu board|goa board|gbshse|sikkim board|nios|state board|बिहार बोर्ड|यूपी बोर्ड|राजस्थान बोर्ड|बोर्ड\s*परीक्षा",
}
CONTEXT = re.compile(r"\b(?:exam(?:s|ination[s]?)?|question paper|answer key|entrance test|recruitment test|board test|class\s*(?:10|12)|matric(?:ulation)?|intermediate exam|higher secondary|secondary school certificate|hslc|hssc|hsc exam)\b|परीक्षा|एग्जाम|प्रश्न\s*पत्र|सवाल\s*पत्र|পরীক্ষা|প্ৰশ্নকাকত|পরীক্ষার|परीक्षा|పరీక్ష|தேர்வு|പരീക്ഷ|પરીક્ષા|ਪ੍ਰੀਖਿਆ|ପରୀକ୍ଷା|امتحان", re.I)
LEAK = re.compile(
    r"\b(?:paper[s]?|question[s]?(?: paper[s]?)?|exam(?:ination)? paper[s]?|answer key[s]?)\s*(?:(?:was|were|is|are|has been|have been|got|allegedly|suspected|reportedly)\s+){0,4}(?:leak(?:ed|s|age|ing)?|out\b|stolen|compromised|for sale|sold)\b"
    r"|\b(?:leak(?:ed|age|ing)?|stolen|compromised)\s+(?:of\s+)?(?:the\s+)?(?:exam(?:ination)?(?: paper)?|question paper|answer key|paper)\b"
    r"|\b(?:exam(?:ination)? (?:leak|fraud|scam|malpractice|cheating|rigging)|paper leak(?:age)?|paper out|paper leak scam|answer key leak|question paper leak|solver gang|proxy candidate|exam impersonation|leaked paper|paper leak news)\b"
    r"|(?:पेपर|प्रश्न\s*पत्र|प्रश्नपत्र|उत्तर\s*कुंजी|आंसर\s*की)\s*(?:ली[कखग]|लिक|आउट|चोरी|बेच|फुट)|परीक्षा\s*(?:में\s*)?(?:धांधली|घोटाला|गड़बड़ी|फर्जीवाड़ा|नकल)|सॉल्वर\s*गैंग"
    r"|\b(?:paper|pepar|papar)\s*(?:lik|leek|leak|out)\b|প্রশ্নপত্র\s*(?:ফাঁস|ফাস)|প্ৰশ্নকাকত\s*(?:ফাদিল|ফাঁস)|प्रश्नपत्रिका\s*फुट|પેપર\s*લીક|ਪੇਪਰ\s*ਲੀਕ|வினாத்தாள்\s*கசிவு|ప్రశ్నపత్రం\s*లీక్|ചോദ്യപേപ്പർ\s*ചോർച്ച|ପ୍ରଶ୍ନପତ୍ର\s*ଲିକ|پرچہ\s*لیک", re.I)
CANCEL = re.compile(r"\b(?:exam(?:ination)? (?:was |has been )?cancel(?:led|ed)|cancel(?:lation|led|ed) (?:of )?(?:the )?exam|re[- ]exam(?:ination)? ordered)\b|परीक्षा\s*(?:रद्द|निरस्त)",re.I)
DENIAL = re.compile(r"\b(?:no (?:exam |question )?paper leak|not leaked|not a leak|fake (?:paper leak|leak claim)|(?:denies|denied|debunks|debunked) (?:the )?(?:paper leak|leak claim)|leak (?:rumou?r|hoax) (?:debunked|false))\b|(?:पेपर|प्रश्नपत्र)\s*लीक\s*(?:नहीं|की खबर फर्जी)|फर्जी\s*(?:पेपर\s*लीक|खबर)",re.I)
SELL = re.compile(r"\b(?:for sale|buy now|dm (?:me|for)|inbox (?:me|for)|payment required|guaranteed paper|100% real paper|download (?:the )?(?:leaked|actual) (?:paper|answer key)|leak(?:ed)? (?:paper|answer key) (?:pdf|file|link)|answer key for sale|paper sold|contact.*(?:whatsapp|telegram))\b|पेपर\s*(?:खरीद|बेच)|(?:लीक|आउट)\s*(?:पीडीएफ|pdf)|पैसे\s*(?:भेज|दो)",re.I)
ACTION = re.compile(r"\b(?:police|arrest(?:ed|s)?|investigat(?:ion|es|ed)|fir|probe|court|official statement|press release|chargesheet|cbi)\b|गिरफ्तार|पुलिस|जांच|एफआईआर|आधिकारिक", re.I)
NEWS = re.compile(r"\b(?:news|report(?:s|ed)?|alleg(?:ed|ation|ations)|claim(?:s|ed)?|official|investigat(?:ion|ed)|police|arrest(?:ed|s)?|denied|denies|probe|court|fir)\b|खबर|रिपोर्ट|आरोप|दावा|जांच|पुलिस|गिरफ्तार|समाचार",re.I)
INDIA_HINT = re.compile(r"\b(?:india|indian|nta|bihar|assam|guwahati|delhi|rajasthan|uttar pradesh|haryana|punjab|maharashtra|odisha|gujarat|karnataka|kerala|telangana|andhra pradesh|west bengal|tamil nadu|jharkhand|chhattisgarh|madhya pradesh|uttarakhand|himachal pradesh|jammu|tripura|manipur|mizoram|meghalaya|nagaland|goa|sikkim|arunachal pradesh)\b|भारत|भारतीय|बिहार|असम|दिल्ली|राजस्थान|उत्तर प्रदेश|मध्य प्रदेश|पंजाब|हरियाणा",re.I)
QUERIES = (
    "paper leak news", "exam paper leak", "question paper leak", "exam fraud news",
    "NEET paper leak", "JEE paper leak", "UGC NET paper leak", "UPSC paper leak",
    "PSC paper leak", "SSC paper leak", "railway exam paper leak", "board exam paper leak",
    "recruitment paper leak", "परीक्षा पेपर लीक", "प्रश्नपत्र लीक", "परीक्षा धांधली",
    "प्रश्नपত্র ফাঁস", "প্ৰশ্নকাকত ফাদিল", "परीक्षा पेपर फुट", "పరీక్ష పేపర్ లీక్",
    "வினாத்தாள் கசிவு", "પેપર લીક", "ਪ੍ਰੀਖਿਆ ਪੇਪਰ ਲੀਕ",
)

def normalize(text):
    text = unicodedata.normalize("NFKC", str(text or "")).casefold()
    text = re.sub(r"[\u200b-\u200d\ufeff]", "", text)
    text = re.sub(r"[_#–—-]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()

_PATTERNS = {name: re.compile(r"(?<!\w)(?:" + pattern + r")(?!\w)", re.I) for name, pattern in EXAMS.items()}

def match(text, scope="global", india_hint=False):
    text = normalize(text)
    exams = [name for name, regex in _PATTERNS.items() if regex.search(text)]
    if not (LEAK.search(text) or (CANCEL.search(text) and ACTION.search(text))):
        return None
    if not (exams or CONTEXT.search(text)):
        # Generic paper/news leaks are not exam events.
        return None
    if not (exams or india_hint or INDIA_HINT.search(text) or scope == "india"):
        return None
    denied = bool(DENIAL.search(text))
    offer = bool(SELL.search(text))
    status = ("Denial / possible hoax report" if denied else
              "Potential illicit solicitation" if offer else
              "Reported investigation / official action" if ACTION.search(text) else
              "Reported allegation")
    return {"exams": exams or ["Indian examination (unspecified)"], "status": status,
            "priority": "Review" if denied else "High",
            "reference_ok": bool(NEWS.search(text) and not offer)}
