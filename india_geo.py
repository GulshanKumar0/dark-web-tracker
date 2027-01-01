"""Conservative India and regional lead matching; labels indicate relevance, not attribution."""
import re
import unicodedata

REVISION="india-regions-1.8"
ALIASES={
"Andhra Pradesh":("andhra pradesh","amaravati","visakhapatnam","vizag","vijayawada","tirupati","guntur","ఆంధ్రప్రదేశ్"),
"Arunachal Pradesh":("arunachal pradesh","itanagar","अरुणाचल प्रदेश"),
"Assam":("assam","guwahati","gauhati","dispur","dibrugarh","silchar","jorhat","অসম","असम"),
"Bihar":("bihar","patna","gaya","muzaffarpur","bhagalpur","samastipur","दरभंगा","बिहार","पटना"),
"Chhattisgarh":("chhattisgarh","chattisgarh","raipur","bilaspur","durg","छत्तीसगढ़"),
"Goa":("goa","panaji","panjim","margao","गोवा"),
"Gujarat":("gujarat","ahmedabad","surat","vadodara","rajkot","gandhinagar","ગુજરાત"),
"Haryana":("haryana","gurugram","gurgaon","faridabad","panipat","karnal","rohtak","हरियाणा"),
"Himachal Pradesh":("himachal pradesh","shimla","dharamshala","mandi","हिमाचल प्रदेश"),
"Jharkhand":("jharkhand","ranchi","jamshedpur","dhanbad","bokaro","झारखंड"),
"Karnataka":("karnataka","bengaluru","bangalore","mysuru","mysore","mangaluru","hubballi","ಕರ್ನಾಟಕ"),
"Kerala":("kerala","thiruvananthapuram","trivandrum","kochi","cochin","kozhikode","thrissur","കേരളം"),
"Madhya Pradesh":("madhya pradesh","bhopal","indore","jabalpur","gwalior","ujjain","मध्य प्रदेश"),
"Maharashtra":("maharashtra","mumbai","bombay","pune","nagpur","nashik","thane","औरंगाबाद","महाराष्ट्र"),
"Manipur":("manipur","imphal","मणिपुर"),
"Meghalaya":("meghalaya","shillong","tura","मेघालय"),
"Mizoram":("mizoram","aizawl","मिजोरम"),
"Nagaland":("nagaland","kohima","dimapur","नागालैंड"),
"Odisha":("odisha","orissa","bhubaneswar","cuttack","rourkela","puri","ଓଡ଼ିଶା"),
"Punjab":("punjab","ludhiana","amritsar","jalandhar","patiala","ਪੰਜਾਬ"),
"Rajasthan":("rajasthan","jaipur","jodhpur","udaipur","kota","ajmer","राजस्थान"),
"Sikkim":("sikkim","gangtok","सिक्किम"),
"Tamil Nadu":("tamil nadu","tamilnadu","chennai","madras","coimbatore","madurai","tiruchirappalli","தமிழ்நாடு"),
"Telangana":("telangana","hyderabad","warangal","karimnagar","తెలంగాణ"),
"Tripura":("tripura","agartala","ত্রিপুরা"),
"Uttar Pradesh":("uttar pradesh","lucknow","noida","greater noida","ghaziabad","kanpur","varanasi","prayagraj","allahabad","agra","meerut","उत्तर प्रदेश"),
"Uttarakhand":("uttarakhand","uttaranchal","dehradun","haridwar","nainital","उत्तराखंड"),
"West Bengal":("west bengal","kolkata","calcutta","howrah","siliguri","durgapur","পশ্চিমবঙ্গ"),
"Andaman and Nicobar Islands":("andaman and nicobar","andaman & nicobar","port blair","sri vijaya puram","अंडमान"),
"Chandigarh":("chandigarh","चंडीगढ़"),
"Dadra and Nagar Haveli and Daman and Diu":("dadra and nagar haveli","daman and diu","silvassa","दादरा और नगर हवेली"),
"Delhi":("delhi","new delhi","दिल्ली"),
"Jammu and Kashmir":("jammu and kashmir","jammu & kashmir","jammu","srinagar","जम्मू और कश्मीर"),
"Ladakh":("ladakh","leh","kargil","लद्दाख"),
"Lakshadweep":("lakshadweep","kavaratti","लक्षद्वीप"),
"Puducherry":("puducherry","pondicherry","पुदुचेरी"),
}
REGIONS=tuple(ALIASES)
def pattern(words):
    return re.compile(r"(?<!\w)(?:"+"|".join(re.escape(x) for x in sorted(words,key=len,reverse=True))+r")(?!\w)",re.I)
PATTERNS={k:pattern(v) for k,v in ALIASES.items()}
COUNTRY=pattern(("india","indian","indians","bharat","hindustan","भारत","भारतीय","हिंदुस्तान","ভারত","ভাৰত","இந்தியா","భారతదేశం","cert-in","certin","nciipc"))
FOREIGN=pattern(("pakistan","pakistani","lahore","karachi","islamabad","rawalpindi","sindh","bangladesh","dhaka","nepal","kathmandu"))
AMBIGUOUS={"Punjab","Telangana"}
def regions(text):
    text=unicodedata.normalize("NFKC",text).replace("–"," ").replace("—"," ")
    country=bool(COUNTRY.search(text))
    result=["India"] if country else []
    foreign=bool(FOREIGN.search(text))
    for k,p in PATTERNS.items():
        if p.search(text):
            if foreign and not country and k in AMBIGUOUS and not pattern(tuple(v for v in ALIASES[k] if v not in ("punjab","hyderabad"))).search(text):
                continue
            result.append(k)
    if re.search(r"\b(?:delhi|noida|gurgaon|gurugram|ghaziabad|delhi ncr)\b",text,re.I):
        result.append("Delhi NCR")
    return result
