"""THIQA smishing detector: text model + link analysis + correlation with SIM swap."""
import re, unicodedata
from urllib.parse import urlsplit

# Starter lists. VERIFY every official domain with the owner before relying on it.
OFFICIAL = {"poste.tn","ooredoo.tn","orange.tn","tunisietelecom.tn","bct.gov.tn","ancs.tn",
            "intt.tn","finances.gov.tn","biat.com.tn","attijaribank.com.tn","tunisie.gov.tn",
            "cnss.tn","steg.com.tn","sonede.com.tn","edu.tn"}
BRANDS = ["poste","edinar","d17","tunpay","biat","attijari","amenbank","stb","bna","uib",
          "ooredoo","orange","tunisietelecom","steg","sonede","cnss","cnam","amende","mukhalafa"]
SHORTENERS = {"bit.ly","is.gd","cutt.ly","tinyurl.com","bit.do","rb.gy","t.ly","t.co","rebrand.ly","wa.me"}
TLD = r"(?:tn|com|net|org|info|xyz|top|online|site|click|live|shop|icu|vip|cc|me|ly|co|gd|io|app|link)"
URL_RE = re.compile(rf"(?:https?://[^\s<>\"]+|\b(?:[a-z0-9\u0430-\u04ff-]+\.)+{TLD}\b(?:/[^\s<>\"]*)?)", re.I)

def normalize(text):
    """Mask links and numbers so the model cannot learn dataset-specific artefacts."""
    t = unicodedata.normalize("NFKC", str(text)).lower()
    t = re.sub(r"<[a-z_]+>", " _ent_ ", t)            # anonymisation tags (IMC25)
    t = URL_RE.sub(" _url_ ", t)
    t = re.sub(r"[\u064b-\u065f\u0640]", "", t)        # Arabic diacritics, tatweel
    t = re.sub(r"[أإآ]", "ا", t).replace("ى", "ي")
    t = re.sub(r"\b\d+\b", " _num_ ", t)               # keeps arabizi such as 3andek, 9bal
    return re.sub(r"\s+", " ", t).strip()

def analyze_url(url):
    u = url.rstrip(".,;!)")
    host = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower()
    if any(host == d or host.endswith("." + d) for d in OFFICIAL):
        return {"host": host, "score": 0.0, "reasons": ["official domain"]}
    score, why = 0.25, ["domain not on official list"]
    flat = re.sub(r"[-.]", "", host.translate(str.maketrans("01", "ol")))
    hit = [b for b in BRANDS if (b in flat if len(b) > 3 else b in re.split(r"[-.]", host))]
    if hit: score += 0.5; why.append("imitates " + ", ".join(hit))
    if not host.endswith(".tn"): score += 0.1; why.append("not .tn")
    if host in SHORTENERS: score += 0.3; why.append("URL shortener")
    if "xn--" in host or not host.isascii(): score += 0.5; why.append("lookalike characters")
    if re.fullmatch(r"[\d.]+", host): score += 0.5; why.append("raw IP address")
    if host.split(".")[-1] in {"online","top","site","click","info","xyz","icu","vip","shop","live"} and score < 1.0:
        score = min(1.0, score + 0.2); why.append("high-risk ending")
    return {"host": host, "score": min(score, 1.0), "reasons": why}

def score_sms(text, model=None, foreign_sender=False):
    links = [analyze_url(u) for u in URL_RE.findall(text)]
    url_score = max((l["score"] for l in links), default=0.0)
    p_text = float(model.predict_proba([normalize(text)])[0, 1]) if model else 0.0
    risk = 0.4 * p_text + 0.6 * url_score
    if foreign_sender and links: risk = min(1.0, risk + 0.15)
    if not links: risk = 0.6 * p_text
    verdict = "block" if risk >= 0.65 else "warn" if risk >= 0.40 else "allow"
    return {"verdict": verdict, "risk": round(risk, 2), "p_text": round(p_text, 2), "links": links}

def correlate(events, window_s=3600, burst=3):
    """events: dicts {t, msisdn, type} with type in smishing|sim_swap|otp (t in seconds)."""
    incidents = []
    for msisdn in {e["msisdn"] for e in events}:
        ev = sorted((e for e in events if e["msisdn"] == msisdn), key=lambda e: e["t"])
        for s in (e for e in ev if e["type"] == "sim_swap"):
            otps = [e for e in ev if e["type"] == "otp" and 0 <= e["t"] - s["t"] <= window_s]
            lure = any(e["type"] == "smishing" and 0 <= s["t"] - e["t"] <= 7 * 86400 for e in ev)
            if len(otps) >= burst:
                incidents.append({"msisdn": msisdn, "severity": "critical" if lure else "high",
                                  "otp_count": len(otps), "prior_smishing": lure})
    return incidents
