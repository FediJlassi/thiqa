"""Fuse the allowlist, URL evidence and the text model into one verdict."""

import re
import unicodedata
from urllib.parse import urlparse, urlsplit

import tldextract

from detection_v2 import url_tools
from detection_v2.brands import BRANDS, GOV_ALLOWLIST
from detection_v2.extractor import extract_urls
from detection_v2.text_model import predict_proba

TEXT_BLOCK = 0.95
TEXT_WARN = 0.70
URL_TEXT_WARN = 0.55  # used when a non-official URL is present
SOFT_STRENGTH = 0.70
YOUNG_DAYS = 30

# Bundled public suffix list snapshot only: never fetches over the network.
_PSL = tldextract.TLDExtract(suffix_list_urls=())

# extractor.extract_urls knows few TLDs (no .tn, no .xyz) and truncates
# "stb.com.tn" to "stb.com", so the security gate needs its own, broader scan.
_SCHEME_URL_RE = re.compile(
    r"[a-z][a-z0-9+.-]*://"
    r"[^\s/\\?#<>\"'،؛]+"  # authority, including any user@ part
    r"(?:(?!https?://)[^\s<>\"'،؛])*",
    re.IGNORECASE,
)
_BARE_URL_RE = re.compile(
    r"(?<![\w.-])"
    r"(?P<host>(?:[\w-]+\.)+(?:xn--[a-z0-9-]+|[a-z]{2,}|[^\W\d_a-z]{2,}))(?![a-z0-9_-])"
    r"(?P<rest>(?::\d+)?(?:[/?#\\][^\s<>\"'،؛]*)?)",
    re.IGNORECASE,
)
_IP_URL_RE = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)(?::\d+)?(?:[/?#][^\s<>\"'،؛]*)?"
)
_TRAILING = ".,;:!?)]}>»…؟"
_ASCII_HOST_RE = re.compile(r"[a-z0-9_.-]+")
_CREDENTIAL_CLAUSE_SPLIT_RE = re.compile(
    r"[.!?;,\n]+|\b(?:mais|par contre|cependant|لكن|اما|ama|besah|bessah)\b"
)
_CREDENTIAL_TASHKEEL_RE = re.compile("[\u064b-\u065f\u0670]")
_CREDENTIAL_SPACES_RE = re.compile(r"\s+")
_CREDENTIAL_NEGATION_RE = re.compile(
    r"\bne\b.*\b(?:pas|jamais|personne|aucun)\b"
    r"|\bjamais\b|\baucun\s+cas\b"
    r"|لن\s+نطلب|لا\s+(?:تطلب|تشارك|تعط|ترسل)"
    r"|ما\s+(?:تطلبش|تعطيش|تشاركش|تبعثش)"
    r"|\bابدا\b"
    r"|\bma\s+(?:ta3tich|tpartagich|tab3athch|notlobch)\b"
    r"|\bjamais\s+ntalbou\b"
)
_CREDENTIAL_ASK_RE = re.compile(
    r"\b(?:donnez|donne|envoyez|envoie|communiquez|communique|transmettez|"
    r"fournissez|indiquez|saisissez|entrez|dictez|répétez|repetez|"
    r"confirmez|confirme|partagez|partage|tapez|validez|"
    r"ارسل|ابعت|ابعث|اعطني|اعطينا|عطيني|مدلي|قولي|ادخل|دخل|اكد|شارك|"
    r"اكتب|زودنا|عبي|افدنا|"
    r"a3tini|3tini|eb3ath|eb3athli|ab3athli|medli|9olli|goulli|"
    r"da5el|dakhel|ab3at|saisir|confirmi|aked|3abi|partagi|b3ath|kteb)\b"
)
_CREDENTIAL_OBJECT_PRONOUN_RE = re.compile(r"^\s*-?\s*(?:le|la|les)\b")
_CREDENTIAL_TARGET_RE = re.compile(
    r"\b(?:code(?:\s+(?:sms|recu|secret|de\s+verification|pin))?|"
    r"otp|pin|cvv|cvc|mot\s+de\s+passe|mdp|identifiant|"
    r"numero\s+de\s+carte|num\s+de\s+carte|coordonnees\s+bancaires|"
    r"donnees\s+de\s+carte|rib|"
    r"رمز|كود|كلمه\s+السر|كلمه\s+المرور|رقم\s+سري|رقم\s+البطاقه|"
    r"بيانات\s+البطاقه|البطاقه\s+البنكيه|كود\s+سري|"
    r"code\s+bancaire|nmr\s+carte|ra9m\s+el\s+carte|"
    r"kilmet\s+ser|kalmet\s+el\s+serr)\b"
)
_ARABIC_CREDENTIAL_TRANSLATION = str.maketrans({
    "أ": "ا", "إ": "ا", "آ": "ا", "ة": "ه", "ى": "ي", "ـ": "",
})

# Words commonly glued to a brand in look-alike domains ("attt-tn", "postepay").
_SUFFIXES = (
    "tn", "tunisie", "tunisia", "secure", "login", "pay", "paiement", "online",
    "verif", "verify", "info", "service", "services", "client", "bank", "mobile",
    "facture",
)

# TLDs checked for lures on top of url_tools' suspicious list (".info" is not in it).
_LURE_TLDS = (".top", ".site", ".info")
_LURE_KEYWORDS = (
    "login", "secure", "pay", "paiement", "confirm", "verif", "verify",
    "verification", "otp", "token=", "session=",
)


def _normalize_body(body: str) -> str:
    """Undo invisible-character and fullwidth-dot obfuscation."""
    text = unicodedata.normalize("NFKC", body).replace("。", ".")
    text = re.sub("[\u00ad\u200b-\u200d\u2060\ufeff]", "", text)
    return re.sub("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", " ", text)


def _has_credential_otp_ask(body) -> bool:
    if not isinstance(body, str) or not body:
        return False
    text = body.lower()
    text = _CREDENTIAL_TASHKEEL_RE.sub("", text)
    text = text.translate(_ARABIC_CREDENTIAL_TRANSLATION)
    text = _CREDENTIAL_SPACES_RE.sub(" ", text).strip()
    prior_credential_target = False
    for clause in _CREDENTIAL_CLAUSE_SPLIT_RE.split(text):
        clause = clause.strip()
        if not clause:
            continue
        has_target = bool(_CREDENTIAL_TARGET_RE.search(clause))
        if not _CREDENTIAL_NEGATION_RE.search(clause):
            ask_match = _CREDENTIAL_ASK_RE.search(clause)
            if (ask_match and (has_target or (
                    prior_credential_target
                    and _CREDENTIAL_OBJECT_PRONOUN_RE.match(clause[ask_match.end():])
            ))):
                return True
        prior_credential_target = has_target
    return False


def _find_urls(body: str) -> list[str]:
    text = _normalize_body(body)
    found = []

    def take(url):
        url = url.rstrip(_TRAILING)
        found.append(url if "://" in url else "http://" + url)

    def take_scheme(match):
        take(match.group())
        return " "

    def take_bare(match):
        labels = match["host"].split(".")
        trimmed = False
        # "evil.xyz.Merci": drop trailing words until the suffix is a real one.
        while len(labels) > 1 and not _PSL(".".join(labels)).suffix:
            labels.pop()
            trimmed = True
        explicit = match["rest"].startswith("/") or labels[0].lower() == "www"
        if len(labels) > 1 and not trimmed:
            take(match.group())
        elif len(labels) > 1:
            take(".".join(labels))
        elif explicit:
            take(match.group())
        else:
            return match.group()
        return " "

    text = _SCHEME_URL_RE.sub(take_scheme, text)
    text = _BARE_URL_RE.sub(take_bare, text)

    def take_ip(match):
        take(match.group())
        return " "

    text = _IP_URL_RE.sub(take_ip, text)
    # Backstop: whatever the shared extractor still sees in the leftover text.
    found.extend(extract_urls(text))
    return list(dict.fromkeys(found))


def _hostname(url: str) -> str:
    try:
        # Browsers treat "\" as "/", so "evil.com\@poste.tn" goes to evil.com.
        return (urlparse(url.replace("\\", "/")).hostname or "").rstrip(".")
    except ValueError:
        return ""


def _registrable(host: str) -> str:
    parts = _PSL(host)
    if parts.suffix and parts.domain:
        return f"{parts.domain}.{parts.suffix}"
    return host


def _official_domains(brands: dict, gov_allowlist=GOV_ALLOWLIST) -> set[str]:
    # Not brands.get_all_official_domains(): it reads the global BRANDS only.
    official = {d.lower() for domains in brands.values() for d in domains}
    official.update(gov_allowlist)
    return official


def _is_official(url: str, official: set[str]) -> bool:
    host = _hostname(url)
    return bool(_ASCII_HOST_RE.fullmatch(host)) and _registrable(host) in official


def _is_official_sender(sender: str | None, brands: dict, official: set[str]) -> bool:
    # WARNING: raw SMS alphanumeric sender IDs can be spoofed upstream. Callers
    # must pass only sender IDs they have verified, otherwise pass None.
    if not sender:
        return False
    value = sender.strip().lower()
    if value in {name.lower() for name in brands}:
        return True
    host = value.rsplit("@", 1)[-1]
    return bool(_ASCII_HOST_RE.fullmatch(host)) and _registrable(host) in official


def _feed_key(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    return value.removeprefix("www.").rstrip("/")


def _brand_keys(brands: dict) -> set[str]:
    """Brand names (without spaces) and the first label of their domains."""
    keys = set()
    for name, domains in brands.items():
        keys.add(re.sub(r"[^a-z0-9]", "", name.lower()))
        keys.update(
            label for d in domains
            if (label := _PSL(d.lower()).domain) not in {"tunisie", "finances"}
        )
    keys.discard("")
    return keys


def _is_impersonation(domain: str, brands: dict) -> bool:
    name = _PSL(domain).domain
    if not name:
        return False
    tokens = [t for t in re.split(r"[-_]+", name) if t]
    joined = "".join(tokens)

    for key in _brand_keys(brands):
        # Short keys (stb, ati, d17...) must appear exactly, as the name or a token.
        if key == joined or key in tokens:
            return True
        # 3-letter keys: a glued suffix counts only with zero edits ("d17pay").
        if len(key) == 3 and any(joined == key + suffix for suffix in _SUFFIXES):
            return True
        if len(key) < 4:
            continue
        # Edit budget scales with length so that short keys do not match noise.
        budget = 2 if len(key) >= 7 else 1
        if len(key) >= 5 and url_tools.levenshtein(joined, key) <= budget:
            return True
        for suffix in _SUFFIXES:
            if url_tools.levenshtein(joined, key + suffix) <= budget:
                # For 4-letter keys the suffix itself must be intact.
                if len(key) >= 5 or joined.endswith(suffix):
                    return True
    return False


def _has_brand_context(url: str, body: str, brands: dict) -> bool:
    terms = _brand_keys(brands) | {name.lower() for name in brands}
    pattern = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    if not pattern:
        return False
    regex = re.compile(rf"(?<![a-z0-9])(?:{pattern})(?![a-z0-9])", re.IGNORECASE)
    return bool(regex.search(url) or regex.search(body))


def _is_foreign_verified_numeric_sender(sender: str | None, sender_verified: bool) -> bool:
    if sender_verified is not True or not isinstance(sender, str):
        return False
    normalized = re.sub(r"[ \t\r\n\-()]", "", sender)
    if not re.fullmatch(r"(?:\+[0-9]{7,15}|00[0-9]{7,15})", normalized):
        return False
    if normalized.startswith("00"):
        normalized = "+" + normalized[2:]
    return not normalized.startswith("+216")


def _lexical(url: str) -> tuple[bool, int]:
    """Return (is_shortener, number of lexical flags)."""
    try:
        features = url_tools.lexical_features(url.replace("\\", "/"))
    except ValueError:
        return False, 0
    flags = (
        features["has_ip_host"],
        features["has_at_symbol"],
        features["digit_ratio"] > 0.3,
        features["subdomain_count"] >= 3,
        features["path_length"] > 50,
        features["is_shortener"],
        features["https_in_path"],
        features["suspicious_tld"],
    )
    return features["is_shortener"], sum(flags)


def _is_tld_lure(url: str) -> bool:
    """Suspicious TLD plus a credential/payment keyword in host, path or query."""
    url = url.replace("\\", "/")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        suspicious = url_tools.lexical_features(f"http://{host}")["suspicious_tld"]
    except ValueError:
        return False
    if not (suspicious or host.endswith(_LURE_TLDS)):
        return False
    target = f"{host}{parts.path}?{parts.query}".lower()
    return any(keyword in target for keyword in _LURE_KEYWORDS)


def _result(verdict: str, score: float, reasons: list[str]) -> dict:
    return {"verdict": verdict, "score": min(max(score, 0.0), 1.0), "reasons": reasons}


def decide(body: str, sender: str | None, model, feed: set, brands: dict,
           domain_age_fn=None, gov_allowlist=GOV_ALLOWLIST,
           sender_verified=False) -> dict:
    """Return {"verdict": deliver|warn|block, "score": float, "reasons": list[str]}."""
    age_fn = domain_age_fn or url_tools.domain_age_days

    # 1. Official allowlist. With any URL present, the sender is irrelevant.
    official = _official_domains(brands, gov_allowlist)
    urls = _find_urls(body)
    suspects = [u for u in urls if not _is_official(u, official)]
    allowed = not suspects if urls else _is_official_sender(sender, brands, official)
    if allowed:
        return _result("deliver", 0.0, ["official_allowlist"])

    # 2. Hard URL evidence (soft signals are collected in the same pass).
    feed_keys = {_feed_key(entry) for entry in feed} - {""}
    hard, soft = [], []
    strength = 0.0

    # 7. Verified foreign numeric sender claiming a Tunisian brand/institution.
    if _is_foreign_verified_numeric_sender(sender, sender_verified):
        sender_normalized = re.sub(r"[ \t\r\n\-()]", "", sender)
        if sender_normalized.startswith("00"):
            sender_normalized = "+" + sender_normalized[2:]
        if not sender_normalized.startswith("+216") and _has_brand_context("", body, brands):
            soft.append("foreign_sender_tn_brand")
            strength = max(strength, SOFT_STRENGTH)

    ages = {}
    for url in suspects:
        host = _hostname(url)
        domain = _registrable(host) or url
        is_ip = bool(_IP_URL_RE.fullmatch(host))

        if feed_keys & {_feed_key(url), _feed_key(domain), _feed_key(host)}:
            hard.append(f"feed_hit:{domain}")
            strength = max(strength, 1.0)

        # An official domain can reach here via a non-ASCII or odd host only.
        if domain not in official and _is_impersonation(domain, brands):
            hard.append(f"impersonation:{domain}")
            strength = max(strength, 0.95)

        if is_ip:
            if _has_brand_context(url, body, brands):
                hard.append(f"ip_host_brand:{host}")
                strength = max(strength, 0.90)
            else:
                soft.append(f"ip_host:{host}")

        if domain not in ages:
            try:
                ages[domain] = None if is_ip or not host else age_fn(domain)
            except Exception:
                ages[domain] = None
        age = ages[domain]
        if age is not None and age < YOUNG_DAYS:
            if _has_brand_context(url, body, brands):
                hard.append(f"young_domain_brand:{domain}:{age}d")
                strength = max(strength, 0.90)
            else:
                soft.append(f"young_domain:{domain}:{age}d")

        # 4 (collected here, reported after the text model).
        is_shortener, n_flags = _lexical(url)
        if is_shortener:
            soft.append(f"shortener:{domain}")
        if n_flags >= 3:
            soft.append(f"lexical_flags:{domain}:{n_flags}")
        if _is_tld_lure(url):
            soft.append(f"suspicious_tld_lure:{domain}")

    # 3. Text model.
    p = float(predict_proba(model, [body])[0])
    text_warn = URL_TEXT_WARN if suspects else TEXT_WARN
    text_reasons = []
    if p >= TEXT_BLOCK:
        text_reasons.append(f"text_high_risk:{p:.3f}")
    elif p >= text_warn:
        label = "text_suspicious_with_url" if suspects else "text_suspicious"
        text_reasons.append(f"{label}:{p:.3f}")

    # 5. Verdict and score. Text alone, with no URL, never blocks.
    if soft:
        strength = max(strength, SOFT_STRENGTH)
    if _has_credential_otp_ask(body):
        soft.append("credential_otp_ask")
        strength = max(strength, SOFT_STRENGTH)
    if hard:
        verdict = "block"
    elif p >= text_warn or soft:
        verdict = "warn"
    else:
        verdict = "deliver"
    reasons = list(dict.fromkeys(hard + text_reasons + soft)) or ["no_suspicious_signals"]
    return _result(verdict, max(p, strength), reasons)
