import re
import idna
import tldextract


URL_SCHEMES = r"https?://"
WWW_PREFIX = r"www\."
IP_PATTERN = r"\d{1,3}(?:\.\d{1,3}){3}"
SUBDOMAIN = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
TLDS = r"(?:com|net|org|io|go|ly|tinyurl|co|uk|de|fr|edu|gov|mil|int|info|biz|me|tv|cc|us|ca|jp|cn|ru|br|au|nl|be|ch|at|se|no|dk|fi|pl|es|it|gr|tr|in|sg|my|th|vn|id|ph|hk|tw|nz)"
SHORTENER_DOMAINS = r"(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly)"
PATH_PATTERN = r"(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?"

URL_SCHEME_PATTERN = r"(?:" + URL_SCHEMES + r")?"
DOMAIN_PART = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"

PATH_PATTERN = r"(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?"

URL_REGEX = re.compile(
    r"(?:" + URL_SCHEME_PATTERN + r")?" +
    r"(?:" +
        SHORTENER_DOMAINS + r"(?::\d+)?" + PATH_PATTERN +
        r"|" +
        IP_PATTERN + r"(?::\d+)?" + PATH_PATTERN +
        r"|" +
        WWW_PREFIX + r"(?:" + DOMAIN_PART + TLDS + r")(?::\d+)?" + PATH_PATTERN +
        r"|" +
        DOMAIN_PART + TLDS + r"(?::\d+)?" + PATH_PATTERN +
    r")",
    re.IGNORECASE
)


def extract_urls(body: str) -> list[str]:
    matches = URL_REGEX.findall(body)
    valid_urls = []
    for match in matches:
        if match.lower().startswith(("http://", "https://")):
            valid_urls.append(match)
        elif match.lower().startswith("www."):
            valid_urls.append("http://" + match)
        elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", match):
            valid_urls.append("http://" + match)
        elif re.match(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", match, re.IGNORECASE):
            valid_urls.append("http://" + match)
    return valid_urls


def normalize_domain(url: str) -> str:
    if not re.match(r"^[a-zA-Z0-9-]+\.[a-zA-Z]{2,}", url):
        if not url.lower().startswith(("http://", "https://")):
            url = "http://" + url
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    extracted = tldextract.extract(url)
    registrable = extracted.top_domain_under_public_suffix
    if not registrable:
        registrable = extracted.domain
    try:
        registrable = idna.decode(registrable.encode("ascii"))
    except (idna.IDNAError, UnicodeError):
        pass
    registrable = registrable.lower()
    if registrable.startswith("www."):
        registrable = registrable[4:]
    return registrable


def looks_homoglyph(domain: str) -> bool:
    normalized = domain
    try:
        normalized = idna.decode(domain.encode("ascii"))
    except (idna.IDNAError, UnicodeError):
        pass
    normalized = normalized.lower()
    for char in normalized:
        code_point = ord(char)
        if code_point > 127:
            return True
    return False
