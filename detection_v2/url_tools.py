import socket
import time
import re
from typing import Union
from urllib.parse import urlparse
import requests
from ipaddress import ip_address, ip_network

from detection_v2.brands import BRANDS


_IP_CACHE: dict[str, str | None] = {}
_DOMAIN_AGE_CACHE: dict[str, int | None] = {}


def lexical_features(url: str) -> dict:
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    
    full_path = path + query
    
    has_ip_host = _is_ip_hostname(hostname)
    has_at_symbol = "@" in url
    digit_ratio = _calculate_digit_ratio(hostname)
    subdomain_count = _count_subdomains(hostname)
    path_length = len(full_path)
    is_shortener = _is_url_shortener(hostname)
    https_in_path = "https" in full_path.lower()
    suspicious_tld = _is_suspicious_tld(hostname)
    
    return {
        "has_ip_host": has_ip_host,
        "has_at_symbol": has_at_symbol,
        "digit_ratio": digit_ratio,
        "subdomain_count": subdomain_count,
        "path_length": path_length,
        "is_shortener": is_shortener,
        "https_in_path": https_in_path,
        "suspicious_tld": suspicious_tld,
    }


def _is_ip_hostname(hostname: str) -> bool:
    try:
        parts = hostname.split(".")
        if len(parts) == 4:
            all_numeric = all(p.isdigit() for p in parts)
            if all_numeric:
                return all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        pass
    return False


def _calculate_digit_ratio(text: str) -> float:
    if not text:
        return 0.0
    digits = sum(c.isdigit() for c in text)
    return digits / len(text)


def _count_subdomains(hostname: str) -> int:
    parts = hostname.split(".")
    if len(parts) <= 2:
        return 0
    return len(parts) - 2


def _is_url_shortener(hostname: str) -> bool:
    shorteners = {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "shorturl.at",
        "is.gd", "v.gd", "ow.ly", "rb.gy", "ow.lv", "t.co", "lnkd.in",
        "bit.do", "ad.gs", "q.gs", "soo.gd", "redir.ec", "t.me", "telegram.me",
        "cutt.ly",
    }
    return hostname.lower() in shorteners


def _is_suspicious_tld(hostname: str) -> bool:
    suspicious = {
        ".xyz", ".top", ".click", ".link", ".work", ".win", ".vip",
        ".space", ".tech", ".online", ".club", ".site", ".live",
        ".download", ".stream", ".ga", ".cf", ".gq", ".tk", ".pw",
        ".cc", ".su", ".by", ".cz", ".ru", ".cn", ".ir", ".kr", ".vn"
    }
    hostname_lower = hostname.lower()
    for tld in suspicious:
        if hostname_lower.endswith(tld):
            return True
    return False


def levenshtein(a: str, b: str) -> int:
    if not a:
        return len(b)
    if not b:
        return len(a)
    
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if a[i - 1] == b[j - 1]:
                dp[i][j] = dp[i - 1][j - 1]
            else:
                dp[i][j] = 1 + min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1])
    
    return dp[m][n]


def brand_impersonation(domain: str, brands: dict) -> list[dict]:
    domain_lower = domain.lower().strip()
    
    if domain_lower in _get_all_brand_domains_lower(brands):
        return []
    
    domain_no_tld = _remove_tld(domain_lower)
    
    matches = []
    for brand_name, brand_domains in brands.items():
        for brand_domain in brand_domains:
            brand_domain_lower = brand_domain.lower()
            brand_no_tld = _remove_tld(brand_domain_lower)
            
            distance = levenshtein(domain_no_tld, brand_no_tld)
            if distance <= 2:
                matches.append({
                    "brand": brand_name,
                    "distance": distance,
                    "domain": domain
                })
                break
            
            if brand_no_tld in domain_no_tld:
                suffix_part = domain_no_tld.replace(brand_no_tld, "")
                if suffix_part:
                    suffix_words = re.split(r"[-_.]+", suffix_part)
                    if len(suffix_words) > 1 or (len(suffix_words) == 1 and suffix_words[0]):
                        matches.append({
                            "brand": brand_name,
                            "distance": 0,
                            "domain": domain
                        })
                        break
    
    return matches


def _get_all_brand_domains_lower(brands: dict) -> set[str]:
    domains = set()
    for domain_list in brands.values():
        for d in domain_list:
            domains.add(d.lower())
    return domains


def _remove_tld(domain: str) -> str:
    parts = domain.split(".")
    multi_part_tlds = {"com.tn", "gov.tn", "nat.tn", "com.tr", "co.uk", "org.uk", "net.uk"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in multi_part_tlds:
        return ".".join(parts[:-2])
    if len(parts) >= 2:
        return ".".join(parts[:-1])
    return domain


def domain_age_days(domain: str) -> int | None:
    if domain in _DOMAIN_AGE_CACHE:
        return _DOMAIN_AGE_CACHE[domain]
    
    try:
        response = requests.get(f"https://rdap.org/domain/{domain}", timeout=5)
        response.raise_for_status()
        data = response.json()
        
        registration_date = _extract_registration_date(data)
        if registration_date:
            days = _calculate_days_since(registration_date)
            _DOMAIN_AGE_CACHE[domain] = days
            return days
        
        _DOMAIN_AGE_CACHE[domain] = None
        return None
    except Exception:
        _DOMAIN_AGE_CACHE[domain] = None
        return None


def _extract_registration_date(data: dict) -> str | None:
    # Standard RDAP (RFC 9083) puts the date in events[].
    for event in data.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            date = event.get("eventDate")
            if isinstance(date, str):
                return date
    # Fallback for non-standard responses.
    for entity in data.get("entities", []):
        for vcard in entity.get("vcardXml", []):
            if "dn" in vcard:
                continue
            for prop in vcard:
                if prop[0] == "created":
                    return prop[1] if isinstance(prop[1], str) else None
    return None


def _calculate_days_since(date_str: str) -> int:
    try:
        from datetime import datetime
        date_formats = [
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d",
        ]
        for fmt in date_formats:
            try:
                reg_date = datetime.strptime(date_str[:10], fmt if "%Y-%m-%d" in fmt else "%Y-%m-%d")
                delta = datetime.now() - reg_date
                return delta.days
            except ValueError:
                continue
        return None
    except Exception:
        return None


def resolve_domain_ip(domain: str) -> str | None:
    if domain in _IP_CACHE:
        return _IP_CACHE[domain]
    
    try:
        ip = socket.gethostbyname(domain)
        _IP_CACHE[domain] = ip
        return ip
    except Exception:
        _IP_CACHE[domain] = None
        return None


def is_ip_in_ranges(ip: str, ip_ranges: Union[list[str], set[str]]) -> bool:
    try:
        ip_obj = ip_address(ip)
    except ValueError:
        return False
    
    ranges = list(ip_ranges) if isinstance(ip_ranges, set) else ip_ranges
    
    for range_item in ranges:
        range_item = range_item.strip()
        if not range_item or range_item.startswith("#"):
            continue
        
        try:
            network = ip_network(range_item, strict=False)
            if ip_obj in network:
                return True
        except ValueError:
            continue
    
    return False


def load_ip_ranges(path: str) -> set[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            ranges = set()
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                ranges.add(line)
            return ranges
    except FileNotFoundError:
        return set()
    except Exception:
        return set()


def load_feed(path: str) -> set[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            domains = set()
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                domains.add(line)
            return domains
    except FileNotFoundError:
        return set()
    except Exception:
        return set()


PHISH_DOMAIN_CACHE: set[str] | None = None


def _load_phish_domains_cache(path: str = "detection_v2/data/phish_domains.txt") -> set[str]:
    global PHISH_DOMAIN_CACHE
    if PHISH_DOMAIN_CACHE is not None:
        return PHISH_DOMAIN_CACHE
    
    try:
        with open(path, "r", encoding="utf-8") as f:
            domains = set()
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                domains.add(line.lower())
            PHISH_DOMAIN_CACHE = domains
            return domains
    except FileNotFoundError:
        PHISH_DOMAIN_CACHE = set()
        return set()
    except Exception:
        PHISH_DOMAIN_CACHE = set()
        return set()


def in_feed(domain: str, path: str = "detection_v2/data/phish_domains.txt") -> bool:
    domain_lower = domain.lower().strip()
    phish_domains = _load_phish_domains_cache(path)
    return domain_lower in phish_domains
