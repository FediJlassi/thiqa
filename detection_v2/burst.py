"""Privacy-safe in-memory burst tracking for message clusters."""

from collections import OrderedDict, deque
import hashlib
import re
import threading
import time
from urllib.parse import urlsplit

import tldextract


_URL_RE = re.compile(
    r"""(?ix)
    (?:[a-z][a-z0-9+.-]*://|www\.)[^\s<>"']+
    |
    (?<![\w@.-])(?:[\w-]+\.)+(?:[a-z]{2,}|[^\W\d_]{2,})
    (?::\d+)?(?:[/?#][^\s<>"']*)?
    """
)
_URL_TRAILING = ".,;:!?)]}>»…؟"
_SEPARATOR_RE = re.compile(r"[\s\-().]+")
_PHONE_LIKE_RE = re.compile(r"\+?\d[\d\s()-]{6,}\d?")
_LONG_NUMBER_RE = re.compile(r"\d{4,}")
_ARABIC_MARKS_RE = re.compile("[\u064b-\u065f\u0670\u0640]")
_ARABIC_TRANSLATION = str.maketrans(
    {
        "أ": "ا",
        "إ": "ا",
        "آ": "ا",
        "ة": "ه",
        "ى": "ي",
    }
)
_DIGIT_TRANSLATION = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹",
    "01234567890123456789",
)

# Empty suffix_list_urls keeps tldextract on its bundled snapshot.
_EXTRACT_DOMAIN = tldextract.TLDExtract(suffix_list_urls=())


def hash_recipient(recipient: str | None) -> str | None:
    """Return a stable short hash for a normalized recipient identifier."""
    if not isinstance(recipient, str) or not recipient.strip():
        return None

    normalized = _SEPARATOR_RE.sub("", recipient.strip())
    if normalized.startswith("00"):
        normalized = "+" + normalized[2:]
    if re.fullmatch(r"\+?\d+", normalized):
        normalized = normalized.lstrip("+")
    else:
        normalized = normalized.lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _extract_urls(text: str) -> list[str]:
    found = []
    for match in _URL_RE.finditer(text):
        url = match.group()
        trimmed = url.rstrip(_URL_TRAILING)
        if trimmed:
            found.append(trimmed)
    return found


def _replace_urls(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        value = match.group()
        return "<URL>" + value[len(value.rstrip(_URL_TRAILING)) :]

    return _URL_RE.sub(replace, text)


def _host_from_url(url: str) -> str:
    try:
        parsed = urlsplit(url if "://" in url else "//" + url)
        hostname = parsed.hostname
        if hostname:
            return hostname.rstrip(".").lower()
    except ValueError:
        pass

    authority = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, flags=re.IGNORECASE)
    authority = re.split(r"[/?#]", authority, maxsplit=1)[0].rsplit("@", 1)[-1]
    if authority.startswith("["):
        return authority.partition("]")[0][1:].lower()
    return authority.split(":", 1)[0].rstrip(".").lower()


def _registrable_domain(url: str) -> str:
    host = _host_from_url(url)
    if not host:
        return ""
    parts = _EXTRACT_DOMAIN(host)
    if parts.suffix and parts.domain:
        return f"{parts.domain}.{parts.suffix}".lower()
    return host


def _normalized_domains(
    body: str,
    urls: list[str] | None,
    domains: list[str] | None,
) -> list[str]:
    if domains is not None:
        return sorted({domain.strip().lower() for domain in domains if isinstance(domain, str) and domain.strip()})

    candidates = urls if urls is not None else _extract_urls(body)
    return sorted({domain for url in candidates if (domain := _registrable_domain(url))})


def cluster_key(
    body: str,
    urls: list[str] | None = None,
    domains: list[str] | None = None,
) -> str:
    """Hash a normalized message skeleton and its associated domains."""
    original_body = body if isinstance(body, str) else ""
    text = _replace_urls(original_body).lower()
    text = _ARABIC_MARKS_RE.sub("", text)
    text = text.translate(_ARABIC_TRANSLATION).translate(_DIGIT_TRANSLATION)
    text = _PHONE_LIKE_RE.sub("<NUM>", text)
    text = _LONG_NUMBER_RE.sub("<NUM>", text)
    skeleton = re.sub(r"\s+", " ", text).strip()
    normalized_domains = _normalized_domains(original_body, urls, domains)
    value = f"{skeleton}||{'|'.join(normalized_domains)}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


class BurstTracker:
    """Thread-safe sliding-window counter that stores no raw message data."""

    def __init__(
        self,
        window_seconds: float = 600.0,
        threshold: int = 5,
        max_keys: int = 10_000,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than zero")
        if threshold < 1:
            raise ValueError("threshold must be at least one")
        if max_keys < 1:
            raise ValueError("max_keys must be at least one")

        self.window_seconds = window_seconds
        self.threshold = threshold
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[tuple[float, str | None]]] = OrderedDict()

    def record(
        self,
        body: str,
        recipient: str | None = None,
        urls: list[str] | None = None,
        domains: list[str] | None = None,
        now: float | None = None,
    ) -> dict:
        key = cluster_key(body, urls=urls, domains=domains)
        rec_hash = hash_recipient(recipient)

        with self._lock:
            ts = float(now) if now is not None else time.monotonic()
            bucket = self._buckets.setdefault(key, deque())
            while bucket and ts - bucket[0][0] >= self.window_seconds:
                bucket.popleft()
            bucket.append((ts, rec_hash))
            self._buckets.move_to_end(key)

            distinct_recipients = {recipient_hash for _, recipient_hash in bucket if recipient_hash is not None}
            anon_events = sum(1 for _, recipient_hash in bucket if recipient_hash is None)
            burst_count = len(distinct_recipients) + anon_events

            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)

        return {
            "cluster_key": key,
            "burst_count": burst_count,
            "is_burst": burst_count >= self.threshold,
        }

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
