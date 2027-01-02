"""Stateful real-time wrapper around the v2 fusion and burst checks."""

from pathlib import Path
import threading
import time
from typing import Any

from detection_v2 import fusion, text_model
from detection_v2.brands import BRANDS, GOV_ALLOWLIST
from detection_v2.burst import BurstTracker
from detection_v2 import url_tools


SCHEMA_VERSION = "1.0"
_HERE = Path(__file__).resolve().parent
_DEFAULT_MODEL_PATH = _HERE / "model_v2.joblib"
_DEFAULT_FEED_PATH = _HERE / "data" / "phish_domains.txt"


def _read_feed(path: str | Path) -> frozenset[str]:
    with open(path, encoding="utf-8") as handle:
        return frozenset(
            entry
            for line in handle
            if (entry := line.lstrip("\ufeff").strip())
            and not entry.startswith("#")
        )


def _version_for(model: Any, model_path: str | Path | None) -> str:
    version = None
    if isinstance(model, dict):
        version = model.get("model_version") or model.get("version")
        metadata = model.get("metadata")
        if not version and isinstance(metadata, dict):
            version = metadata.get("model_version") or metadata.get("version")
    else:
        version = getattr(model, "model_version", None) or getattr(model, "version", None)
    if isinstance(version, str) and version.strip():
        return version.strip()
    if model_path is not None:
        return Path(model_path).stem
    return "custom"


class SmishingEngine:
    """Inspect SMS messages with one model/feed snapshot per call.

    ``text_prob`` is ``None`` for empty bodies or when the prediction helper
    provides no probability; otherwise it is clamped to [0, 1] and rounded.
    ``rule_hits`` contains fusion reason tags other than the official-allowlist,
    clean-message, and text-probability-only tags.
    """

    def __init__(
        self,
        model_path: str | Path | None = None,
        model: Any | None = None,
        feed_path: str | Path | None = None,
        feed: set[str] | frozenset[str] | list[str] | None = None,
        brands=BRANDS,
        gov_allowlist=GOV_ALLOWLIST,
        live_rdap: bool = False,
        domain_age_fn=None,
        burst_tracker: BurstTracker | None = None,
        burst_min_prob: float = 0.35,
    ) -> None:
        self._lock = threading.Lock()
        self._brands = brands
        self._gov_allowlist = gov_allowlist
        self._live_rdap = live_rdap
        self._domain_age_fn = domain_age_fn
        self._burst_tracker = burst_tracker if burst_tracker is not None else BurstTracker()
        self.burst_min_prob = burst_min_prob

        if model is None:
            active_model_path = Path(model_path) if model_path is not None else _DEFAULT_MODEL_PATH
            model = text_model.load_model(active_model_path)
        else:
            active_model_path = Path(model_path) if model_path is not None else None
        self._model = model
        self._model_path = active_model_path
        self._model_version = _version_for(model, active_model_path)

        if feed is None:
            active_feed_path = Path(feed_path) if feed_path is not None else _DEFAULT_FEED_PATH
            loaded_feed = _read_feed(active_feed_path)
        else:
            active_feed_path = Path(feed_path) if feed_path is not None else None
            loaded_feed = frozenset(
                entry.strip().lower()
                for entry in feed
                if isinstance(entry, str) and entry.strip()
            )
        self._feed = loaded_feed
        self._feed_path = active_feed_path

    def inspect(
        self,
        body: str,
        sender: str | None = None,
        sender_verified: bool = False,
        recipient: str | None = None,
        metadata: dict | None = None,
        now: float | None = None,
    ) -> dict:
        started = time.perf_counter()
        safe_body = body if isinstance(body, str) else ""
        with self._lock:
            model, model_version, feed = self._model, self._model_version, self._feed

        urls = fusion._find_urls(safe_body)
        domains = list(dict.fromkeys(
            domain
            for url in urls
            if (domain := fusion._registrable(fusion._hostname(url)))
        ))
        has_url = bool(urls)
        is_linkless = not has_url

        official = fusion._official_domains(self._brands, self._gov_allowlist)
        feed_keys = {fusion._feed_key(entry) for entry in feed} - {""}
        feed_hits = []
        for url in urls:
            if fusion._is_official(url, official):
                continue
            host = fusion._hostname(url)
            domain = fusion._registrable(host) or url
            if feed_keys & {
                fusion._feed_key(url),
                fusion._feed_key(domain),
                fusion._feed_key(host),
            }:
                hit = f"feed_hit:{domain}"
                if hit not in feed_hits:
                    feed_hits.append(hit)

        text_prob = None
        if safe_body.strip():
            predictions = text_model.predict_proba(model, [safe_body])
            if predictions is not None and len(predictions):
                prediction = predictions[0]
                if prediction is not None:
                    text_prob = round(min(max(float(prediction), 0.0), 1.0), 4)

        active_domain_age_fn = self._domain_age_fn
        if active_domain_age_fn is None and not self._live_rdap:
            active_domain_age_fn = lambda _domain: None
        decision = fusion.decide(
            safe_body,
            sender,
            model,
            feed,
            self._brands,
            domain_age_fn=active_domain_age_fn,
            gov_allowlist=self._gov_allowlist,
            sender_verified=sender_verified,
        )
        verdict = decision["verdict"]
        score = decision["score"]
        reasons = list(decision["reasons"])

        burst = self._burst_tracker.record(
            safe_body,
            recipient=recipient,
            urls=urls,
            domains=domains,
            now=now,
        )
        allowlisted = verdict == "deliver" and "official_allowlist" in reasons
        if not allowlisted and burst["is_burst"]:
            if verdict == "deliver" and (
                has_url or (text_prob is not None and text_prob >= self.burst_min_prob)
            ):
                verdict = "warn"
                if "volume_burst" not in reasons:
                    reasons.append("volume_burst")
                score = max(score, fusion.SOFT_STRENGTH)
            elif verdict in {"warn", "block"} and "volume_burst" not in reasons:
                reasons.append("volume_burst")

        rule_hits = [
            reason
            for reason in reasons
            if reason not in {"official_allowlist", "no_suspicious_signals"}
            and not reason.startswith(("text_high_risk:", "text_suspicious:", "text_suspicious_with_url:"))
        ]
        result = {
            "schema_version": SCHEMA_VERSION,
            "verdict": verdict,
            "score": round(float(score), 4),
            "text_prob": text_prob,
            "is_linkless": is_linkless,
            "has_url": has_url,
            "urls": urls,
            "domains": domains,
            "cluster_key": burst["cluster_key"],
            "reasons": reasons,
            "rule_hits": rule_hits,
            "feed_hits": feed_hits,
            "burst_count": int(burst["burst_count"]),
            "model_version": model_version,
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        }
        return result

    def reload(
        self,
        feed_path: str | Path | None = None,
        model_path: str | Path | None = None,
    ) -> dict:
        with self._lock:
            current_feed_path = self._feed_path
        target_feed_path = Path(feed_path) if feed_path is not None else current_feed_path
        new_feed = _read_feed(target_feed_path) if target_feed_path is not None else None

        new_model = None
        new_model_version = None
        new_model_path = None
        if model_path is not None:
            new_model_path = Path(model_path)
            new_model = text_model.load_model(new_model_path)
            new_model_version = _version_for(new_model, new_model_path)

        with self._lock:
            if new_feed is not None:
                self._feed = new_feed
                self._feed_path = target_feed_path
            if new_model is not None:
                self._model = new_model
                self._model_version = new_model_version
                self._model_path = new_model_path
            active_model_version = self._model_version
            active_feed_count = len(self._feed)
        return {"feed_count": active_feed_count, "model_version": active_model_version}
