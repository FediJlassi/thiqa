import json
from pathlib import Path

import numpy as np
import pytest

from detection_v2 import fusion, url_tools
from detection_v2.burst import BurstTracker
from detection_v2.engine import SCHEMA_VERSION, SmishingEngine


EXPECTED_KEYS = {
    "schema_version",
    "verdict",
    "score",
    "text_prob",
    "is_linkless",
    "has_url",
    "urls",
    "domains",
    "cluster_key",
    "reasons",
    "rule_hits",
    "feed_hits",
    "burst_count",
    "model_version",
    "latency_ms",
}


class _Vectorizer:
    def transform(self, messages):
        return messages


class _Classifier:
    def __init__(self, probability):
        self.probability = probability

    def predict_proba(self, messages):
        return np.array([
            [1.0 - self.probability, self.probability]
            for _ in messages
        ])


def _model(probability=0.1):
    return {
        "vectorizer": _Vectorizer(),
        "classifier": _Classifier(probability),
        "phish_class_idx": 1,
        "version": "test-model",
    }


def _engine(probability=0.1, **kwargs):
    return SmishingEngine(model=_model(probability), feed=set(), **kwargs)


def test_schema_is_frozen_json_serializable_and_private():
    body = "private body marker"
    sender = "private sender marker"
    recipient = "private recipient marker"
    metadata = {"private-metadata-key": "private metadata marker"}
    result = _engine().inspect(
        body, sender=sender, recipient=recipient, metadata=metadata
    )

    assert set(result) == EXPECTED_KEYS
    assert result["schema_version"] == SCHEMA_VERSION == "1.0"
    assert result["verdict"] in {"deliver", "warn", "block"}
    assert isinstance(result["score"], float)
    assert isinstance(result["text_prob"], float)
    assert isinstance(result["is_linkless"], bool)
    assert isinstance(result["has_url"], bool)
    assert isinstance(result["urls"], list)
    assert isinstance(result["domains"], list)
    assert isinstance(result["cluster_key"], str)
    assert isinstance(result["reasons"], list)
    assert isinstance(result["rule_hits"], list)
    assert isinstance(result["feed_hits"], list)
    assert isinstance(result["burst_count"], int)
    assert isinstance(result["model_version"], str)
    assert isinstance(result["latency_ms"], float)
    serialized = json.dumps(result)
    for private_value in (body, sender, recipient, "private metadata marker"):
        assert private_value not in serialized


def test_offline_default_never_calls_rdap(monkeypatch):
    def fail_if_called(_domain):
        raise AssertionError("offline inspection attempted RDAP")

    monkeypatch.setattr(url_tools, "domain_age_days", fail_if_called)
    result = _engine().inspect("Visit https://unlisted-example.org/verify")
    assert result["has_url"]


def test_official_allowlist_is_not_escalated_by_burst():
    engine = _engine(
        burst_tracker=BurstTracker(threshold=2),
    )
    results = [
        engine.inspect("Visit https://www.poste.tn", now=index)
        for index in range(3)
    ]
    assert all(result["verdict"] == "deliver" for result in results)
    assert all("volume_burst" not in result["reasons"] for result in results)


@pytest.mark.parametrize(
    "url,feed_entry",
    [
        ("https://evil-example.com/path", "evil-example.com"),
        ("https://sub.evil-example.com/path", "evil-example.com"),
    ],
)
def test_feed_hit_blocks_and_supports_parent_domain(url, feed_entry):
    result = SmishingEngine(model=_model(), feed={feed_entry}).inspect(f"Visit {url}")
    assert result["verdict"] == "block"
    assert result["feed_hits"]
    assert any(hit.startswith("feed_hit:") for hit in result["feed_hits"])
    assert result["feed_hits"] == [hit for hit in result["reasons"] if hit.startswith("feed_hit:")]


def test_high_ml_only_probability_warns_not_blocks():
    result = _engine(probability=0.98).inspect("A linkless suspicious message")
    assert result["text_prob"] == 0.98
    assert result["verdict"] == "warn"


def test_otp_ask_and_verified_foreign_sender_rule():
    asked = _engine().inspect("Envoyez le code SMS")
    assert asked["verdict"] == "warn"
    assert "credential_otp_ask" in asked["rule_hits"]

    verified = _engine().inspect(
        "BIAT confirme votre compte", sender="+1 202 555 0144", sender_verified=True
    )
    unverified = _engine().inspect(
        "BIAT confirme votre compte", sender="+1 202 555 0144", sender_verified=False
    )
    assert "foreign_sender_tn_brand" in verified["rule_hits"]
    assert "foreign_sender_tn_brand" not in unverified["rule_hits"]


def test_burst_policy_escalates_only_eligible_deliveries():
    engine = _engine(burst_tracker=BurstTracker(threshold=2))
    body = "Routine notice https://unlisted-example.org/info"
    first = engine.inspect(body, recipient="+21620000001", now=1)
    second = engine.inspect(body, recipient="+21620000002", now=2)
    assert first["verdict"] == "deliver"
    assert second["verdict"] == "warn"
    assert second["reasons"].count("volume_burst") == 1

    clean = _engine(burst_tracker=BurstTracker(threshold=2))
    clean_body = "Your one-time passcode is 123456"
    clean.inspect(clean_body, recipient="+21620000003", now=1)
    clean_result = clean.inspect(clean_body, recipient="+21620000004", now=2)
    assert clean_result["verdict"] == "deliver"
    assert "volume_burst" not in clean_result["reasons"]


def test_burst_never_promotes_to_block_or_duplicates_reason(monkeypatch):
    engine = _engine(burst_tracker=BurstTracker(threshold=1))
    original_decide = fusion.decide

    def already_tagged(*args, **kwargs):
        result = original_decide(*args, **kwargs)
        if result["verdict"] == "block":
            result["reasons"].append("volume_burst")
        return result

    monkeypatch.setattr(fusion, "decide", already_tagged)
    result = SmishingEngine(
        model=_model(), feed={"evil-example.com"}, burst_tracker=BurstTracker(threshold=1)
    ).inspect("https://evil-example.com")
    assert result["verdict"] == "block"
    assert result["reasons"].count("volume_burst") == 1


def test_reload_replaces_feed_and_preserves_state_on_missing_file(tmp_path):
    engine = _engine()
    path = tmp_path / "feed.txt"
    path.write_text("new-scam-example.com\n", encoding="utf-8")
    result = engine.reload(feed_path=path)
    assert result["feed_count"] == 1
    assert engine.inspect("https://sub.new-scam-example.com").get("verdict") == "block"

    with pytest.raises(FileNotFoundError):
        engine.reload(feed_path=tmp_path / "missing.txt")
    assert engine.inspect("https://sub.new-scam-example.com")["verdict"] == "block"


@pytest.mark.parametrize("body", [None, "", "  \t\n", 123])
def test_empty_or_non_string_body_is_safe(body):
    result = _engine().inspect(body, metadata={"source": "test"})
    assert result["text_prob"] is None
    assert result["urls"] == []
    assert result["is_linkless"] is True


def test_real_model_smoke_and_offline_latency():
    model_path = Path(__file__).resolve().parents[1] / "model_v2.joblib"
    if not model_path.is_file():
        pytest.skip("real v2 model artifact is not present")
    engine = SmishingEngine(feed=set())
    engine.inspect("Routine account notification")
    results = [
        engine.inspect("Routine account notification")
        for _ in range(5)
    ]
    assert sum(result["latency_ms"] for result in results) / len(results) < 100
