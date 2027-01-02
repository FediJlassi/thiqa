from concurrent.futures import ThreadPoolExecutor

import pytest

from detection_v2.burst import BurstTracker, cluster_key, hash_recipient


def test_cluster_key_ignores_otp_and_url_query_with_explicit_domains():
    first = "Votre code 123456: https://secure.example.com/login?id=1"
    second = "Votre code ٩٨٧٦٥٤: https://secure.example.com/login?id=999"

    assert cluster_key(
        first,
        urls=["https://secure.example.com/login?id=1"],
        domains=["secure.example.com"],
    ) == cluster_key(
        second,
        urls=["https://secure.example.com/login?id=999"],
        domains=["SECURE.EXAMPLE.COM"],
    )


def test_cluster_key_auto_extracts_urls_and_domains():
    first = "Votre code 123456: https://secure.example.com/login?id=1"
    second = "Votre code ٩٨٧٦٥٤: https://secure.example.com/login?id=999"

    assert cluster_key(first) == cluster_key(second)


def test_cluster_key_distinguishes_domains_and_material_text():
    base = "Votre code 123456: https://secure.example.com/login?id=1"
    other_domain = "Votre code 123456: https://secure.other.com/login?id=1"
    other_text = "Votre paiement 123456: https://secure.example.com/login?id=1"

    assert cluster_key(base) != cluster_key(other_domain)
    assert cluster_key(base) != cluster_key(other_text)


def test_cluster_key_normalizes_and_sorts_explicit_domains():
    assert cluster_key("message", domains=[" B.EXAMPLE ", "", "a.example", "b.example"]) == cluster_key(
        "message",
        domains=["a.example", "b.example"],
    )


def test_cluster_key_normalizes_arabic_marks_and_variants():
    first = "أإآة ى مُرْسَلـ"
    second = "اااه ي مرسل"

    assert cluster_key(first, domains=[]) == cluster_key(second, domains=[])


@pytest.mark.parametrize(
    "recipients",
    [
        ("+21620123456", "0021620123456", "216 20 123 456"),
    ],
)
def test_hash_recipient_normalizes_international_number_forms(recipients):
    hashes = {hash_recipient(recipient) for recipient in recipients}
    assert len(hashes) == 1


@pytest.mark.parametrize("recipient", [None, "", " \t\r\n ", 123])
def test_hash_recipient_returns_none_for_empty_values(recipient):
    assert hash_recipient(recipient) is None


def test_hash_recipient_returns_short_hex_digest():
    result = hash_recipient("recipient")

    assert result is not None
    assert len(result) == 16
    assert all(character in "0123456789abcdef" for character in result)


def test_burst_threshold_counts_distinct_recipients_only():
    tracker = BurstTracker(threshold=3)
    assert tracker.record("same message", "+21620123456", now=0)["burst_count"] == 1
    assert tracker.record("same message", "+21620123456", now=1)["burst_count"] == 1
    assert not tracker.record("same message", "21620123457", now=2)["is_burst"]

    result = tracker.record("same message", "21620123458", now=3)
    assert result["burst_count"] == 3
    assert result["is_burst"]


def test_burst_count_uses_anonymous_event_count():
    tracker = BurstTracker(threshold=2)
    tracker.record("same message", now=0)
    result = tracker.record("same message", now=1)

    assert result["burst_count"] == 2
    assert result["is_burst"]


def test_sliding_window_expiry_uses_injected_time():
    tracker = BurstTracker(window_seconds=600)
    tracker.record("same message", "recipient-a", now=0)
    tracker.record("same message", "recipient-a", now=500)

    at_boundary = tracker.record("same message", "recipient-a", now=600)
    assert at_boundary["burst_count"] == 1
    assert [timestamp for timestamp, _ in tracker._buckets[at_boundary["cluster_key"]]] == [500.0, 600.0]

    after_boundary = tracker.record("same message", "recipient-a", now=601)
    assert after_boundary["burst_count"] == 1
    assert [timestamp for timestamp, _ in tracker._buckets[after_boundary["cluster_key"]]] == [
        500.0,
        600.0,
        601.0,
    ]


def test_max_keys_evicts_oldest_bucket():
    tracker = BurstTracker(max_keys=2)
    first = tracker.record("message one", now=0)["cluster_key"]
    tracker.record("message two", now=1)
    tracker.record("message three", now=2)

    assert len(tracker._buckets) == 2
    assert first not in tracker._buckets


def test_tracker_state_does_not_retain_raw_message_data():
    tracker = BurstTracker()
    body = "Your secure login code is 739184"
    query_token = "session=secretQuery987"
    recipient = "+21620123456"
    tracker.record(
        f"{body} https://portal.example.com/?{query_token}",
        recipient,
        now=0,
    )
    state = repr(tracker._buckets)

    for sensitive_value in (body, "739184", query_token, recipient):
        assert sensitive_value not in state


def test_reset_clears_all_buckets():
    tracker = BurstTracker()
    tracker.record("message", "recipient", now=0)

    tracker.reset()

    assert not tracker._buckets


@pytest.mark.parametrize("body", [None, "", " \t\n ", 123])
def test_empty_or_non_string_body_does_not_crash(body):
    assert isinstance(cluster_key(body), str)
    result = BurstTracker().record(body, now=0)
    assert result["burst_count"] == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"window_seconds": 0},
        {"window_seconds": -1},
        {"threshold": 0},
        {"max_keys": 0},
    ],
)
def test_invalid_constructor_arguments_raise_value_error(kwargs):
    with pytest.raises(ValueError):
        BurstTracker(**kwargs)


def test_concurrent_records_count_distinct_recipients_without_errors():
    tracker = BurstTracker(threshold=1000)
    recipients = [f"+21620{index:06d}" for index in range(200)]

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(
                lambda recipient: tracker.record("shared message", recipient, now=0),
                recipients,
            )
        )

    final = tracker.record("shared message", recipients[0], now=0)

    assert len(results) == len(recipients)
    assert final["burst_count"] == len(recipients)
