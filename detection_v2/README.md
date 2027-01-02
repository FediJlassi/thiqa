# THIQA detection v2

## Overview and quickstart

`detection_v2` is a standalone Tunisian smishing detection module for French (`fr`), Arabic (`ar`), Tunisian Arabic (`arz`), and Tunisian/Arabizi (`tn`) SMS. It combines deterministic URL and brand rules, an in-memory privacy-safe burst tracker, and a TF-IDF/logistic-regression text classifier. `SmishingEngine` is offline by default: it uses local model/feed files and a bundled public-suffix snapshot; RDAP lookups are opt-in.

Use Python 3.11 and install the runtime dependencies:

```powershell
py -3.11 -m pip install -r detection_v2/requirements.txt
```

`pytest` is a development/test dependency and is intentionally not included in the runtime requirements. Install it separately to run the tests:

```powershell
py -3.11 -m pip install pytest
py -3.11 -m pytest detection_v2/tests -v
```

The default engine loads `detection_v2/model_v2.joblib` and `detection_v2/data/phish_domains.txt`. The model artifact is not tracked; see [Model reproducibility](#model-reproducibility) to create it. With the model and local feed available:

```python
from detection_v2.engine import SmishingEngine

engine = SmishingEngine()
body = "Votre colis est en attente. Consultez le suivi sur le site officiel."
result = engine.inspect(
    body,
    sender=None,
    sender_verified=False,
    recipient=None,
)
print(result["verdict"], result["reasons"])

# Reload the configured local feed and, optionally, a replacement model.
reload_result = engine.reload()
```

The method signatures are:

```python
inspect(
    body: str,
    sender: str | None = None,
    sender_verified: bool = False,
    recipient: str | None = None,
    metadata: dict | None = None,
    now: float | None = None,
) -> dict

reload(
    feed_path: str | Path | None = None,
    model_path: str | Path | None = None,
) -> dict
```

Evaluate the mixed test set and the two legitimate-message sets with the same offline, feed-disabled settings used for the verified results:

```powershell
py -3.11 -m detection_v2.eval_v2 detection_v2/data/test.tsv --no-feed
py -3.11 -m detection_v2.eval_v2 detection/legit_test.tsv --no-feed --assume-label legit
py -3.11 -m detection_v2.eval_v2 detection/legit_test_v2.tsv --no-feed --assume-label legit
```

## Model reproducibility

`*.joblib` artifacts are kept untracked. The training entry point is `detection_v2.train_model`; the verified command in its usage documentation regenerates the default model from the local corpus:

```powershell
py -3.11 -m detection_v2.train_model --corpus detection_v2/data/train.tsv --test detection_v2/data/test.tsv --out detection_v2/model_v2.joblib --method sigmoid
```

The model is TF-IDF features with calibrated logistic regression, trained by `text_model.train`. Keep the generated artifact local and load only trusted joblib files.

## Frozen output contract (`SCHEMA_VERSION = "1.0"`)

`SmishingEngine.inspect()` returns these 15 keys:

| Key | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `str` | Frozen response schema version (`"1.0"`). |
| `verdict` | `str` | `deliver`, `warn`, or `block`. |
| `score` | `float` | Combined decision score, clamped to `[0, 1]`. |
| `text_prob` | `float | None` | Text-model phishing probability, or `None` when unavailable. |
| `is_linkless` | `bool` | Whether no URL was found. |
| `has_url` | `bool` | Whether at least one URL was found. |
| `urls` | `list[str]` | URLs extracted from the message. |
| `domains` | `list[str]` | De-duplicated registrable domains extracted from those URLs. |
| `cluster_key` | `str` | Truncated hash for the normalized burst cluster. |
| `reasons` | `list[str]` | Decision reason tags, including text-model tags. |
| `rule_hits` | `list[str]` | Rule reasons, excluding allowlist/clean tags and text-probability-only tags. |
| `feed_hits` | `list[str]` | Matching feed reasons in the form `feed_hit:{domain}`. |
| `burst_count` | `int` | Event count for the current cluster in the sliding window. |
| `model_version` | `str` | Model version, artifact name, or `"custom"`. |
| `latency_ms` | `float` | Time spent in this inspection, in milliseconds. |

The response and engine contain no logging of raw `body`, `sender`, `recipient`, or `metadata`; those values are not returned. `metadata` is accepted but not included in the response. `BurstTracker` normalizes the message to a masked skeleton only while computing a key, then stores truncated SHA-256 cluster/recipient hashes and timestamps—not the message or skeleton. `live_rdap=False` is the default and prevents the five-second blocking RDAP HTTP lookup during inline inspection.

## Rule and trust-boundary architecture

| Check | Behavior | Representative exact reason string(s) |
| --- | --- | --- |
| 1. Official allowlist | An official URL, or an official sender when no URL is present, delivers immediately. The list combines `BRANDS` and `GOV_ALLOWLIST`. | `official_allowlist` |
| 2. Feed and hard URL evidence | A non-official URL matching the feed, an impersonating domain, or brand-linked IP/young-domain evidence can hard-block. Soft URL findings include IP, young-domain, shortener, lexical, and suspicious-TLD signals. | Hard: `feed_hit:{domain}`, `impersonation:{domain}`, `ip_host_brand:{host}`, `young_domain_brand:{domain}:{age}d`. Soft examples: `ip_host:{host}`, `young_domain:{domain}:{age}d`, `shortener:{domain}`, `lexical_flags:{domain}:{n_flags}`, `suspicious_tld_lure:{domain}`. |
| 3. Text model | Text probabilities can add a warning, but text-only evidence never hard-blocks. Warning thresholds are `0.70` without a suspect URL and `0.55` with one; `0.95` adds the high-risk text tag, not a hard block. | `text_high_risk:{p:.3f}`, `text_suspicious:{p:.3f}`, `text_suspicious_with_url:{p:.3f}` |
| 3. Burst tracker (engine-level) | The default in-memory window is 600 seconds with a threshold of 5 events. A burst raises an otherwise delivered URL-bearing message, or one whose text probability is at least `0.35`, to `warn`; existing `warn`/`block` decisions keep their verdict and gain the burst reason. An allowlisted delivery is not escalated. | `volume_burst` |
| 6. Credential/OTP ask | Multilingual, negation-aware credential/OTP requests add soft evidence and warn when there is no independent hard-blocking URL evidence. | `credential_otp_ask` |
| 7. Foreign sender claiming a Tunisian brand | Requires a verified foreign numeric sender and Tunisian brand context; this is soft evidence and warns, not a hard block by itself. | `foreign_sender_tn_brand` |

For messages without other suspicious signals, the fusion reason is `no_suspicious_signals`. `sender_verified=False` is the default and gates Check #7. It does **not** validate an arbitrary sender passed to the official-sender allowlist: the caller must pass only an upstream-verified sender identifier there. `+216` is never a trust grant and does not satisfy Check #7's foreign-number condition.

## Verified benchmark results

The pre-Check #6 figures below are the recorded ML + URL baseline. The current change is a deterministic multilingual credential/OTP-request rule, not a retraining-driven ML improvement.

| Evaluation | Phish detected | French-style phish detected |
| --- | ---: | ---: |
| ML + URL baseline (pre-Check #6) | 218/240 (90.83%) | 38/60 (63.33%) |
| Current `smishing-v2` (with Check #6) | 238/240 (99.17%) | 58/60 (96.67%) |

Two of the 240 phish messages remain misses. Across 390 legitimate SMS, the verified false-block count is `0/390`: `0/240` on `detection_v2/data/test.tsv`, `0/100` on `detection/legit_test.tsv`, and `0/50` on `detection/legit_test_v2.tsv`. The corresponding warnings total `49/390 (12.56%)`: `20/240 (8.33%)`, `22/100 (22.00%)`, and `7/50 (14.00%)`. In the mixed test set, the exact `legit_otp` campaign aggregate was 40 delivered, 0 warned, and 0 blocked (40 messages). The latest unit-test run was **270 passed**.

## Integration notes

A caller or adapter can create one `SmishingEngine`, call `inspect()` for each decoded message, and map the returned v1.0 fields into its own transport or policy response without changing `detection_v2`. This is not the legacy v1 response: analyzed messages from `detection/api.py` use `{action, analysed, p_text, links}` (its bypass response contains only `action` and `analysed`).

For telecom SMSC integration, decode GSM-7/UCS-2 to UTF-8 before calling `inspect()`, account for upstream 3GPP acceptance/ACK timing, and provide authenticated network sender provenance before setting `sender_verified=True`. The integrating service must define an explicit timeout and fail-open policy. `detection_v2` is not wired into Open5GS, Kamailio, or CAMARA.

## Limitations and future roadmap

Out of scope for v1.0: persistent/shared burst storage (for example, Redis), an RDAP TTL cache, a gated retraining pipeline, an HTTP/FastAPI wrapper service, and authenticated telecom sender provenance. The current evaluation also has **2/240 remaining phish misses**.
