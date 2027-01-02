"""TF-IDF + calibrated logistic regression phishing text classifier."""

import csv
import re

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion

from detection_v2.brands import BRANDS
from detection_v2.make_corpus import EXTRA_BRANDS

STYLES = ("ar", "arz", "fr", "tn")
THRESHOLD = 0.5
N_BINS = 10
HIGHLIGHT_CAMPAIGN = "otp_linkless"

# Skeleton normalisation: a runtime copy of the one in tests/test_corpus.py
# (runtime code must not import tests). A test checks the two stay identical.
ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")
URL_RE = re.compile(
    r"https?://[^\s]+"
    r"|(?<![a-z0-9@.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![a-z0-9])(?::\d+)?(?:[/?][^\s]*)?"
    r"|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])(?::\d+)?(?:/[^\s]*)?",
    re.IGNORECASE,
)
DATE_RE = re.compile(
    r"(?<!\d)(?:\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4}|\d{2}-\d{2}-\d{4}|\d{2}/\d{2})(?!\d)"
)
PHONE_RE = re.compile(
    r"(?<![a-z0-9-])(?:(?:\+|00)216[ .-]?)?[2-9]\d(?:(?:[ .-]?\d{3}){2}|(?:[ .]\d{2}){3})(?!\d)",
    re.IGNORECASE,
)
BRAND_RE = re.compile(
    r"(?<![a-z0-9])(?:"
    + "|".join(re.escape(b) for b in sorted({*BRANDS, *EXTRA_BRANDS, "D17"}, key=len, reverse=True))
    + r")(?![a-z0-9])",
    re.IGNORECASE,
)
NUM_RE = re.compile(
    r"(?<![a-z0-9])(?:[a-z]{1,4}-(?=\d)|[a-z]{1,4}(?=\d{3}))?"
    r"\d+(?:[.,:h-]\d+)*"
    r"(?:\s?(?:dt|tnd|dinars?|د\.ت|دينار)(?![a-z0-9])|(?=h(?![a-z0-9]))|(?![a-z0-9]))",
    re.IGNORECASE,
)


PREPROCESS_VERSION = "strip_urls_and_phones_v2"

# Bare domains need a known TLD or a path, so that a missing space after a full
# stop ("mte3ek.Od5ol") does not delete Arabizi words.
_TLDS = (
    "tn|com|net|org|info|biz|top|xyz|online|site|click|link|ly|me|io|co|app|shop|live|vip|icu|cc|"
    "tk|ml|ga|cf|gq|ru|cn|fr|gl|gd|ws|pw|buzz|club|store|tech|win|work|digital|support"
)
_STRIP_URL = (
    r"(?:https?://\S+"
    r"|(?<![a-z0-9])www\.\S+"
    r"|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)(?::\d+)?(?:[/?#]\S*)?"
    r"|(?<![a-z0-9@.-])(?:[a-z0-9-]+\.)+(?:" + _TLDS + r")(?![a-z0-9-])(?::\d+)?(?:[/?#]\S*)?"
    r"|(?<![a-z0-9@.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/\S*)"
)
STRIP_URL_RE = re.compile(_STRIP_URL, re.IGNORECASE)
# Only colons that introduce a URL: a blanket rewrite would also split "14:30".
COLON_URL_RE = re.compile(r":\s*(?=" + _STRIP_URL + ")", re.IGNORECASE)
MODEL_PHONE_RE = re.compile(
    r"(?<![a-z0-9-])(?:(?:\+|00)216\s*)?[24579]\d(?:\s?\d){6}(?![a-z0-9])",
    re.IGNORECASE,
)


def clean_text_for_model(text: str) -> str:
    """Remove URLs and Tunisian phone numbers before vectorizing."""
    text = COLON_URL_RE.sub(": ", text)
    text = STRIP_URL_RE.sub("", text)
    text = MODEL_PHONE_RE.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def normalize_skeleton(text: str) -> str:
    text = text.translate(ARABIC_DIGITS)
    text = URL_RE.sub("<URL>", text)
    text = re.sub(r":\s*<URL>", ": <URL>", text)
    text = DATE_RE.sub("<DATE>", text)
    text = PHONE_RE.sub("<PHONE>", text)
    text = BRAND_RE.sub("<BRAND>", text)
    text = NUM_RE.sub("<NUM>", text)
    return re.sub(r"\s+", " ", text.lower()).strip()


def load_rows(path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as handle:
        # QUOTE_NONE: quotes in an SMS are literal text, not CSV quoting.
        return list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))


def build_vectorizer() -> FeatureUnion:
    return FeatureUnion([
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
        ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
    ])


def train(train_path, out_path=None, calibration_method="sigmoid") -> dict:
    rows = load_rows(train_path)
    messages = [r["message"] for r in rows]
    labels = np.array([int(r["label"] == "phish") for r in rows])
    groups = [normalize_skeleton(m) for m in messages]

    vectorizer = build_vectorizer()
    features = vectorizer.fit_transform([clean_text_for_model(m) for m in messages])
    splits = list(StratifiedGroupKFold(n_splits=3).split(features, labels, groups))
    calibrated = CalibratedClassifierCV(
        estimator=LogisticRegression(class_weight="balanced", max_iter=2000),
        cv=splits,
        method=calibration_method,
    )
    calibrated.fit(features, labels)

    artifact = {
        "vectorizer": vectorizer,
        "classifier": calibrated,
        "phish_class_idx": list(calibrated.classes_).index(1),
        "calibration_method": calibration_method,
        "preprocess": PREPROCESS_VERSION,
    }
    if out_path:
        joblib.dump(artifact, out_path)
    return artifact


def load_model(path) -> dict:
    """Load a saved artifact. joblib unpickles: only load trusted files."""
    return joblib.load(path)


def predict_proba(model: dict, messages) -> list[float]:
    messages = [clean_text_for_model(m) for m in messages]
    if not messages:
        return []
    probs = model["classifier"].predict_proba(model["vectorizer"].transform(messages))
    return probs[:, model["phish_class_idx"]].tolist()


def top_ngrams(model: dict, top_k=20, prefix="char__") -> tuple[list[tuple[str, float]], list[tuple[str, float]]]:
    """Return (top_phish, top_legit) by coefficient averaged over the calibration folds."""
    coef = np.mean([c.estimator.coef_[0] for c in model["classifier"].calibrated_classifiers_], axis=0)
    names = model["vectorizer"].get_feature_names_out()
    ranked = sorted(
        ((str(n), float(w)) for n, w in zip(names, coef) if n.startswith(prefix)),
        key=lambda item: item[1],
    )
    return ranked[::-1][:top_k], ranked[:top_k]


def _fmt(value) -> str:
    return "n/a" if value is None else f"{value:.4f}"


def evaluate(model: dict, test_path, title="Evaluation") -> dict:
    rows = load_rows(test_path)
    probs = np.array(predict_proba(model, [r["message"] for r in rows]))
    truth = np.array([int(r["label"] == "phish") for r in rows])
    preds = (probs >= THRESHOLD).astype(int)
    both_classes = len(set(truth.tolist())) == 2

    overall = {
        "count": len(rows),
        "accuracy": float(accuracy_score(truth, preds)),
        "precision": float(precision_score(truth, preds, zero_division=0)),
        "recall": float(recall_score(truth, preds, zero_division=0)),
        "f1": float(f1_score(truth, preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(truth, probs)) if both_classes else None,
        "pr_auc": float(average_precision_score(truth, probs)) if both_classes else None,
        "brier": float(brier_score_loss(truth, probs, pos_label=1)),
    }
    print(f"\n=== {title}: {len(rows)} rows (threshold {THRESHOLD}, calibration {model['calibration_method']}) ===")
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "brier"):
        print(f"  {key:<10} {_fmt(overall[key])}")

    per_style = {}
    print("\nPer style (precision/recall are for phish):")
    print(f"  {'style':<6} {'count':>6} {'phish':>6} {'accuracy':>9} {'precision':>10} {'recall':>8}")
    for style in STYLES:
        mask = np.array([r["style"] == style for r in rows])
        count, phish = int(mask.sum()), int(truth[mask].sum())
        per_style[style] = {
            "count": count,
            "phish_count": phish,
            "accuracy": float(accuracy_score(truth[mask], preds[mask])) if count else None,
            "precision": float(precision_score(truth[mask], preds[mask], zero_division=0)) if count else None,
            "recall": float(recall_score(truth[mask], preds[mask], zero_division=0)) if count else None,
        }
        s = per_style[style]
        print(f"  {style:<6} {count:>6} {phish:>6} {_fmt(s['accuracy']):>9} "
              f"{_fmt(s['precision']):>10} {_fmt(s['recall']):>8}")

    per_campaign = {}
    print("\nPer campaign (recall = share classified as its true label):")
    print(f"  {'campaign':<16} {'label':<6} {'count':>6} {'recall':>8} {'mean_p_phish':>13}")
    for label, campaign in sorted({(r["label"], r["campaign"]) for r in rows}, key=lambda k: (k[0] != "phish", k[1])):
        mask = np.array([r["label"] == label and r["campaign"] == campaign for r in rows])
        stats = {
            "label": label,
            "count": int(mask.sum()),
            "recall": float(np.mean(preds[mask] == truth[mask])),
            "mean_prob": float(probs[mask].mean()),
        }
        per_campaign[campaign] = stats
        marker = "  <== LINKLESS OTP" if campaign == HIGHLIGHT_CAMPAIGN else ""
        print(f"  {campaign:<16} {label:<6} {stats['count']:>6} {stats['recall']:>8.4f} "
              f"{stats['mean_prob']:>13.4f}{marker}")

    calibration = []
    bin_ids = np.minimum((probs * N_BINS).astype(int), N_BINS - 1)
    print("\nCalibration (10 equal-width bins):")
    print(f"  {'bin':<12} {'count':>6} {'mean_pred':>10} {'frac_phish':>11}")
    for i in range(N_BINS):
        mask = bin_ids == i
        count = int(mask.sum())
        entry = {
            "low": i / N_BINS,
            "high": (i + 1) / N_BINS,
            "count": count,
            "mean_pred": float(probs[mask].mean()) if count else None,
            "frac_phish": float(truth[mask].mean()) if count else None,
        }
        calibration.append(entry)
        bounds = f"[{entry['low']:.1f}, {entry['high']:.1f}{']' if i == N_BINS - 1 else ')'}"
        values = f"{entry['mean_pred']:>10.4f} {entry['frac_phish']:>11.4f}" if count else f"{'-':>10} {'-':>11}"
        print(f"  {bounds:<12} {count:>6} {values}")

    return {"overall": overall, "per_style": per_style, "per_campaign": per_campaign, "calibration": calibration}
