import re
from collections import Counter
from pathlib import Path

import pytest

from detection_v2.brands import BRANDS, get_all_official_domains
from detection_v2.make_corpus import EXTRA_BRANDS

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
FILES = ("corpus", "train", "test")
HEADER = ["label", "style", "campaign", "message"]
PHISH_CAMPAIGNS = {"road_fine", "poste_d17", "bank_tunpay", "telecom", "otp_linkless", "otp_link"}
LEGIT_CAMPAIGNS = {"legit_bank", "legit_gov_poste", "legit_telecom", "legit_otp", "legit_casual"}

ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")
# Latin-only boundaries: \b would treat adjacent Arabic letters as word characters.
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
# Digits inside Arabizi words (3andek, 9bal, rou7) are letters and must survive.
NUM_RE = re.compile(
    r"(?<![a-z0-9])(?:[a-z]{1,4}-(?=\d)|[a-z]{1,4}(?=\d{3}))?"
    r"\d+(?:[.,:h-]\d+)*"
    r"(?:\s?(?:dt|tnd|dinars?|د\.ت|دينار)(?![a-z0-9])|(?=h(?![a-z0-9]))|(?![a-z0-9]))",
    re.IGNORECASE,
)


def normalize_skeleton(text: str) -> str:
    text = text.translate(ARABIC_DIGITS)
    text = URL_RE.sub("<URL>", text)
    text = re.sub(r":\s*<URL>", ": <URL>", text)
    text = DATE_RE.sub("<DATE>", text)
    text = PHONE_RE.sub("<PHONE>", text)
    text = BRAND_RE.sub("<BRAND>", text)
    text = NUM_RE.sub("<NUM>", text)
    return re.sub(r"\s+", " ", text.lower()).strip()


def url_host(url: str) -> str:
    host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    return re.split(r"[/?#:]", host, maxsplit=1)[0].lower().removeprefix("www.")


def load(name: str) -> list[list[str]]:
    text = (DATA_DIR / f"{name}.tsv").read_bytes().decode("utf-8")
    return [line.split("\t") for line in text.removesuffix("\n").split("\n")][1:]


@pytest.mark.parametrize("name", FILES)
def test_file_format(name):
    path = DATA_DIR / f"{name}.tsv"
    assert path.is_file()
    lines = path.read_bytes().decode("utf-8").removesuffix("\n").split("\n")
    assert lines[0].split("\t") == HEADER
    for number, line in enumerate(lines, 1):
        columns = line.split("\t")
        assert len(columns) == 4, f"{name}.tsv:{number}"
        assert all(c.strip() for c in columns), f"{name}.tsv:{number}"
        assert "\r" not in line, f"{name}.tsv:{number}"


@pytest.mark.parametrize("name", FILES)
def test_column_values(name):
    for label, style, campaign, message in load(name):
        assert label in {"phish", "legit"}
        assert style in {"ar", "arz", "fr", "tn"}
        assert campaign in (PHISH_CAMPAIGNS if label == "phish" else LEGIT_CAMPAIGNS)
        assert not re.search(r"[{}]|\bNone\b", message), message


def test_sizes_and_partition():
    corpus, train, test = (load(name) for name in FILES)
    assert Counter(r[0] for r in corpus) == {"phish": 1040, "legit": 1040}
    assert (len(train), len(test)) == (1600, 480)
    assert Counter(map(tuple, train + test)) == Counter(map(tuple, corpus))
    assert len({r[3] for r in corpus}) == len(corpus)
    assert set(Counter((r[0], r[1]) for r in test).values()) == {60}
    assert Counter(r[1] for r in corpus) == dict.fromkeys(("ar", "arz", "fr", "tn"), 520)


def test_every_campaign_in_both_splits():
    for name in ("train", "test"):
        counts = Counter(r[2] for r in load(name))
        assert set(counts) == PHISH_CAMPAIGNS | LEGIT_CAMPAIGNS
        assert all(n % 20 == 0 for n in counts.values()), counts


def test_otp_campaigns_distinct_and_linkless_split_by_style():
    counts = Counter(r[2] for r in load("corpus"))
    assert (counts["otp_linkless"], counts["otp_link"]) == (320, 80)
    for name, rows_per_style in (("train", 60), ("test", 20)):
        styles = Counter(r[1] for r in load(name) if r[2] == "otp_linkless")
        assert styles == dict.fromkeys(("ar", "arz", "fr", "tn"), rows_per_style)


def test_legit_urls_are_official():
    official = get_all_official_domains()
    urls = [u for r in load("corpus") if r[0] == "legit" for u in URL_RE.findall(r[3])]
    assert len(urls) >= 200
    assert {url_host(u) for u in urls} <= official


def test_phish_urls_are_unique_and_never_official():
    official = get_all_official_domains()
    urls = [u for r in load("corpus") if r[0] == "phish" for u in URL_RE.findall(r[3])]
    assert len(urls) == 36 * 20
    assert len(set(urls)) == len(urls)
    for host in map(url_host, urls):
        assert not any(host == d or host.endswith("." + d) for d in official), host


def test_linkless_campaigns_have_no_urls():
    for _, _, campaign, message in load("corpus"):
        if campaign in {"otp_linkless", "legit_otp", "legit_casual"}:
            assert not URL_RE.search(message), message


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("مبلغ ٤٧ د.ت", "مبلغ <num>"),
        ("ici:https://a.top/x?id=1 fin", "ici: <url> fin"),
        ("من هنا:bit.ly/Ab12", "من هنا: <url>"),
        ("voir www.poste.tn ou 185.220.101.4/pay", "voir <url> ou <url>"),
        ("le 01/02/2026, 01-02-2026, 2026-02-01, 01/02", "le <date>, <date>, <date>, <date>"),
        ("+216 22 123 456 / +21622123456 / 98123456 / 55 123 456", "<phone> / <phone> / <phone> / <phone>"),
        ("bh bank, D17, BIAT, Orange Tunisia", "<brand>, <brand>, <brand>, <brand>"),
        ("47DT 120 DT 85.50 د.ت TN-12345 2026-9931 884210 AB12345", " ".join(["<num>"] * 7)),
        ("3andek  48h 9bal od5ol rou7", "3andek <num>h 9bal od5ol rou7"),
    ],
)
def test_normalize_skeleton(text, expected):
    assert normalize_skeleton(text) == expected


def test_each_template_has_few_skeletons():
    """Slots must really be normalized away, otherwise the overlap test is vacuous."""
    skeletons = {normalize_skeleton(r[3]) for r in load("corpus") if r[2] != "legit_casual"}
    # 92 non-casual templates; glued and spaced URL renders share one skeleton.
    assert len(skeletons) == 92


def test_no_skeleton_overlap_between_train_and_test():
    train = {normalize_skeleton(r[3]) for r in load("train")}
    test = {normalize_skeleton(r[3]) for r in load("test")}
    assert train.isdisjoint(test), sorted(train & test)[:5]
