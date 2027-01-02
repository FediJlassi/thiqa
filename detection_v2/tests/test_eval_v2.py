"""Offline tests for eval_v2: mock model, temporary files, no network."""

import numpy as np
import pytest

from detection_v2 import eval_v2, url_tools


class _Vectorizer:
    def transform(self, messages):
        return messages


class _Classifier:
    """P(phish) is set by marker words in the message."""

    def predict_proba(self, messages):
        probs = [0.99 if "HIGH" in m else 0.80 if "MID" in m else 0.01 for m in messages]
        return np.array([[1 - p, p] for p in probs])


MODEL = {"vectorizer": _Vectorizer(), "classifier": _Classifier(), "phish_class_idx": 1}

HEADERED = (
    "label\tstyle\tcampaign\tmessage\n"
    'phish\tfr\tfine\t"HIGH payez ici http://evil-example.com/x\n'
    "\n"
    "phish\ttn\tfine\thello there\n"
    'legit\tfr\tpromo\tMID dit "bonjour" a tous\n'
    "legit\ttn\tpromo\tHIGH voir http://shop-example.com/a\n"
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def forbidden(_domain):
        raise AssertionError("domain_age_days must not be called offline")

    monkeypatch.setattr(url_tools, "domain_age_days", forbidden)
    monkeypatch.setattr(eval_v2, "load_model", lambda _path: MODEL)


def _write(path, text):
    path.write_text(text, encoding="utf-8")
    return path


def test_headered_four_columns_keeps_quotes(tmp_path):
    rows, columns, skipped = eval_v2.read_rows(_write(tmp_path / "a.tsv", HEADERED))
    assert skipped == []
    assert columns == ["campaign", "label", "message", "style"]
    assert [r["label"] for r in rows] == ["phish", "phish", "legit", "legit"]
    assert rows[0]["message"].startswith('"HIGH payez')
    assert rows[2]["message"] == 'MID dit "bonjour" a tous'


def test_headerless_two_columns_and_label_aliases(tmp_path):
    path = _write(tmp_path / "b.tsv", 'smish\t"quoted start\nham\tsalut\n0\tok\n1\tko\n')
    rows, columns, skipped = eval_v2.read_rows(path)
    assert skipped == []
    assert columns == ["label", "message"]
    assert [r["label"] for r in rows] == ["phish", "legit", "legit", "phish"]
    assert rows[0]["message"] == '"quoted start'


def test_assume_label_for_headerless_style_and_message(tmp_path, capsys):
    path = _write(tmp_path / "assumed.tsv", "fr\tbonjour\n")
    summary = eval_v2.main([str(path), "--assume-label", "legit", "--no-feed"])
    out = capsys.readouterr().out

    assert summary["totals"]["overall"] == {"block": 0, "warn": 0, "deliver": 1}
    assert summary["totals"]["legit"] == {"block": 0, "warn": 0, "deliver": 1}
    assert "Per style:" in out and "fr" in out


def test_bad_rows_are_reported(tmp_path, capsys):
    path = _write(tmp_path / "c.tsv", "maybe\thm\nlegit\tok\nno-tab-here\n")
    eval_v2.main([str(path), "--no-feed"])
    out = capsys.readouterr().out
    assert "skipped 2 row(s)" in out
    assert "unknown label 'maybe'" in out
    assert "line 3: wrong column count" in out


def test_feed_skips_blank_and_comment_lines(tmp_path):
    path = _write(tmp_path / "feed.txt", "# comment\n\n  evil-example.com  \n#x.com\n")
    feed, source = eval_v2.resolve_feed(str(path))
    assert feed == {"evil-example.com"}
    assert source == str(path)


def test_missing_feed_is_graceful(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(eval_v2, "DEFAULT_FEEDS", (tmp_path / "nope.txt",))
    assert eval_v2.resolve_feed()[0] == set()
    eval_v2.main([str(_write(tmp_path / "a.tsv", HEADERED))])
    out = capsys.readouterr().out
    assert "feed_entries=0" in out
    assert "WARNING" in out


def test_default_feed_falls_back_to_second_location(tmp_path, monkeypatch):
    second = _write(tmp_path / "second.txt", "evil-example.com\n")
    monkeypatch.setattr(eval_v2, "DEFAULT_FEEDS", (tmp_path / "nope.txt", second))
    assert eval_v2.resolve_feed() == ({"evil-example.com"}, str(second))


def test_offline_age_function_is_passed(monkeypatch):
    seen = []

    def fake_decide(body, sender, model, feed, brands, domain_age_fn=None):
        seen.append((sender, domain_age_fn))
        return {"verdict": "deliver", "score": 0.0, "reasons": []}

    monkeypatch.setattr(eval_v2.fusion, "decide", fake_decide)
    eval_v2.run([{"message": "x"}], MODEL, set())
    sender, age_fn = seen[0]
    assert sender is None
    assert age_fn is not None and age_fn("example.com") is None


def test_live_rdap_uses_domain_age_days(tmp_path, monkeypatch, capsys):
    called = []
    monkeypatch.setattr(url_tools, "domain_age_days", lambda d: called.append(d))
    eval_v2.main([str(_write(tmp_path / "a.tsv", HEADERED)), "--no-feed", "--live-rdap"])
    assert "rdap=live" in capsys.readouterr().out
    assert "evil-example.com" in called


def test_totals_rates_breakdowns_and_listings(tmp_path, capsys):
    feed = _write(tmp_path / "feed.txt", "evil-example.com\n")
    path = _write(tmp_path / "a.tsv", HEADERED)
    summary = eval_v2.main([str(path), "--feed", str(feed)])
    out = capsys.readouterr().out

    assert summary["totals"] == {
        "overall": {"block": 1, "warn": 2, "deliver": 1},
        "phish": {"block": 1, "warn": 0, "deliver": 1},
        "legit": {"block": 0, "warn": 2, "deliver": 0},
    }
    assert summary["feed_hits"] == {"phish": 1, "legit": 0}
    assert "rows=4 feed_entries=1 rdap=offline" in out
    assert "phish detected (block+warn): 1/2 (50.00%)" in out
    assert "phish hard_block:            1/2 (50.00%)" in out
    assert "legit false_block:           0/2 (0.00%)" in out
    assert "legit warn:                  2/2 (100.00%)" in out
    assert "legit deliver:               0/2 (0.00%)" in out
    assert "Per style:" in out and "Per campaign:" in out
    for title in ("BLOCKED LEGIT: 0", "WARNED LEGIT: 2", "MISSED PHISH (delivered): 1",
                  "BLOCKED PHISH: 1"):
        assert title in out
    assert "feed_hit:evil-example.com" in out
    assert "HIGH voir http://shop-example.com/a" in out
    assert "text_high_risk:0.990" in out

    rows, _, _ = eval_v2.read_rows(path)
    styles = eval_v2.breakdown(eval_v2.run(rows, MODEL, {"evil-example.com"}), "style")
    assert (styles["fr"]["block"], styles["fr"]["warn"], styles["fr"]["phish_detected"]) == (1, 1, 1)
    assert (styles["tn"]["block"], styles["tn"]["warn"], styles["tn"]["deliver"],
            styles["tn"]["legit_blocked"]) == (0, 1, 1, 0)


def test_blocked_phish_listing_limit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(eval_v2, "MAX_BLOCKED_PHISH", 0)
    path = _write(tmp_path / "d.tsv", "phish\tHIGH http://evil-example.com/x\n")
    feed = _write(tmp_path / "feed.txt", "evil-example.com\n")
    eval_v2.main([str(path), "--feed", str(feed)])
    assert "use --show-all-blocked" in capsys.readouterr().out
    eval_v2.main([str(path), "--feed", str(feed), "--show-all-blocked"])
    assert "HIGH http://evil-example.com/x" in capsys.readouterr().out
