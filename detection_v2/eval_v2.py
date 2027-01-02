"""Evaluate the fused v2 verdict (fusion.decide) on a labelled TSV file."""

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

if not __package__:  # run as "py -3.11 detection_v2/eval_v2.py"
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection_v2 import fusion, url_tools
from detection_v2.brands import BRANDS
from detection_v2.text_model import load_model

HERE = Path(__file__).resolve().parent
DEFAULT_MODEL = HERE / "model_v2.joblib"
DEFAULT_FEEDS = (
    HERE / "data" / "phish_domains.txt",
    HERE.parent / "data" / "phish_domains.txt",
)

LABELS = {
    **dict.fromkeys(("phish", "phishing", "smish", "spam", "1"), "phish"),
    **dict.fromkeys(("legit", "ham", "benign", "0"), "legit"),
}
HEADERLESS = {
    2: ("label", "message"),
    3: ("label", "style", "message"),
    4: ("label", "style", "campaign", "message"),
}
VERDICTS = ("block", "warn", "deliver")
MAX_WARNED_LEGIT = 30
MAX_BLOCKED_PHISH = 100


def _offline_age(_domain):
    return None


def read_rows(path, assume_label=None) -> tuple[list[dict], list[str], list[str]]:
    """Return (rows, column names, descriptions of skipped lines)."""
    with open(path, encoding="utf-8", newline="") as handle:
        lines = handle.read().lstrip("\ufeff").replace("\r\n", "\n").split("\n")
    numbered = [(n, line) for n, line in enumerate(lines, 1) if line.strip()]
    if not numbered:
        return [], [], []

    header = [c.strip().lower() for c in numbered[0][1].split("\t")]
    has_header = "message" in header and "label" in header
    if has_header:
        numbered = numbered[1:]

    rows, skipped, columns = [], [], set(header) if has_header else set()
    for number, line in numbered:
        if has_header:
            # QUOTE_NONE: quotes in an SMS are literal text, not CSV quoting.
            record = next(csv.DictReader([line], fieldnames=header, delimiter="\t",
                                         quoting=csv.QUOTE_NONE))
            if None in record or None in record.values():
                skipped.append(f"line {number}: wrong column count: {line}")
                continue
        else:
            fields = next(csv.reader([line], delimiter="\t", quoting=csv.QUOTE_NONE))
            names = ({1: ("message",), 2: ("style", "message")}.get(len(fields))
                     if assume_label else HEADERLESS.get(len(fields)))
            if not names:
                skipped.append(f"line {number}: wrong column count: {line}")
                continue
            record = dict(zip(names, fields))
            if assume_label:
                record["label"] = assume_label
                columns.update(("label", *names))
            else:
                columns.update(names)
        label = LABELS.get(record["label"].strip().lower())
        if label is None:
            skipped.append(f"line {number}: unknown label {record['label']!r}: {line}")
            continue
        record["label"] = label
        record["line"] = number
        rows.append(record)
    return rows, sorted(columns), skipped


def load_feed(path) -> set[str]:
    with open(path, encoding="utf-8") as handle:
        entries = (line.lstrip("\ufeff").strip() for line in handle)
        return {e for e in entries if e and not e.startswith("#")}


def resolve_feed(explicit=None, disabled=False) -> tuple[set[str], str]:
    """Return (feed entries, description of where they came from)."""
    if disabled:
        return set(), "disabled by --no-feed"
    candidates = (Path(explicit),) if explicit else DEFAULT_FEEDS
    for path in candidates:
        if path.is_file():
            return load_feed(path), str(path)
    return set(), "not found: " + ", ".join(str(p) for p in candidates)


def run(rows, model, feed, live_rdap=False) -> list[dict]:
    age_fn = url_tools.domain_age_days if live_rdap else _offline_age
    return [
        {**row, **fusion.decide(row["message"], None, model, feed, BRANDS, domain_age_fn=age_fn)}
        for row in rows
    ]


def _rate(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.2f}%)" if whole else "n/a"


def _verdicts(results) -> Counter:
    return Counter(r["verdict"] for r in results)


def summarize(results) -> dict:
    by_label = {label: [r for r in results if r["label"] == label] for label in ("phish", "legit")}
    totals = {
        name: {v: _verdicts(group)[v] for v in VERDICTS}
        for name, group in (("overall", results), *by_label.items())
    }
    return {
        "totals": totals,
        "feed_hits": {
            label: sum(any(x.startswith("feed_hit:") for x in r["reasons"]) for r in group)
            for label, group in by_label.items()
        },
        "blocked_legit": [r for r in by_label["legit"] if r["verdict"] == "block"],
        "warned_legit": [r for r in by_label["legit"] if r["verdict"] == "warn"],
        "missed_phish": [r for r in by_label["phish"] if r["verdict"] == "deliver"],
        "blocked_phish": [r for r in by_label["phish"] if r["verdict"] == "block"],
    }


def breakdown(results, column) -> dict:
    groups = {}
    for r in results:
        groups.setdefault(r.get(column) or "-", []).append(r)
    stats = {}
    for name, group in sorted(groups.items()):
        counts = _verdicts(group)
        phish = [r for r in group if r["label"] == "phish"]
        stats[name] = {
            **{v: counts[v] for v in VERDICTS},
            "count": len(group),
            "phish_count": len(phish),
            "phish_detected": sum(r["verdict"] != "deliver" for r in phish),
            "legit_count": len(group) - len(phish),
            "legit_blocked": sum(r["label"] == "legit" and r["verdict"] == "block" for r in group),
        }
    return stats


def _print_breakdown(results, column):
    stats = breakdown(results, column)
    width = max([len(column), *map(len, stats)])
    print(f"\nPer {column}:")
    print(f"  {column:<{width}} {'count':>6} {'deliver':>8} {'warn':>6} {'block':>6} "
          f"{'phish_detected':>22} {'legit_blocked':>14}")
    for name, s in stats.items():
        legit = f"{s['legit_blocked']}/{s['legit_count']}" if s["legit_count"] else "n/a"
        print(f"  {name:<{width}} {s['count']:>6} {s['deliver']:>8} {s['warn']:>6} {s['block']:>6} "
              f"{_rate(s['phish_detected'], s['phish_count']):>22} {legit:>14}")


def _print_messages(title, results, limit=None):
    print(f"\n{title}: {len(results)}")
    shown = results if limit is None else results[:limit]
    for r in shown:
        meta = "".join(f" {c}={r[c]}" for c in ("style", "campaign") if r.get(c))
        print(f"  [line {r['line']}] {r['verdict']} score={r['score']:.3f}{meta} "
              f"reasons={', '.join(r['reasons'])}")
        print(f"    {r['message']}")
    if len(shown) < len(results):
        print(f"  ... {len(results) - len(shown)} more not shown")


def report(results, columns, show_all_blocked=False) -> dict:
    summary = summarize(results)
    totals = summary["totals"]

    print("\nTotals:")
    print(f"  {'true label':<10} {'count':>6} {'block':>6} {'warn':>6} {'deliver':>8}")
    for name, t in totals.items():
        print(f"  {name:<10} {sum(t.values()):>6} {t['block']:>6} {t['warn']:>6} {t['deliver']:>8}")

    print("\nRates:")
    phish, legit = totals["phish"], totals["legit"]
    n_phish, n_legit = sum(phish.values()), sum(legit.values())
    if n_phish:
        print(f"  phish detected (block+warn): {_rate(phish['block'] + phish['warn'], n_phish)}")
        print(f"  phish hard_block:            {_rate(phish['block'], n_phish)}")
    if n_legit:
        print(f"  legit false_block:           {_rate(legit['block'], n_legit)}")
        print(f"  legit warn:                  {_rate(legit['warn'], n_legit)}")
        print(f"  legit deliver:               {_rate(legit['deliver'], n_legit)}")
    hits = summary["feed_hits"]
    print(f"  feed-hit rows:               {sum(hits.values())} "
          f"(phish={hits['phish']}, legit={hits['legit']})")

    for column in ("style", "campaign"):
        if column in columns:
            _print_breakdown(results, column)

    _print_messages("BLOCKED LEGIT", summary["blocked_legit"])
    _print_messages("WARNED LEGIT", summary["warned_legit"], MAX_WARNED_LEGIT)
    _print_messages("MISSED PHISH (delivered)", summary["missed_phish"])
    blocked = summary["blocked_phish"]
    total_blocked = len(blocked) + len(summary["blocked_legit"])
    if show_all_blocked or total_blocked <= MAX_BLOCKED_PHISH:
        _print_messages("BLOCKED PHISH", blocked)
    else:
        print(f"\nBLOCKED PHISH: {len(blocked)} (use --show-all-blocked to list them)")
    return summary


def main(argv=None) -> dict:
    parser = argparse.ArgumentParser(prog="eval_v2", description=__doc__)
    parser.add_argument("tsv_path")
    feed_group = parser.add_mutually_exclusive_group()
    feed_group.add_argument("--feed", help="phishing domain feed file")
    feed_group.add_argument("--no-feed", action="store_true")
    parser.add_argument("--model", default=str(DEFAULT_MODEL))
    parser.add_argument("--live-rdap", action="store_true", help="query domain age over the network")
    parser.add_argument("--show-all-blocked", action="store_true")
    parser.add_argument("--assume-label", choices=("phish", "legit"))
    args = parser.parse_args(argv)

    # Windows consoles default to a legacy code page that cannot print Arabic.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    rows, columns, skipped = read_rows(args.tsv_path, args.assume_label)
    feed, source = resolve_feed(args.feed, args.no_feed)
    model = load_model(args.model)

    print(f"file={args.tsv_path} rows={len(rows)} feed_entries={len(feed)} "
          f"rdap={'live' if args.live_rdap else 'offline'}")
    print(f"feed: {source}")
    if not feed:
        print("WARNING: feed_entries=0, no feed-based detection in this run")
    if skipped:
        print(f"WARNING: skipped {len(skipped)} row(s):")
        for item in skipped:
            print(f"  {item}")
    if not rows:
        raise SystemExit("error: no usable rows")

    results = run(rows, model, feed, args.live_rdap)
    return report(results, columns, args.show_all_blocked)


if __name__ == "__main__":
    main()
