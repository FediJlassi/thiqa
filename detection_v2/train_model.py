"""Train, save and report the text model.

Usage: py -3.11 -m detection_v2.train_model --corpus detection_v2/data/train.tsv \
           --test detection_v2/data/test.tsv --out detection_v2/model_v2.joblib --method sigmoid
"""

import argparse
import sys
from pathlib import Path

from detection_v2.text_model import evaluate, top_ngrams, train


def print_ngrams(model: dict, prefix: str, kind: str, top_k: int = 20) -> None:
    for label, items in zip(("phish", "legit"), top_ngrams(model, top_k=top_k, prefix=prefix)):
        print(f"\nTop {top_k} {kind} n-grams for {label}:")
        for rank, (name, weight) in enumerate(items, 1):
            # repr() keeps the leading/trailing spaces of char_wb n-grams visible.
            print(f"  {rank:>2}. {name.removeprefix(prefix)!r:<24} {weight:+.4f}")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", required=True, type=Path, help="training TSV")
    parser.add_argument("--test", type=Path, help="held-out TSV (default: test.tsv next to --corpus)")
    parser.add_argument("--out", required=True, type=Path, help="output joblib artifact")
    parser.add_argument("--method", choices=("sigmoid", "isotonic"), default="sigmoid")
    args = parser.parse_args(argv)

    # N-grams contain Arabic, which the default Windows code page cannot encode.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    test_path = args.test
    if test_path is None:
        sibling = args.corpus.with_name("test.tsv")
        test_path = sibling if sibling.is_file() else None

    model = train(args.corpus, out_path=args.out, calibration_method=args.method)
    print(f"Saved model to {args.out}")

    evaluate(model, args.corpus, title=f"Sanity check on training data ({args.corpus})")
    if test_path:
        evaluate(model, test_path, title=f"Held-out test ({test_path})")
    else:
        print("\nNo test file found: skipping held-out evaluation.")

    print_ngrams(model, "char__", "char")
    print_ngrams(model, "word__", "word")


if __name__ == "__main__":
    main()
