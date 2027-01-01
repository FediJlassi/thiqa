import sys

import joblib
from pathlib import Path

from policy import decide

MODEL_PATH = Path(__file__).with_name("model.joblib")
DATA_PATH = Path(__file__).with_name(sys.argv[1] if len(sys.argv) > 1 else "legit_test.tsv")

sys.stdout.reconfigure(encoding="utf-8")

model = joblib.load(MODEL_PATH)

rows = []
with DATA_PATH.open(encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        style, text = line.split("\t", 1)
        rows.append((style, text))

actions = {"block": 0, "warn": 0, "deliver": 0}
per_style = {}
flagged = []
for style, text in rows:
    res = decide(text, model)
    action = res["action"]
    actions[action] = actions.get(action, 0) + 1
    per_style.setdefault(style, {"block": 0, "warn": 0, "deliver": 0})
    per_style[style][action] = per_style[style].get(action, 0) + 1
    if action in ("block", "warn"):
        flagged.append((style, text, action))

print(f"total: {len(rows)}")
print(f"block: {actions['block']}  warn: {actions['warn']}  deliver: {actions['deliver']}")
print()
for style in sorted(per_style):
    c = per_style[style]
    print(f"{style}: block={c['block']} warn={c['warn']} deliver={c['deliver']} total={sum(c.values())}")
print()
for style, text, action in flagged:
    print(f"[{action}] ({style}) {text}")
