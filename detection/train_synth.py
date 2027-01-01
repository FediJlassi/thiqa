"""Train on synthetic messages only; test on templates never seen in training."""
import random, joblib, pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from detector import normalize
from policy import decide

def rows(path):
    return [l.rstrip("\n").split("\t") for l in open(path, encoding="utf-8") if l.strip()]

random.seed(42)
train = []
for y, style, tpl in rows("templates_train.tsv"):
    for _ in range(20):
        t = tpl.replace("{amt}", str(random.randint(3, 900))).replace("{code}", str(random.randint(100000, 999999)))
        t = t.replace("{bad}", "http://" + random.choice(["amende","poste","d17","biat","colis","steg","cadeau","secure"]) + random.choice(["-tn","-pay","-verif","-info"]) + random.choice([".online",".top",".site",".click",".com"]))
        t = t.replace("{good}", random.choice(["https://www.poste.tn","https://www.ooredoo.tn","https://www.biat.com.tn","https://www.orange.tn"]))
        train.append((t, int(y)))
X, y = zip(*train)
model = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5), sublinear_tf=True),
                      LogisticRegression(C=4, class_weight="balanced", max_iter=2000))
model.fit([normalize(t) for t in X], y)
joblib.dump(model, "model.joblib")

test = pd.read_csv("tn_sanity.tsv", sep="\t", names=["y","style","text"])
res = [decide(t, model) for t in test.text]
test["action"] = [r["action"] for r in res]
test["analysed"] = [r["analysed"] for r in res]
for label, name in [(1,"smishing"), (0,"legitimate")]:
    s = test[test.y == label]
    print(name, len(s), "| analysed", int(s.analysed.sum()), "|", s.action.value_counts().to_dict())
