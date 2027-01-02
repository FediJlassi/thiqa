import pytest

from detection_v2 import text_model
from detection_v2.tests import test_corpus

HEADER = "label\tstyle\tcampaign\tmessage"
TEMPLATES = [
    ("phish", "fr", "road_fine", "Amende impayée, réglez {n} DT ici http://amende-{n}.top/pay"),
    ("phish", "ar", "poste_d17", "طردك محجوز، ادفع {n} د.ت عبر الرابط http://poste-{n}.xyz"),
    ("phish", "arz", "otp_linkless", "بعثتلك كود بالغلط، ابعثهولي توة {n}"),
    ("phish", "tn", "otp_linkless", "b3athtlek code bel ghalet, ab3athouli tawa {n}"),
    ("phish", "fr", "otp_link", "Pour annuler le débit envoyez le code reçu ou cliquez bit.ly/a{n}"),
    ("phish", "tn", "telecom", "Nomerok bech yet9as, khalles tawa hne http://tt-{n}.click"),
    ("legit", "fr", "legit_bank", "Virement reçu de {n} DT, merci de votre confiance."),
    ("legit", "ar", "legit_otp", "رمز التحقق الخاص بك هو {n}. لا تشاركه مع أي شخص."),
    ("legit", "arz", "legit_telecom", "تشرجى {n} دينار في نومروك، يعيشك على ثقتك."),
    ("legit", "tn", "legit_casual", "Ya sahbi winek? nestanna fik fel 9ahwa men {n}"),
    ("legit", "fr", "legit_otp", "Votre code de vérification est {n}. Ne le communiquez à personne."),
    ("legit", "tn", "legit_telecom", "Forfait internet mte3ek youfa ghodwa, chouf el 3oroudh {n}"),
]


@pytest.fixture(scope="module")
def tsv(tmp_path_factory):
    path = tmp_path_factory.mktemp("data") / "train.tsv"
    lines = [HEADER] + [
        f"{label}\t{style}\t{campaign}\t{text.format(n=1000 + i)}"
        for label, style, campaign, text in TEMPLATES
        for i in range(5)
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def model(tsv):
    return text_model.train(tsv)


@pytest.mark.parametrize("method", ["sigmoid", "isotonic"])
def test_train_and_load_round_trip(tsv, tmp_path, method):
    out = tmp_path / "model.joblib"
    trained = text_model.train(tsv, out_path=out, calibration_method=method)
    loaded = text_model.load_model(out)
    messages = ["ابعثهولي الكود توة", "Virement reçu de 20 DT"]

    assert set(loaded) == {"vectorizer", "classifier", "phish_class_idx", "calibration_method", "preprocess"}
    assert loaded["preprocess"] == "strip_urls_and_phones_v2"
    assert loaded["calibration_method"] == method
    assert loaded["classifier"].classes_[loaded["phish_class_idx"]] == 1
    assert text_model.predict_proba(loaded, messages) == pytest.approx(text_model.predict_proba(trained, messages))


def test_calibration_folds_never_share_a_skeleton(tsv, model):
    groups = [text_model.normalize_skeleton(r["message"]) for r in text_model.load_rows(tsv)]
    splits = model["classifier"].cv
    assert len(splits) == 3
    for train_idx, val_idx in splits:
        assert {groups[i] for i in train_idx}.isdisjoint(groups[i] for i in val_idx)


def test_predict_proba(model):
    messages = ["b3athtlek code bel ghalet", "رمز التحقق الخاص بك", "", "hello"]
    probs = text_model.predict_proba(model, messages)
    assert isinstance(probs, list) and len(probs) == len(messages)
    assert all(type(p) is float and 0.0 <= p <= 1.0 for p in probs)
    assert text_model.predict_proba(model, []) == []


@pytest.mark.parametrize("prefix", ["char__", "word__"])
def test_top_ngrams(model, tmp_path, prefix):
    import joblib

    path = tmp_path / "model.joblib"
    joblib.dump(model, path)
    loaded = text_model.load_model(path)
    assert "vectorizer" in loaded and "classifier" in loaded

    phish, legit = text_model.top_ngrams(loaded, prefix=prefix)
    assert len(phish) == len(legit) == 20
    assert all(name.startswith(prefix) for name, _ in phish + legit)
    assert [w for _, w in phish] == sorted((w for _, w in phish), reverse=True)
    assert [w for _, w in legit] == sorted(w for _, w in legit)
    assert phish[0][1] > 0 > legit[0][1]


def test_evaluate(model, tsv, capsys):
    result = text_model.evaluate(model, tsv, title="Fixture")
    output = capsys.readouterr().out

    assert set(result["overall"]) == {"count", "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "brier"}
    assert result["overall"]["count"] == 60
    assert set(result["per_style"]) == {"ar", "arz", "fr", "tn"}
    assert sum(s["count"] for s in result["per_style"].values()) == 60
    assert sum(s["phish_count"] for s in result["per_style"].values()) == 30
    assert result["per_campaign"]["otp_linkless"]["count"] == 10
    assert result["per_campaign"]["otp_linkless"]["label"] == "phish"
    assert len(result["calibration"]) == 10
    assert sum(b["count"] for b in result["calibration"]) == 60
    assert all(b["mean_pred"] is None for b in result["calibration"] if not b["count"])
    assert "<== LINKLESS OTP" in output


def test_quotes_in_messages_are_literal(tmp_path):
    path = tmp_path / "quotes.tsv"
    path.write_text(f'{HEADER}\nlegit\tfr\tlegit_casual\t"Salut\nlegit\tfr\tlegit_casual\tca va"\n', encoding="utf-8")
    assert [r["message"] for r in text_model.load_rows(path)] == ['"Salut', 'ca va"']


def test_skeleton_helper_matches_corpus_tests():
    messages = [text.format(n=123456) for *_, text in TEMPLATES]
    corpus = test_corpus.DATA_DIR / "corpus.tsv"
    if corpus.is_file():
        messages += [r["message"] for r in text_model.load_rows(corpus)]
    for message in messages:
        assert text_model.normalize_skeleton(message) == test_corpus.normalize_skeleton(message), message


@pytest.mark.parametrize(
    "url",
    [
        "http://a-b.top/x?id=1", "https://poste.tn/fr", "www.poste.tn", "poste.tn/fr", "poste.tn",
        "bit.ly/abc", "tinyurl.com/xyz", "attt-tn.com/pay", "185.220.101.4/pay", "http://185.220.101.4/a",
    ],
)
def test_clean_text_strips_urls(url):
    assert text_model.clean_text_for_model(f"voir {url} merci") == "voir merci"
    for glued in (f"ici:{url}", f"ici: {url}", f"ici:  {url}"):
        assert text_model.clean_text_for_model(glued) == "ici:"


@pytest.mark.parametrize(
    "text",
    [
        "3andek khatya, od5ol lel compte mte3ek D17 fi 24h wala 48h",
        "mte3ek.Od5ol 9bal 14:30, 47.500 DT dossier TN-12345 code 884210",
    ],
)
def test_clean_text_keeps_arabizi_and_other_digits(text):
    assert text_model.clean_text_for_model(text) == text


def test_phone_formats_are_equivalent(model):
    phones = ("97470341", "+21622709132", "+216 28 789 963", "+216 55123456", "22 123 456")
    messages = [f"b3athtlek code 3la {p}, ab3athouli" for p in phones]
    assert {text_model.clean_text_for_model(m) for m in messages} == {"b3athtlek code 3la , ab3athouli"}
    assert len(set(text_model.predict_proba(model, messages))) == 1


@pytest.mark.parametrize("url", ["http://a.top/x", "bit.ly/abc", "www.poste.tn"])
def test_glued_and_spaced_url_share_a_skeleton(url):
    for normalize in (text_model.normalize_skeleton, test_corpus.normalize_skeleton):
        assert normalize(f"من هنا:{url}") == normalize(f"من هنا: {url}") == "من هنا: <url>"
