"""Offline tests for detection_v2.fusion: fake model, fake domain ages."""

import numpy as np
import pytest

from detection_v2 import fusion, url_tools
from detection_v2.brands import BRANDS


class _Vectorizer:
    def transform(self, messages):
        return messages


class _Classifier:
    def __init__(self, p):
        self.p = p

    def predict_proba(self, features):
        return np.array([[1 - self.p, self.p]] * len(features))


def fake_model(p):
    return {"vectorizer": _Vectorizer(), "classifier": _Classifier(p), "phish_class_idx": 1}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network access in test")

    monkeypatch.setattr(url_tools.requests, "get", forbidden)
    monkeypatch.setattr(url_tools, "domain_age_days", lambda domain: None)


def run(body, sender=None, p=0.05, feed=None, age=None, sender_verified=False):
    result = fusion.decide(body, sender, fake_model(p), feed or set(), BRANDS,
                           domain_age_fn=lambda domain: age,
                           sender_verified=sender_verified)
    assert set(result) == {"verdict", "score", "reasons"}
    assert 0.0 <= result["score"] <= 1.0
    assert isinstance(result["reasons"], list) and result["reasons"]
    assert all(isinstance(r, str) and r for r in result["reasons"])
    return result


def has(result, text):
    return any(text in reason for reason in result["reasons"])


def test_official_url_with_scary_text():
    r = run("Votre compte sera suspendu, payez 120 DT sur https://www.poste.tn/fr", p=0.99)
    assert r == {"verdict": "deliver", "score": 0.0, "reasons": ["official_allowlist"]}


@pytest.mark.parametrize("body", [
    "Voir https://poste.tn puis http://evil-pay.xyz/login",
    "Voir https://poste.tn/fr,http://evil-pay.xyz/login",
    "poste.tn ou evil-pay.xyz.Merci",
    "poste.tn ou evil-pay.xyzشكرا",
    "poste.tn ou evil-pay\u200b.xyz",
    "poste.tn et evil-pay.xyz,contact@poste.tn",
    r"https://evil-pay.xyz\@poste.tn",
    "https://poste.tn:443@evil-pay.xyz",
    "poste.tn@evil-pay.xyz",
    "https://pοste.tn/login",  # Greek omicron
])
def test_any_non_official_url_defeats_allowlist(body):
    r = run(body, sender="poste.tn", p=0.96)
    assert r["verdict"] != "deliver"
    assert not has(r, "official_allowlist")
    assert r["score"] >= 0.96 and has(r, "text_high_risk")


def test_official_sender_cannot_bypass_bad_link():
    r = run("Cliquez http://evil-pay.xyz/login", sender="La Poste Tunisienne", p=0.8)
    assert r["verdict"] == "warn"


def test_official_sender_without_url():
    assert run("Votre colis est arrivé", sender="poste.tn", p=0.99)["score"] == 0.0
    r = run("Votre colis est arrivé", sender="evil.xyz", p=0.99)
    assert r["verdict"] == "warn" and not has(r, "official_allowlist")


@pytest.mark.parametrize("entry", ["EVIL-site.com", "https://evil-site.com/a/"])
def test_feed_hit_blocks(entry):
    r = run("Voir http://evil-site.com/a", feed={entry})
    assert r["verdict"] == "block" and r["score"] == 1.0 and has(r, "feed")


@pytest.mark.parametrize("domain", ["attt-tn.com", "attl-tn.com", "p0ste-tn.com", "stb-secure.com"])
def test_impersonation_blocks(domain):
    r = run(f"Voir http://{domain}")
    assert r["verdict"] == "block" and r["score"] == 0.95 and has(r, "impersonation")


@pytest.mark.parametrize("domain", ["abc.com", "education.com", "porter.com", "state.com"])
def test_unrelated_domains_are_not_impersonation(domain):
    assert run(f"Voir http://{domain}")["verdict"] == "deliver"


def test_young_domain_with_brand_blocks():
    r = run("STEG: payez votre facture http://facture-rapide.com", age=5)
    assert r["verdict"] == "block" and r["score"] == 0.90
    assert has(r, "young_domain") and has(r, "brand")


def test_young_domain_without_brand_warns():
    r = run("Regarde http://photos-vacances.com", age=5)
    assert r["verdict"] == "warn" and r["score"] == 0.70
    assert has(r, "young_domain:photos-vacances.com:5d")


def test_unknown_age_clean_text_delivers():
    assert run("STEG http://photos-vacances.com", age=None)["verdict"] == "deliver"


def test_age_lookup_error_is_safe():
    def broken(domain):
        raise TimeoutError

    r = fusion.decide("STEG http://photos-vacances.com", None, fake_model(0.05), set(),
                      BRANDS, domain_age_fn=broken)
    assert r["verdict"] == "deliver" and r["reasons"]


def test_default_age_lookup_is_url_tools(monkeypatch):
    monkeypatch.setattr(url_tools, "domain_age_days", lambda domain: 3)
    r = fusion.decide("http://photos-vacances.com", None, fake_model(0.05), set(), BRANDS)
    assert r["verdict"] == "warn"


def test_shortener_only_warns():
    r = run("Regarde bit.ly/abc", p=0.10)
    assert r["verdict"] == "warn" and has(r, "shortener:bit.ly")


def test_lexical_flags_only_warns():
    r = run("Regarde http://a.b.c.photos.xyz/https/page", p=0.10)
    assert r["verdict"] == "warn" and has(r, "lexical_flags")


def test_clean_message_delivers():
    r = run("On se voit demain à 14:30.Merci", p=0.05)
    assert r == {"verdict": "deliver", "score": 0.05, "reasons": ["no_suspicious_signals"]}


@pytest.mark.parametrize("p,verdict", [
    (0.69, "deliver"), (0.70, "warn"), (0.80, "warn"),
    (0.94, "warn"), (0.95, "warn"), (0.96, "warn"),
])
def test_text_thresholds(p, verdict):
    assert run("Message sans lien", p=p)["verdict"] == verdict


@pytest.mark.parametrize("p,linked,linkless", [
    (0.54, "deliver", "deliver"),
    (0.55, "warn", "deliver"),
    (0.60, "warn", "deliver"),
    (0.96, "warn", "warn"),
])
def test_text_thresholds_with_and_without_url(p, linked, linkless):
    linked_result = run("Voir http://photos-vacances.com", p=p)
    assert linked_result["verdict"] == linked
    assert run("Message sans lien", p=p)["verdict"] == linkless
    if p == 0.96:
        assert linked_result["score"] >= 0.96
        assert has(linked_result, "text_high_risk")


def test_text_reasons():
    assert has(run("Voir http://photos-vacances.com", p=0.60), "text_suspicious_with_url:0.600")
    assert has(run("Message sans lien", p=0.80), "text_suspicious:0.800")
    assert has(run("Message sans lien", p=0.96), "text_high_risk:0.960")


def test_ip_host_with_brand_blocks():
    r = run("STEG: payez http://185.220.101.18/pay.php")
    assert r["verdict"] == "block" and r["score"] == 0.90
    assert has(r, "ip_host_brand:185.220.101.18")


def test_ip_host_without_brand_warns():
    r = run("Regarde http://185.220.101.18/info", p=0.05)
    assert r["verdict"] == "warn" and r["score"] == 0.70
    assert has(r, "ip_host:185.220.101.18")
    assert not has(r, "ip_host_brand")


@pytest.mark.parametrize("domain", ["d17pay.xyz", "stbsecure.com", "stbfacture.com"])
def test_glued_short_brand_blocks(domain):
    r = run(f"Voir {domain}")
    assert r["verdict"] == "block" and has(r, f"impersonation:{domain}")


@pytest.mark.parametrize("domain", ["d17pey.xyz", "stbsecur.com"])
def test_glued_short_brand_needs_exact_match(domain):
    assert not has(run(f"Voir {domain}"), "impersonation")


@pytest.mark.parametrize("url", [
    "https://evil-notice.top/secure/login",
    "https://evil-notice.info/a?token=abc",
    "https://evil-notice.online/paiement",
])
def test_suspicious_tld_lure_warns(url):
    r = run(f"Voir {url}", p=0.10)
    assert r["verdict"] == "warn" and has(r, "suspicious_tld_lure")


@pytest.mark.parametrize("url", [
    "https://evil-notice.top/photos",
    "https://evil-notice.com/secure/login",
])
def test_tld_lure_needs_both_signals(url):
    assert not has(run(f"Voir {url}", p=0.10), "suspicious_tld_lure")


@pytest.mark.parametrize("url", [
    "https://d17.poste.tn/paiement",
    "https://www.stb.com.tn/x",
    "www.impots.finances.gov.tn",
    "(https://www.poste.tn).",
])
def test_official_subdomains_deliver(url):
    assert run(f"Voir {url}", p=0.99)["reasons"] == ["official_allowlist"]


def test_gov_allowlist_official_finance_subdomain():
    r = fusion.decide("https://amendes.finances.gov.tn/", None, fake_model(0.05),
                      set(), BRANDS)
    assert r["verdict"] == "deliver" and "official_allowlist" in r["reasons"]


@pytest.mark.parametrize("domain", ["finances.gov.tn", "tunisie.gov.tn"])
def test_gov_allowlist_default_and_can_be_disabled(domain):
    body = f"https://{domain}/"
    brands = {"Other": ["other.tn"]}

    default = fusion.decide(body, None, fake_model(0.05), set(), brands)
    assert default["verdict"] == "deliver"
    assert "official_allowlist" in default["reasons"]

    disabled = fusion.decide(body, None, fake_model(0.05), set(), brands,
                             gov_allowlist=())
    assert "official_allowlist" not in disabled["reasons"]


@pytest.mark.parametrize("body", [
    "Livreur à l'appareil ... Donnez-moi le code reçu par SMS",
    "أرسل لي رمز التحقق",
    "a3tini el code sms",
    "ab3athli code de verification",
])
def test_credential_otp_ask_warns_only(body):
    r = run(body, p=0.99)
    assert r["verdict"] == "warn"
    assert "credential_otp_ask" in r["reasons"]


@pytest.mark.parametrize("body", [
    "Ne partagez pas votre code SMS.",
    "لا تشارك هذا الرمز مع أحد",
    "ma ta3tich el code",
    "jamais ntalbou el code",
])
def test_credential_otp_ask_ignores_negated_requests(body):
    assert not has(run(body), "credential_otp_ask")


@pytest.mark.parametrize("body", [
    "Votre code est 123456. Ne le partagez avec personne",
    "رمز التحقق هو 482910. لا تشارك هذا الرمز مع أحد",
    "Code de confirmation: 9931",
    "El code mte3ek 123456. Ma tpartagich el code",
])
def test_credential_otp_ask_ignores_legit_otp_notices(body):
    assert not has(run(body), "credential_otp_ask")


@pytest.mark.parametrize("body", [
    "Confirmez votre rendez-vous",
    "Présentez votre carte d'identité",
    "Votre carte bancaire expire bientôt",
])
def test_credential_otp_ask_ignores_harmless_requests(body):
    assert not has(run(body), "credential_otp_ask")


def test_credential_otp_ask_checks_negation_per_clause():
    r = run("Ne partagez pas votre code avec d'autres, mais envoyez-le moi maintenant")
    assert r["verdict"] == "warn"
    assert "credential_otp_ask" in r["reasons"]


def test_credential_otp_ask_with_non_official_url_never_blocks():
    r = run("a3tini el code sms sur http://photos-vacances.com", p=0.05)
    assert r["verdict"] == "warn"
    assert "credential_otp_ask" in r["reasons"]


@pytest.mark.parametrize("body", ["", None, 123])
def test_credential_otp_ask_handles_empty_and_non_string_input(body):
    assert not fusion._has_credential_otp_ask(body)


def test_amende_tn_is_not_allowlisted():
    r = fusion.decide("https://amende.tn/paiement", None, fake_model(0.99), set(), BRANDS)
    assert r["verdict"] == "warn"
    assert "official_allowlist" not in r["reasons"]


def test_finances_word_does_not_trigger_impersonation():
    r = fusion.decide("https://conseil-finances.tn/", None, fake_model(0.10),
                      set(), BRANDS)
    assert r["verdict"] == "deliver"


def test_biat_official_domain_delivers():
    r = fusion.decide("https://biat.com.tn/espace", None, fake_model(0.05), set(), BRANDS)
    assert r["verdict"] == "deliver" and "official_allowlist" in r["reasons"]


def test_at_trick_rejected():
    r = run("https://poste.tn@evil-site.xyz/pay", p=0.80)
    assert r["verdict"] != "deliver"
    assert not has(r, "official_allowlist")


@pytest.mark.parametrize("body", [
    "Poste Tunisienne: confirmez votre livraison",
    "Votre compte BIAT sera verifie",
])
def test_verified_foreign_numeric_sender_with_tn_brand_warns(body):
    r = run(body, sender="+447700900123", p=0.05, sender_verified=True)
    assert r["verdict"] == "warn"
    assert has(r, "foreign_sender_tn_brand")
    assert r["verdict"] != "block"


def test_verified_0033_foreign_sender_with_tn_brand_warns():
    r = run("Poste Tunisienne: action requise", sender="0033612345678",
            p=0.05, sender_verified=True)
    assert r["verdict"] == "warn"
    assert has(r, "foreign_sender_tn_brand")


def test_unverified_foreign_sender_does_not_trigger_brand_rule():
    r = run("BIAT: confirmez votre compte", sender="+447700900123", p=0.05)
    assert not has(r, "foreign_sender_tn_brand")

    r = run("BIAT: confirmez votre compte", sender="+447700900123", p=0.05,
            sender_verified=False)
    assert not has(r, "foreign_sender_tn_brand")


@pytest.mark.parametrize("sender", ["BANQUE", "85858"])
def test_non_numeric_verified_sender_does_not_trigger_brand_rule(sender):
    r = run("BIAT: confirmez votre compte", sender=sender, p=0.05,
            sender_verified=True)
    assert not has(r, "foreign_sender_tn_brand")


def test_verified_plus216_sender_does_not_trigger_and_does_not_allowlist_phish():
    r = run("BIAT: confirmez votre compte http://evil-pay.xyz/pay",
            sender="+21620123456", p=0.05, sender_verified=True)
    assert not has(r, "foreign_sender_tn_brand")
    assert r["verdict"] != "deliver"
    assert not has(r, "official_allowlist")


def test_foreign_verified_sender_with_official_url_delivers():
    r = run("Poste Tunisienne: votre colis est pret https://www.poste.tn",
            sender="+447700900123", p=0.05, sender_verified=True)
    assert r == {"verdict": "deliver", "score": 0.0, "reasons": ["official_allowlist"]}


def test_foreign_verified_sender_without_tn_brand_does_not_trigger():
    r = run("Bonjour, veuillez confirmer votre rendez-vous",
            sender="+447700900123", p=0.05, sender_verified=True)
    assert not has(r, "foreign_sender_tn_brand")
