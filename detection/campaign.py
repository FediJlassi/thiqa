"""Détection de campagne de smishing par volume et similarité. Le texte n'est pas conservé."""
from datetime import timedelta
from difflib import SequenceMatcher

from detection.detector import URL_RE, normalize

REGISTERED_SENDERS = {"BANQUE", "OOREDOO", "ORANGE", "TT"}


def find_campaigns(messages, min_recipients=20, similarity=0.85, window=timedelta(hours=24)):
    """messages : [(msisdn, sender, body, instant)]. Rend les groupes massifs avec lien."""
    groups = []                                     # [texte normalisé, [(instant, msisdn)]]
    exact = {}
    for msisdn, sender, body, instant in messages:
        if sender in REGISTERED_SENDERS or not URL_RE.search(body):
            continue
        text = normalize(body)
        group = exact.get(text)
        if group is None:
            group = next((g for g in groups
                          if SequenceMatcher(None, g[0], text).ratio() >= similarity), None)
            if group is None:
                group = [text, []]
                groups.append(group)
            exact[text] = group
        group[1].append((instant, msisdn))

    campaigns = []
    for text, hits in groups:
        hits.sort()
        start = 0
        for end in range(len(hits)):
            while hits[end][0] - hits[start][0] > window:
                start += 1
            if len({m for _, m in hits[start:end + 1]}) >= min_recipients:
                campaigns.append({"pattern": text, "recipients": len({m for _, m in hits}),
                                  "first_seen": hits[0][0]})
                break
    return campaigns
