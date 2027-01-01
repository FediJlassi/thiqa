"""Which SMS are analysed, and when one may be blocked. Nothing here stores message text."""
from detector import score_sms, URL_RE

def decide(text, model, foreign_sender=False, registered_sender=False):
    # Point 1: only messages carrying a link, from a sender that is not registered, are analysed.
    if registered_sender or not URL_RE.search(text):
        return {"action": "deliver", "analysed": False}
    r = score_sms(text, model, foreign_sender)
    worst = max(l["score"] for l in r["links"])
    # Point 2: blocking needs BOTH strong link evidence and a suspicious text.
    if worst >= 0.75 and r["p_text"] >= 0.5: action = "block"
    elif worst >= 0.65 or (worst > 0.4 and r["p_text"] >= 0.5): action = "warn"
    else: action = "deliver"
    return {"action": action, "analysed": True, "p_text": r["p_text"], "links": r["links"]}
