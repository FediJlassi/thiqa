"""Risk scoring for SIM swap requests.

The request is a dict with:
  msisdn: the number the request concerns (carried for context)
  contact_changed_days_ago: days since contact details changed, or None
  region: region/country of the request
  known_regions: regions normally used for this number
  days_since_last_activity: inactivity days before the request, or None
  recent_smishing: True when a smishing event for this number is recent

The score is 0-10. Any confirmed rule raises the score enough to require
enhanced verification; the function never returns a refusal.
"""

CONTACT_CHANGE_DAYS = 7
LONG_INACTIVITY_DAYS = 90
ENHANCED_VERIFICATION_SCORE = 2


def score_sim_request(request):
    reasons = []
    score = 0

    contact_changed_days = request.get("contact_changed_days_ago")
    if contact_changed_days is not None and 0 <= contact_changed_days <= CONTACT_CHANGE_DAYS:
        score += 3
        reasons.append(f"contact details changed {contact_changed_days} days ago")

    region = request.get("region")
    known_regions = request.get("known_regions") or []
    if region and known_regions and region not in known_regions:
        score += 2
        reasons.append(f"request region {region} is not a known region")

    inactivity_days = request.get("days_since_last_activity")
    if inactivity_days is not None and inactivity_days >= LONG_INACTIVITY_DAYS:
        score += 2
        reasons.append(f"no activity for {inactivity_days} days before the request")

    if request.get("recent_smishing") is True:
        score += 3
        reasons.append("recent smishing reported for this number")

    action = "enhanced_verification" if score >= ENHANCED_VERIFICATION_SCORE else "approve"
    return {"score": score, "reasons": reasons, "action": action}