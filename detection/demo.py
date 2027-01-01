
import argparse
import time
from pathlib import Path

import joblib

from detector import correlate
from policy import decide
from sim_risk import score_sim_request

VICTIM = "+21600000000"
ATTACKER = "+21699999999"
AMOUNT = "1 500 TND"
SMS_TEXT = "Amende impayee, payez: http://amende-tn.online"
MODEL_PATH = Path(__file__).with_name("model.joblib")
PAUSE = 0.45

swapped = set()


def check_sim_swap(msisdn):
    return {"swapped": msisdn in swapped}


class Timeline:
    def __init__(self):
        self.t = 0.0

    def beat(self, who, text, gap=PAUSE, advance=0):
        self.t += advance
        print(f"t={self.t:>4.0f}s | {who:<9} | {text}")
        time.sleep(gap)


def header(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def attack_events():
    return [
        {"t": 0, "msisdn": VICTIM, "type": "smishing"},
        {"t": 60, "msisdn": VICTIM, "type": "sim_swap"},
        {"t": 90, "msisdn": VICTIM, "type": "otp"},
        {"t": 120, "msisdn": VICTIM, "type": "otp"},
        {"t": 150, "msisdn": VICTIM, "type": "otp"},
    ]


def run_without_thiqa():
    header("SCENARIO 1 - WITHOUT THIQA (legacy operator and bank, no checks)")
    tl = Timeline()

    tl.beat("operator", f"SMS delivered to {VICTIM}: \"{SMS_TEXT}\"")
    tl.beat("operator", "SIM swap completed on the victim's number (no checks).", advance=60, gap=0.7)
    for i, code in enumerate(("483920", "517044", "629183"), start=1):
        tl.beat("network", f"OTP {i}/3 delivered to the swapped number: {code}", advance=30)
    tl.beat("bank", f"Attacker requests a transfer of {AMOUNT} to {ATTACKER}.", advance=60)
    tl.beat("bank", "No SIM-swap check is performed. Transfer approved.", gap=0.9)
    tl.beat("system", f"MONEY STOLEN: {AMOUNT} sent to {ATTACKER}.", gap=1.0)
    print("\nResult: the attack succeeds and the money is stolen.")


def run_with_thiqa():
    header("SCENARIO 2 - WITH THIQA (scoring, SIM-swap check, correlation)")
    tl = Timeline()
    model = joblib.load(MODEL_PATH)
    print(f"model loaded: {MODEL_PATH.name}")

    tl.beat("THIQA", "Scores the SMS with policy.decide() and the model.", gap=0.7)
    verdict = decide(SMS_TEXT, model, foreign_sender=False, registered_sender=False)
    print(f"  action={verdict['action']} analysed={verdict['analysed']} p_text={verdict['p_text']}")
    for link in verdict.get("links", []):
        print(f"  link {link['host']} score={link['score']} reasons={', '.join(link['reasons'])}")

    if verdict["action"] == "block":
        tl.beat("THIQA", "SMS BLOCKED by the operator firewall (first barrier).", gap=0.9)
        print("  Assuming the SMS slipped through anyway, to show the next barriers.")
    else:
        tl.beat("THIQA", f"SMS would be delivered ({verdict['action']}).", gap=0.9)
        print("  Continuing as if the SMS was delivered.")

    tl.beat("operator", f"SMS delivered to {VICTIM}: \"{SMS_TEXT}\"")

    sim_request = {
        "msisdn": VICTIM,
        "contact_changed_days_ago": 2,
        "region": "CA",
        "known_regions": ["TN"],
        "days_since_last_activity": 180,
        "recent_smishing": True,
    }
    tl.beat("THIQA", "Scoring the SIM swap request with score_sim_request().", gap=0.7)
    risk = score_sim_request(sim_request)
    print(f"  score={risk['score']} action={risk['action']}")
    for reason in risk["reasons"]:
        print(f"  - {reason}")
    tl.beat("THIQA", "Enhanced verification required, but the fraudster passes it anyway.", gap=0.9)
    tl.beat("operator", "SIM swap completed on the victim's number.", advance=60, gap=0.9)
    swapped.add(VICTIM)
    print(f"  check_sim_swap({VICTIM}) -> {check_sim_swap(VICTIM)}")

    for i, code in enumerate(("483920", "517044", "629183"), start=1):
        tl.beat("network", f"OTP {i}/3 delivered to the swapped number: {code}", advance=30)

    tl.beat("bank", f"Attacker requests a transfer of {AMOUNT} to {ATTACKER}.", advance=60)
    result = check_sim_swap(VICTIM)
    print(f"  bank calls check_sim_swap({VICTIM}) -> {result}")
    if result["swapped"]:
        tl.beat("bank", "REFUSED: SIM swap detected. No money is sent.", gap=1.1)
    else:
        tl.beat("bank", "Approved: no swap detected.", gap=1.1)

    tl.beat("THIQA", "Correlating the events.", gap=0.7)
    incidents = correlate(attack_events())
    print(f"  detector.correlate(events) -> {incidents}")
    assert len(incidents) == 1, incidents
    incident = incidents[0]
    print(
        "  1 incident raised: "
        f"msisdn={incident['msisdn']} severity={incident['severity']} "
        f"otp_count={incident['otp_count']} prior_smishing={incident['prior_smishing']}"
    )
    print("\nResult: the transfer is blocked and the attack is detected.")


def main():
    parser = argparse.ArgumentParser(description="Run the THIQA smishing/SIM-swap demo.")
    parser.add_argument(
        "--scenario",
        choices=["both", "without", "with"],
        default="both",
        help="which attack to run (default: both)",
    )
    args = parser.parse_args()

    if args.scenario in ("both", "without"):
        run_without_thiqa()
    if args.scenario in ("both", "with"):
        run_with_thiqa()


if __name__ == "__main__":
    main()