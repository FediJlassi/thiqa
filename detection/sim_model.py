"""Forêt aléatoire sur les demandes de changement de SIM, avec explication de chaque score.

    python -m detection.sim_model      (entraîne sur la base simulée)
"""
from pathlib import Path

import joblib

from detection.network_data import labels, sim_changes

MODEL_PATH = Path(__file__).with_name("data") / "sim_model.joblib"

FEATURES = {
    "days_since_contact_change": "coordonnées modifiées récemment",
    "region_mismatch": "région inhabituelle",
    "inactive_days": "inactivité avant la demande",
    "auth_codes_first_hour": "codes d'authentification après activation",
    "procedure_minutes": "durée de la procédure",
}
NEVER = 999


def features(change):
    contact = change["contact_changed_days_ago"]
    return [NEVER if contact is None else contact,
            int(change["region"] not in change["known_regions"]),
            change["days_since_last_activity"] or 0,
            change["auth_codes_first_hour"],
            change["procedure_minutes"]]


def split(changes):
    """Même découpage pour l'entraînement et les mesures."""
    from sklearn.model_selection import train_test_split

    truth = labels()
    y = [truth[c["msisdn"]] for c in changes]
    return train_test_split(changes, y, test_size=0.3, stratify=y, random_state=42)


def train(save=True):
    from sklearn.ensemble import RandomForestClassifier

    train_changes, _, y_train, _ = split(sim_changes())
    model = RandomForestClassifier(n_estimators=100, max_depth=6, min_samples_leaf=3,
                                   class_weight="balanced", random_state=42)
    model.fit([features(c) for c in train_changes], y_train)
    if save:
        MODEL_PATH.parent.mkdir(exist_ok=True)
        joblib.dump(model, MODEL_PATH)
    return model


def explain(model, change):
    """Score (0 à 1) et part de chaque variable, suivie le long des arbres."""
    row = features(change)
    parts = [0.0] * len(row)
    for estimator in model.estimators_:
        tree, node = estimator.tree_, 0
        while tree.children_left[node] != -1:
            feature = tree.feature[node]
            left = row[feature] <= tree.threshold[node]
            child = tree.children_left[node] if left else tree.children_right[node]
            parts[feature] += (tree.value[child][0][1] / tree.value[child][0].sum()
                               - tree.value[node][0][1] / tree.value[node][0].sum())
            node = child
    parts = [p / len(model.estimators_) for p in parts]
    reasons = [{"factor": label, "value": None if value == NEVER else value,
                "effect": round(float(part), 2)}
               for (label, value, part) in zip(FEATURES.values(), row, parts)]
    return {"score": round(float(model.predict_proba([row])[0][1]), 2),
            "reasons": sorted(reasons, key=lambda r: -r["effect"])}


if __name__ == "__main__":
    train()
    print(f"modèle enregistré : {MODEL_PATH}")
