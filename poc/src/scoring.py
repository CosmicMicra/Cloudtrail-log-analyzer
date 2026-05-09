from .config import RISK_THRESHOLDS, SCORE_WEIGHTS
from .models import EventFeatures


def score_features(features: EventFeatures) -> EventFeatures:
    score = (
        SCORE_WEIGHTS["hour"] * features.f_hour_anom
        + SCORE_WEIGHTS["ip"] * features.f_ip_novelty
        + SCORE_WEIGHTS["rarity"] * features.f_iam_rarity
    )

    if score >= RISK_THRESHOLDS["HIGH"]:
        risk = "HIGH"
    elif score >= RISK_THRESHOLDS["MEDIUM"]:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    features.event_score = round(score, 4)
    features.risk = risk
    return features
