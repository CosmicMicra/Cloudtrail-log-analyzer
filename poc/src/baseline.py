from datetime import datetime
from typing import Dict, Set

from .config import EMA_ALPHA, PRIVILEGED_EVENTS
from .models import EventFeatures, NormalizedEvent


def _parse_hour(ts: str) -> int:
    clean = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(clean).hour


class BaselineEngine:
    def __init__(self) -> None:
        self.entity_state: Dict[str, Dict[str, float]] = {}
        self.seen_ips: Dict[str, Set[str]] = {}

    def _init_entity(self, actor_arn: str) -> None:
        if actor_arn not in self.entity_state:
            self.entity_state[actor_arn] = {
                "hour_activity_ema": 0.0,
                "iam_privileged_ema": 0.0,
            }
            self.seen_ips[actor_arn] = set()

    def compute_features(self, event: NormalizedEvent) -> EventFeatures:
        self._init_entity(event.actor_arn)
        state = self.entity_state[event.actor_arn]
        actor_ips = self.seen_ips[event.actor_arn]

        hour = _parse_hour(event.ts)
        off_hours_flag = 1.0 if hour < 6 else 0.0
        privileged_flag = 1.0 if event.event_name in PRIVILEGED_EVENTS else 0.0
        ip_novelty = 1.0 if event.source_ip not in actor_ips else 0.0

        f_hour_anom = abs(off_hours_flag - state["hour_activity_ema"])
        f_iam_rarity = abs(privileged_flag - state["iam_privileged_ema"])
        f_ip_novelty = ip_novelty

        state["hour_activity_ema"] = (EMA_ALPHA * off_hours_flag) + ((1 - EMA_ALPHA) * state["hour_activity_ema"])
        state["iam_privileged_ema"] = (EMA_ALPHA * privileged_flag) + (
            (1 - EMA_ALPHA) * state["iam_privileged_ema"]
        )
        actor_ips.add(event.source_ip)

        return EventFeatures(
            f_hour_anom=round(f_hour_anom, 4),
            f_ip_novelty=round(f_ip_novelty, 4),
            f_iam_rarity=round(f_iam_rarity, 4),
            event_score=0.0,
            risk="LOW",
        )
