from datetime import datetime
from typing import List

from .config import CHAIN_WINDOW_SECONDS
from .models import ChainMatch, NormalizedEvent


CHAIN = ["CreateUser", "AttachUserPolicy", "CreateAccessKey"]


def _to_dt(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def detect_privilege_escalation_chain(events: List[NormalizedEvent]) -> ChainMatch:
    for index, event in enumerate(events):
        if event.event_name != CHAIN[0]:
            continue
        actor = event.actor_arn
        start_time = _to_dt(event.ts)
        chain_index = 1
        end_time = start_time

        for follower in events[index + 1 :]:
            if follower.actor_arn != actor:
                continue
            follower_time = _to_dt(follower.ts)
            if (follower_time - start_time).total_seconds() > CHAIN_WINDOW_SECONDS:
                break
            if follower.event_name == CHAIN[chain_index]:
                chain_index += 1
                end_time = follower_time
                if chain_index == len(CHAIN):
                    return ChainMatch(
                        matched=True,
                        attack_chain=list(CHAIN),
                        started_at=event.ts,
                        ended_at=follower.ts,
                        actor_arn=actor,
                        reason="Ordered IAM privilege-escalation sequence detected within time window.",
                    )

    return ChainMatch(
        matched=False,
        attack_chain=list(CHAIN),
        reason="Sequence not fully observed in configured time window.",
    )
