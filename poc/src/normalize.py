from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import NormalizedEvent


def _target_from_record(record: Dict[str, Any]) -> Optional[str]:
    request_parameters = record.get("requestParameters") or {}
    name = request_parameters.get("userName") or request_parameters.get("roleName")
    if name:
        return str(name)
    response_elements = record.get("responseElements") or {}
    user = response_elements.get("user")
    if isinstance(user, dict) and user.get("userName"):
        return str(user["userName"])
    return None


def _parse_ts(value: str) -> str:
    if not value:
        return datetime.utcnow().isoformat() + "Z"
    return value


def normalize_records(records: List[Dict[str, Any]]) -> List[NormalizedEvent]:
    normalized: List[NormalizedEvent] = []
    for record in records:
        identity = record.get("userIdentity") or {}
        normalized.append(
            NormalizedEvent(
                event_id=record.get("eventID", ""),
                ts=_parse_ts(record.get("eventTime", "")),
                event_name=record.get("eventName", "Unknown"),
                event_source=record.get("eventSource", "unknown.amazonaws.com"),
                actor_arn=identity.get("arn", "unknown"),
                actor_name=identity.get("userName", "unknown"),
                account_id=identity.get("accountId", "unknown"),
                target=_target_from_record(record),
                source_ip=record.get("sourceIPAddress", "unknown"),
                user_agent=record.get("userAgent", "unknown"),
                region=record.get("awsRegion", "unknown"),
                raw=record,
            )
        )
    normalized.sort(key=lambda event: event.ts)
    return normalized
