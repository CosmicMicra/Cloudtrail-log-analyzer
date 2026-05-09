import json
from typing import Any, Dict, List


def load_cloudtrail_records(input_path: str) -> List[Dict[str, Any]]:
    with open(input_path, "r", encoding="utf-8") as file:
        payload = json.load(file)
    if isinstance(payload, dict) and "Records" in payload:
        return payload["Records"]
    if isinstance(payload, list):
        return payload
    raise ValueError("Unsupported CloudTrail payload format. Expected {Records:[...]} or [...].")
