import json
from typing import Any, Dict, List

from .config import get_gemini_api_key, get_gemini_model
from .investigator_benign import investigate_benign_hardcoded, is_benign_tagged_admin_workflow_incident
from .investigator_demo import investigate_demo_hardcoded, is_demo_console_backup_admin_scenario
from .models import Incident, Verdict


def _extract_json_object(raw: str) -> str:
    """Pull a single JSON object from model text (markdown fences, leading prose)."""
    s = raw.strip()
    if "```" in s:
        for chunk in s.split("```"):
            part = chunk.strip()
            if part.lower().startswith("json"):
                part = part[4:].lstrip()
            if part.startswith("{"):
                s = part
                break
    start = s.find("{")
    if start < 0:
        raise ValueError("No JSON object start in model output")
    depth = 0
    in_str = False
    escape = False
    for i, ch in enumerate(s[start:], start):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return s[start : i + 1]
    raise ValueError("Unbalanced braces in model JSON")


def _parse_model_json(text: str) -> Dict[str, Any]:
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("Empty model response")
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = json.loads(_extract_json_object(stripped))
    if not isinstance(parsed, dict):
        raise ValueError("Model JSON root must be an object")
    return parsed


def _verdict_response_schema() -> Any:
    from google.genai import types

    str_list = types.Schema(type=types.Type.ARRAY, items=types.Schema(type=types.Type.STRING))
    return types.Schema(
        type=types.Type.OBJECT,
        properties={
            "verdict": types.Schema(type=types.Type.STRING),
            "risk": types.Schema(type=types.Type.STRING),
            "confidence": types.Schema(type=types.Type.NUMBER),
            "executive_summary": types.Schema(type=types.Type.STRING),
            "what_happened": types.Schema(type=types.Type.STRING),
            "what_we_did": str_list,
            "what_user_should_do": str_list,
            "attack_chain": str_list,
            "chain_status": types.Schema(type=types.Type.STRING),
            "timeline_summary": str_list,
            "mitre_mapping": str_list,
            "cis_mapping": str_list,
            "technical_summary": types.Schema(type=types.Type.STRING),
        },
        required=[
            "verdict",
            "risk",
            "confidence",
            "what_happened",
            "what_we_did",
            "what_user_should_do",
            "attack_chain",
            "technical_summary",
        ],
    )


def _build_timeline_lines(incident: Incident) -> List[str]:
    lines: List[str] = []
    for event in incident.timeline:
        target = f" target={event['target']}" if event.get("target") else ""
        lines.append(
            f"{event['ts']} UTC - {event['event_name']} by {event['actor_arn']} from {event['source_ip']}{target}"
        )
    return lines


def _default_chain_status(incident: Incident) -> str:
    if incident.chain.matched:
        return "Confirmed privilege-escalation chain within the configured time window."
    return "Full attack chain not confirmed; behavior appears anomalous and should be monitored."


def _default_framework_mapping(incident: Incident) -> Dict[str, List[str]]:
    if incident.chain.matched:
        return {
            "mitre": [
                "T1136 Create Account - observed CreateUser activity for a new IAM identity.",
                "T1548 Abuse Elevation Control Mechanism - admin policy attached to a new account.",
                "T1098 Account Manipulation - access keys created to persist unauthorized access.",
            ],
            "cis": [
                "CIS AWS Foundations 1.22 - ensure IAM users with console password have MFA enabled.",
                "CIS AWS Foundations 1.16 - avoid full administrative policy attachment outside approved process.",
                "CIS AWS Foundations 3.1 - monitor CloudTrail for suspicious account and IAM policy changes.",
            ],
        }
    return {
        "mitre": [
            "No confirmed ATT&CK chain yet - activity currently maps to early-stage suspicious IAM behavior."
        ],
        "cis": [
            "CIS AWS Foundations 3.1 - continue CloudTrail monitoring for follow-on IAM actions."
        ],
    }


def _fallback_verdict(incident: Incident) -> Verdict:
    if is_demo_console_backup_admin_scenario(incident):
        return investigate_demo_hardcoded(incident)
    if is_benign_tagged_admin_workflow_incident(incident):
        return investigate_benign_hardcoded(incident)
    mappings = _default_framework_mapping(incident)
    return Verdict(
        verdict="malicious_likely",
        risk=incident.risk,
        confidence=incident.confidence,
        what_happened=incident.summary,
        what_we_did=incident.remediation_actions,
        what_user_should_do=[
            "Confirm whether the actor account was expected to perform IAM admin actions.",
            "Rotate credentials for the suspected account immediately.",
            "Review recent IAM changes and remove unauthorized users or policies.",
        ],
        attack_chain=incident.chain.attack_chain,
        technical_summary="Fallback verdict used because Gemini response was unavailable or invalid.",
        executive_summary=incident.summary,
        timeline_summary=_build_timeline_lines(incident),
        mitre_mapping=mappings["mitre"],
        cis_mapping=mappings["cis"],
        chain_status=_default_chain_status(incident),
    )


def _validate_payload(payload: Dict[str, Any]) -> Verdict:
    required_list = ["what_we_did", "what_user_should_do", "attack_chain"]
    required_scalar = ["verdict", "risk", "confidence", "what_happened", "technical_summary"]
    for key in required_scalar:
        if key not in payload:
            raise ValueError(f"Missing required field: {key}")
    for key in required_list:
        if key not in payload or not isinstance(payload[key], list):
            raise ValueError(f"Invalid list field: {key}")

    timeline_summary = payload.get("timeline_summary", [])
    mitre_mapping = payload.get("mitre_mapping", [])
    cis_mapping = payload.get("cis_mapping", [])
    if timeline_summary and not isinstance(timeline_summary, list):
        raise ValueError("timeline_summary must be a list when present")
    if mitre_mapping and not isinstance(mitre_mapping, list):
        raise ValueError("mitre_mapping must be a list when present")
    if cis_mapping and not isinstance(cis_mapping, list):
        raise ValueError("cis_mapping must be a list when present")

    return Verdict(
        verdict=str(payload["verdict"]),
        risk=str(payload["risk"]),
        confidence=float(payload["confidence"]),
        what_happened=str(payload["what_happened"]),
        what_we_did=[str(item) for item in payload["what_we_did"]],
        what_user_should_do=[str(item) for item in payload["what_user_should_do"]],
        attack_chain=[str(item) for item in payload["attack_chain"]],
        technical_summary=str(payload["technical_summary"]),
        executive_summary=str(payload.get("executive_summary", payload["what_happened"])),
        timeline_summary=[str(item) for item in timeline_summary],
        mitre_mapping=[str(item) for item in mitre_mapping],
        cis_mapping=[str(item) for item in cis_mapping],
        chain_status=str(payload.get("chain_status", "")),
    )


def _prompt_from_incident(incident: Incident) -> str:
    compact_timeline: List[Dict[str, Any]] = incident.timeline[-8:]
    return (
        "You are a cloud security investigator writing for non-technical founders. Return valid JSON only with keys: "
        "verdict, risk, confidence, executive_summary, what_happened, what_we_did, what_user_should_do, "
        "attack_chain, chain_status, timeline_summary, mitre_mapping, cis_mapping, technical_summary. "
        "No markdown, no prose outside JSON.\n"
        "Rules: Use plain English. If chain is not matched, explicitly state full attack chain not confirmed. "
        "Do not include internal score names.\n"
        f"Incident Summary: {incident.summary}\n"
        f"Risk: {incident.risk}, Confidence: {incident.confidence}\n"
        f"Attack Chain Observed: {incident.chain.attack_chain}, matched={incident.chain.matched}\n"
        f"Timeline: {json.dumps(compact_timeline)}\n"
        f"Recommended actions already performed: {json.dumps(incident.remediation_actions)}"
    )


def investigate_with_gemini(incident: Incident) -> Verdict:
    if is_demo_console_backup_admin_scenario(incident):
        return investigate_demo_hardcoded(incident)
    if is_benign_tagged_admin_workflow_incident(incident):
        return investigate_benign_hardcoded(incident)
    api_key = get_gemini_api_key()
    if not api_key:
        return _fallback_verdict(incident)
    model_name = get_gemini_model()

    try:
        from google import genai
        from google.genai import types
    except Exception:
        return _fallback_verdict(incident)

    client = genai.Client(api_key=api_key)
    prompt = _prompt_from_incident(incident)

    structured = types.GenerateContentConfig(
        response_mime_type="application/json",
        response_schema=_verdict_response_schema(),
    )
    json_only = types.GenerateContentConfig(response_mime_type="application/json")

    for attempt in range(2):
        # Prefer schema-constrained JSON; fall back to mime-only if the API rejects schema.
        cfg = structured if attempt == 0 else json_only
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=cfg,
            )
            text = response.text or ""
            payload = _parse_model_json(text)
            verdict = _validate_payload(payload)
            if not verdict.timeline_summary:
                verdict.timeline_summary = _build_timeline_lines(incident)
            mappings = _default_framework_mapping(incident)
            if not verdict.mitre_mapping:
                verdict.mitre_mapping = mappings["mitre"]
            if not verdict.cis_mapping:
                verdict.cis_mapping = mappings["cis"]
            if not verdict.chain_status:
                verdict.chain_status = _default_chain_status(incident)
            return verdict
        except Exception:
            prompt += "\nReturn strictly valid JSON with the exact required keys."

    return _fallback_verdict(incident)
