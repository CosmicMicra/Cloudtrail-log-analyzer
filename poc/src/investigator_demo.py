"""Offline demo investigator: no LLM, for fixed high-impact CloudTrail stories."""

from typing import Dict, List

from .models import Incident, NormalizedEvent, Verdict

_DEMO_CREATE_USER_TARGET = "backup-admin"

# Enrichment shown under ConsoleLogin (and follow-on rows) for known demo malicious egress IPs.
_DEMO_MALICIOUS_IP_CONTEXT: Dict[str, str] = {
    "185.220.101.45": (
        "⚠️ Tor exit node | Geolocation: Netherlands | Baseline IP: 34.201.88.10 (California)"
    ),
}


def _iam_user_short_name(actor_arn: str) -> str:
    if "/user/" in actor_arn:
        return actor_arn.rsplit("/user/", 1)[-1]
    if ":user/" in actor_arn:
        return actor_arn.rsplit(":user/", 1)[-1]
    return actor_arn


def _create_user_username(event: NormalizedEvent) -> str:
    """Resolve CreateUser userName from normalized target or raw CloudTrail (uploads often omit one path)."""
    if event.event_name != "CreateUser":
        return ""
    name = (event.target or "").strip().lower()
    if name:
        return name
    rp = (event.raw or {}).get("requestParameters") or {}
    if rp.get("userName"):
        return str(rp["userName"]).strip().lower()
    re = (event.raw or {}).get("responseElements") or {}
    user = re.get("user")
    if isinstance(user, dict) and user.get("userName"):
        return str(user["userName"]).strip().lower()
    return ""


def is_demo_console_backup_admin_events(events: List[NormalizedEvent]) -> bool:
    """Console login plus CreateUser for backup-admin (demo / malicious short chain)."""
    has_login = any(e.event_name == "ConsoleLogin" for e in events)
    has_create = any(
        e.event_name == "CreateUser" and _create_user_username(e) == _DEMO_CREATE_USER_TARGET for e in events
    )
    return has_login and has_create


def is_demo_console_backup_admin_scenario(incident: Incident) -> bool:
    """Use replayed events so verdict path matches even if timeline dict omitted target."""
    from .incident_replay import normalized_events_from_incident

    return is_demo_console_backup_admin_events(normalized_events_from_incident(incident))


def _malicious_demo_timeline_lines(incident: Incident) -> List[str]:
    """Human-readable timeline with Tor / geo / baseline contrast for the malicious demo uploads."""
    lines: List[str] = []
    for event in incident.timeline:
        target = f" target={event['target']}" if event.get("target") else ""
        who = _iam_user_short_name(str(event.get("actor_arn", "")))
        ip = str(event.get("source_ip", ""))
        lines.append(f"{event['ts']} UTC - {event['event_name']} by {who} from {ip}{target}")
        ctx = _DEMO_MALICIOUS_IP_CONTEXT.get(ip)
        if not ctx:
            continue
        if event.get("event_name") == "ConsoleLogin":
            lines.append(f"  {ctx}")
        else:
            lines.append(
                "  ↳ Same source IP as console session — high-risk egress; contrast baseline corporate IP "
                "34.201.88.10 (California)."
            )
    return lines


def investigate_demo_hardcoded(incident: Incident) -> Verdict:
    """Canned HIGH-severity verdict aligned with console + IAM user creation demo."""
    ip = incident.source_ip
    actor = incident.primary_actor
    lines = _malicious_demo_timeline_lines(incident)
    observed = [e["event_name"] for e in incident.timeline]
    chain_note = (
        "Full CreateUser → AttachUserPolicy → CreateAccessKey sequence is not present in this log slice, "
        "but the observed steps are strongly associated with privilege escalation staging."
    )
    return Verdict(
        verdict="malicious",
        risk="HIGH",
        confidence=0.92,
        executive_summary=(
            f"Console access from {ip} was quickly followed by creation of IAM user backup-admin via CLI "
            f"under {actor}. Treat as high-priority compromise or insider threat until disproven."
        ),
        what_happened=(
            f"A successful ConsoleLogin from {ip} was followed within minutes by CreateUser(backup-admin) "
            f"using the AWS CLI, with the same source IP and principal {actor}. "
            "Legitimate admins rarely create generically named backup users immediately after console sign-in from "
            "unfamiliar infrastructure; this matches automated or hands-on attacker behavior."
        ),
        what_we_did=list(incident.remediation_actions),
        what_user_should_do=[
            "Disable or delete IAM user backup-admin until ownership is confirmed.",
            "Force credential rotation and revoke active sessions for the console principal.",
            "Hunt for AttachUserPolicy, CreateAccessKey, and console activity in the surrounding window.",
            "Enable MFA on all human IAM users and tighten IAM change approval for production.",
        ],
        attack_chain=observed if observed else ["ConsoleLogin", "CreateUser"],
        technical_summary=(
            f"CloudTrail shows {', '.join(observed)} from {ip} under {actor}. "
            f"Source {ip} matches demo enrichment: Tor-class egress (NL) vs typical baseline 34.201.88.10 (CA). "
            f"{chain_note}"
        ),
        timeline_summary=lines,
        mitre_mapping=[
            "T1078 Valid Accounts — compromised or misused IAM user used for console then API.",
            "T1136.001 Cloud Account — CreateUser adds a secondary identity for persistence or lateral movement.",
            "T1098 Account Manipulation — not in this slice; watch for policy attachment and access keys next.",
        ],
        cis_mapping=[
            "CIS AWS Foundations 1.16 — restrict IAM administrative actions to approved break-glass paths.",
            "CIS AWS Foundations 3.1 — ensure CloudTrail is enabled and alerts cover IAM CreateUser from new IPs.",
        ],
        chain_status=chain_note,
    )
