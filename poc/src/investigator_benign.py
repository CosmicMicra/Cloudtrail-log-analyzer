"""Offline benign / expected-change investigator (no LLM)."""

from typing import List

from .investigator_demo import is_demo_console_backup_admin_events
from .models import Incident, NormalizedEvent, Verdict
from .remediation import benign_observation_actions


def _console_login_mfa_yes(event: NormalizedEvent) -> bool:
    if event.event_name != "ConsoleLogin":
        return False
    rp = (event.raw or {}).get("requestParameters") or {}
    return str(rp.get("MFAUsed", "")).lower() in ("yes", "true", "1")


def _create_role_has_change_ticket(event: NormalizedEvent) -> bool:
    if event.event_name != "CreateRole":
        return False
    rp = (event.raw or {}).get("requestParameters") or {}
    for tag in rp.get("tags") or []:
        if not isinstance(tag, dict):
            continue
        if str(tag.get("Key", "")).lower() != "ticket":
            continue
        if "chg-" in str(tag.get("Value", "")).lower():
            return True
    return False


def _attach_role_low_privilege_policy(event: NormalizedEvent) -> bool:
    if event.event_name != "AttachRolePolicy":
        return False
    rp = (event.raw or {}).get("requestParameters") or {}
    arn = str(rp.get("policyArn", "")).lower()
    return "readonly" in arn or "viewonly" in arn or "read-only" in arn


def is_benign_tagged_admin_workflow_events(events: List[NormalizedEvent]) -> bool:
    """
    Expected operational change: MFA console session, IAM role created with change ticket,
    read-only (or similar) managed policy attached — same actor throughout.
    """
    if not events or len({e.actor_arn for e in events}) != 1:
        return False
    if is_demo_console_backup_admin_events(events):
        return False
    names = {e.event_name for e in events}
    if not {"ConsoleLogin", "CreateRole", "AttachRolePolicy"}.issubset(names):
        return False
    if not any(_console_login_mfa_yes(e) for e in events):
        return False
    if not any(_create_role_has_change_ticket(e) for e in events):
        return False
    if not any(_attach_role_low_privilege_policy(e) for e in events):
        return False
    return True


def is_benign_tagged_admin_workflow_incident(incident: Incident) -> bool:
    from .incident_replay import normalized_events_from_incident

    return is_benign_tagged_admin_workflow_events(normalized_events_from_incident(incident))


def _timeline_lines(incident: Incident) -> List[str]:
    lines: List[str] = []
    for event in incident.timeline:
        target = f" target={event['target']}" if event.get("target") else ""
        lines.append(
            f"{event['ts']} UTC - {event['event_name']} by {event['actor_arn']} from {event['source_ip']}{target}"
        )
    return lines


def investigate_benign_hardcoded(incident: Incident) -> Verdict:
    actor = incident.primary_actor
    ip = incident.source_ip
    lines = _timeline_lines(incident)
    observed = [e["event_name"] for e in incident.timeline]
    return Verdict(
        verdict="expected_change",
        risk="LOW",
        confidence=0.24,
        executive_summary=(
            f"MFA-protected console activity from {ip} followed by a tagged IAM role change under {actor}. "
            "Scope matches routine platform work, not a privilege-escalation chain."
        ),
        what_happened=(
            f"The principal {actor} signed in to the console with MFA, then used the CLI from the same IP to "
            "create role app-deployment-role with Environment/Ticket tags and attach a read-only EC2 managed policy. "
            "That sequence aligns with an approved change (ticket reference present) rather than shadow admin creation."
        ),
        what_we_did=benign_observation_actions(),
        what_user_should_do=[
            "No urgent response required; keep the change record (e.g. CHG ticket) with the IAM change.",
            "Continue periodic reviews of roles and policies attached to platform-admin.",
            "Ensure production IAM changes stay linked to tickets in your normal process.",
        ],
        attack_chain=observed if observed else ["ConsoleLogin", "CreateRole", "AttachRolePolicy"],
        technical_summary=(
            "Signals: MFAUsed=Yes on ConsoleLogin; CreateRole includes Ticket tag with CHG- pattern; "
            "AttachRolePolicy uses a read-only style AWS managed policy. "
            "No CreateUser / admin policy attachment / access-key pattern in this slice."
        ),
        timeline_summary=lines,
        mitre_mapping=[
            "No ATT&CK match required — activity is consistent with legitimate administration (T1078 normal use).",
        ],
        cis_mapping=[
            "CIS AWS Foundations 1.16 / 2.x — IAM changes are documented via tags/ticket; maintain separation of duties.",
        ],
        chain_status=(
            "No attacker privilege-escalation chain detected; behavior matches an expected, ticketed IAM change "
            "after an MFA console session."
        ),
    )
