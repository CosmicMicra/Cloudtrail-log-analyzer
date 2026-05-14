from .models import Incident, Verdict


def build_terminal_card(incident: Incident, verdict: Verdict) -> str:
    lines = [
        "CLOUDTRAIL LOG ANALYZER SECURITY ALERT",
        "========================",
        "",
        "What happened:",
        verdict.what_happened,
        "",
        f"Risk: {verdict.risk}",
        (
            "Status: No automated containment (observation only)"
            if str(verdict.verdict).lower() == "expected_change"
            else "Status: AUTO-REMEDIATED"
        ),
        "",
        "What we did:",
    ]
    lines.extend([f"- {item}" for item in verdict.what_we_did])
    lines.append("")
    lines.append("What you should do:")
    lines.extend([f"- {item}" for item in verdict.what_user_should_do])
    lines.append("")
    if str(verdict.verdict).lower() == "expected_change":
        lines.append(f"Observed events: {' -> '.join(verdict.attack_chain)}")
    else:
        lines.append(f"Attack chain detected: {' -> '.join(verdict.attack_chain)}")
    lines.append("[ View full investigation report ]")
    return "\n".join(lines)
