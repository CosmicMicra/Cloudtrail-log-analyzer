import html

from .models import Incident, Verdict


def build_html_alert(incident: Incident, verdict: Verdict) -> str:
    if getattr(verdict, "timeline_summary", None):
        timeline_items = "".join([f"<li>{html.escape(item)}</li>" for item in verdict.timeline_summary])
    else:
        timeline_items = "".join(
            [
                f"<li><strong>{html.escape(item['ts'])}</strong> - {html.escape(item['event_name'])} "
                f"({html.escape(item['source_ip'])})</li>"
                for item in incident.timeline
            ]
        )
    did_items = "".join([f"<li>{html.escape(item)}</li>" for item in verdict.what_we_did])
    todo_items = "".join([f"<li>{html.escape(item)}</li>" for item in verdict.what_user_should_do])
    chain_text = " -> ".join([html.escape(step) for step in verdict.attack_chain])
    mitre_items = "".join([f"<li>{html.escape(item)}</li>" for item in getattr(verdict, "mitre_mapping", [])])
    cis_items = "".join([f"<li>{html.escape(item)}</li>" for item in getattr(verdict, "cis_mapping", [])])
    proposed_items = "".join(
        [f"<li>{html.escape(item)}</li>" for item in getattr(verdict, "proposed_actions", verdict.what_we_did)]
    )
    risk = str(verdict.risk).upper()
    risk_class = "risk-low"
    if risk == "HIGH":
        risk_class = "risk-high"
    elif risk == "MEDIUM":
        risk_class = "risk-medium"
    classification = html.escape(getattr(verdict, "classification", "N/A"))
    decision = html.escape(getattr(verdict, "decision", "N/A"))
    decision_reason = html.escape(getattr(verdict, "decision_reason", ""))
    requires_approval = "Yes" if getattr(verdict, "requires_human_approval", False) else "No (dry-run mode)"
    chain_status = html.escape(getattr(verdict, "chain_status", ""))
    executive = html.escape(getattr(verdict, "executive_summary", verdict.what_happened))

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>CloudTrail log analyzer Security Alert</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 0; background: #f5f5f7; color: #111; }}
    .shell {{ max-width: 860px; margin: 40px auto; padding: 0 16px; }}
    .card {{ background: #fff; border: 1px solid #ddd; border-radius: 12px; padding: 24px; }}
    .risk-pill {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: bold; }}
    .risk-high {{ background: #fde9e9; color: #b30000; }}
    .risk-medium {{ background: #fff3d6; color: #a86500; }}
    .risk-low {{ background: #e6f4ea; color: #1f6f3d; }}
    .meta {{ color: #666; font-size: 13px; margin-bottom: 12px; }}
    .section {{ margin-top: 18px; }}
    .section h3 {{ margin-bottom: 8px; }}
    ul {{ margin: 8px 0 16px; }}
    pre {{ white-space: pre-wrap; word-wrap: break-word; font-size: 12px; background: #f7f7f8; padding: 12px; border-radius: 8px; }}
  </style>
</head>
<body>
  <div class="shell">
    <div class="card">
      <h2>Security Investigation Result</h2>
      <div class="meta">
        <span>Class: {classification}</span>
        <span class="risk-pill {risk_class}">Risk: {html.escape(verdict.risk)}</span>
        <span>Confidence: {verdict.confidence:.2f}</span>
        <span>Events analyzed: {len(incident.timeline)}</span>
      </div>
      <p>{executive}</p>
      <p><strong>Status:</strong> {"No automated containment (observation only)" if str(verdict.verdict).lower() == "expected_change" else "AUTO-REMEDIATED"}</p>

      <div class="section">
        <h3>Agent decision</h3>
        <p><strong>{decision}</strong> - {decision_reason}</p>
        <p><strong>Approval needed:</strong> {requires_approval}</p>
      </div>

      <div class="section">
        <h3>Attack chain status</h3>
        <p>{chain_status}</p>
        <p>{chain_text}</p>
      </div>

      <div class="section">
        <h3>Timeline</h3>
        <ul>{timeline_items}</ul>
      </div>

      <div class="section">
        <h3>What we did</h3>
        <ul>{did_items}</ul>
      </div>

      <div class="section">
        <h3>Proposed containment actions (dry run)</h3>
        <ul>{proposed_items}</ul>
      </div>

      <div class="section">
        <h3>What you should do</h3>
        <ul>{todo_items}</ul>
      </div>

      <div class="section">
        <h3>Framework mapping</h3>
        <p><strong>MITRE ATT&CK</strong></p>
        <ul>{mitre_items}</ul>
        <p><strong>CIS AWS Foundations</strong></p>
        <ul>{cis_items}</ul>
      </div>

      <details>
        <summary>See technical details</summary>
        <p>{html.escape(verdict.technical_summary)}</p>
      </details>
    </div>
  </div>
</body>
</html>
"""
