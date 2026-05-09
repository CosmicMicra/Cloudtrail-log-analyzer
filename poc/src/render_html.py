import html

from .models import Incident, Verdict


def build_html_alert(incident: Incident, verdict: Verdict) -> str:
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

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>CloudTrail log analyzer Security Alert</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; max-width: 860px; }}
    .card {{ border: 1px solid #ddd; border-radius: 8px; padding: 20px; }}
    .risk {{ font-weight: bold; color: #b30000; }}
  </style>
</head>
<body>
  <div class="card">
    <h2>Suspicious Activity Detected</h2>
    <p>{html.escape(verdict.what_happened)}</p>
    <p class="risk">Risk: {html.escape(verdict.risk)}</p>
    <p><strong>Status:</strong> AUTO-REMEDIATED</p>
    <h3>What we did</h3>
    <ul>{did_items}</ul>
    <h3>What you should do</h3>
    <ul>{todo_items}</ul>
    <h3>Attack chain detected</h3>
    <p>{chain_text}</p>
    <details>
      <summary>See full details</summary>
      <p><strong>Technical summary:</strong> {html.escape(verdict.technical_summary)}</p>
      <ul>{timeline_items}</ul>
    </details>
  </div>
</body>
</html>
"""
