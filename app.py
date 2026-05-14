import json
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from flask import Flask, render_template_string, request

# Upload UI runs via `python app.py` from repo root; ensure package root is importable.
_REPO_ROOT = Path(__file__).resolve().parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from poc.main import run_pipeline


app = Flask(__name__)


PAGE_TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CloudTrail log analyzer Upload</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 0; background: #f5f5f7; color: #111; }
    .shell { max-width: 860px; margin: 40px auto; padding: 0 16px; }
    .card { background: #fff; border: 1px solid #ddd; border-radius: 12px; padding: 24px; }
    h1 { margin-top: 0; }
    .upload-box { border: 2px dashed #bbb; border-radius: 10px; padding: 28px; text-align: center; margin: 20px 0; }
    input[type=file] { margin: 12px 0; }
    button { background: #1a73e8; color: #fff; border: none; border-radius: 6px; padding: 10px 16px; cursor: pointer; }
    .alert { margin-top: 24px; border: 1px solid #ddd; border-radius: 10px; padding: 20px; background: #fff; }
    .risk-pill { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: bold; }
    .risk-high { background: #fde9e9; color: #b30000; }
    .risk-medium { background: #fff3d6; color: #a86500; }
    .risk-low { background: #e6f4ea; color: #1f6f3d; }
    ul { margin: 8px 0 16px; }
    .error { color: #b00020; margin-top: 12px; }
    .meta { color: #666; font-size: 13px; margin-bottom: 12px; }
    .section { margin-top: 18px; }
    .section h3 { margin-bottom: 8px; }
    .chain-ok { color: #b30000; font-weight: bold; }
    .chain-watch { color: #8a5b00; font-weight: bold; }
    .chain-routine { color: #1f6f3d; font-weight: bold; }
    pre { white-space: pre-wrap; word-wrap: break-word; font-size: 12px; background: #f7f7f8; padding: 12px; border-radius: 8px; }
  </style>
</head>
<body>
  <div class="shell">
    <div class="card">
      <h1>CloudTrail log analyzer</h1>
      <p>Drop your CloudTrail JSON here</p>
      <form method="post" enctype="multipart/form-data">
        <div class="upload-box">
          <input name="cloudtrail_file" type="file" accept=".json,application/json" required />
          <div><button type="submit">Upload File</button></div>
        </div>
      </form>
      {% if error %}
      <p class="error">{{ error }}</p>
      {% endif %}
    </div>

    {% if verdict %}
    <div class="alert">
      <h2>Security Investigation Result</h2>
      <div class="meta">
        <span class="risk-pill {{ risk_class }}">Risk: {{ verdict.risk }}</span>
        <span>Confidence: {{ "%.2f"|format(verdict.confidence) }}</span>
        <span>Events analyzed: {{ event_count }}</span>
        {% if assessment_label %}
        <span>Assessment: {{ assessment_label }}</span>
        {% endif %}
      </div>
      {% if baseline_note %}
      <p class="meta">{{ baseline_note }}</p>
      {% endif %}
      <p>{{ verdict.executive_summary or verdict.what_happened }}</p>
      <p><strong>Status:</strong> {{ investigation_status }}</p>

      <div class="section">
      <h3>Attack chain status</h3>
      {% if verdict.verdict == "expected_change" %}
      <p class="chain-routine">{{ verdict.chain_status }}</p>
      <p>{{ verdict.attack_chain | join(" -> ") }}</p>
      {% elif chain_matched %}
      <p class="chain-ok">{{ verdict.chain_status }}</p>
      <p>{{ verdict.attack_chain | join(" -> ") }}</p>
      {% else %}
      <p class="{{ 'chain-ok' if verdict.verdict == 'malicious' else 'chain-watch' }}">{{ verdict.chain_status }}</p>
      <p>{{ verdict.attack_chain | join(" -> ") }}</p>
      {% endif %}
      </div>

      <div class="section">
      <h3>Timeline</h3>
      <ul>{% for item in verdict.timeline_summary %}<li>{{ item }}</li>{% endfor %}</ul>
      </div>

      <div class="section">
      <h3>What we did</h3>
      <ul>{% for item in verdict.what_we_did %}<li>{{ item }}</li>{% endfor %}</ul>
      </div>

      <div class="section">
      <h3>What you should do</h3>
      <ul>{% for item in verdict.what_user_should_do %}<li>{{ item }}</li>{% endfor %}</ul>
      </div>

      <div class="section">
      <h3>Framework mapping</h3>
      <p><strong>MITRE ATT&CK</strong></p>
      <ul>{% for item in verdict.mitre_mapping %}<li>{{ item }}</li>{% endfor %}</ul>
      <p><strong>CIS AWS Foundations</strong></p>
      <ul>{% for item in verdict.cis_mapping %}<li>{{ item }}</li>{% endfor %}</ul>
      </div>

      <details>
        <summary>Technical details</summary>
        <p>{{ verdict.technical_summary }}</p>
      </details>
      <details>
        <summary>Download-style report (JSON)</summary>
        <p class="meta">Same structure as <code>incident_report.json</code> from the CLI: incident plus verdict.</p>
        <pre>{{ report_json }}</pre>
      </details>
    </div>
    {% endif %}
  </div>
</body>
</html>
"""


def _load_repo_env() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() and key.strip() not in os.environ:
            os.environ[key.strip()] = value.strip().strip("\"' ")


@app.route("/", methods=["GET", "POST"])
def upload_and_run() -> str:
    _load_repo_env()
    verdict = None
    report_json = None
    error = None
    chain_matched = False
    event_count = 0
    assessment_label = ""
    baseline_note = ""

    if request.method == "POST":
        uploaded = request.files.get("cloudtrail_file")
        if not uploaded or uploaded.filename == "":
            error = "Please select a CloudTrail JSON file."
        else:
            with tempfile.NamedTemporaryFile(mode="wb", suffix=".json", delete=False) as temp:
                temp.write(uploaded.read())
                temp_path = temp.name
            try:
                result = run_pipeline(temp_path)
                report = {
                    "incident": asdict(result["incident"]),
                    "verdict": result["verdict"].to_dict(),
                }
                verdict = report["verdict"]
                chain_matched = bool(report["incident"]["chain"]["matched"])
                event_count = len(report["incident"]["timeline"])
                report_json = json.dumps(report, indent=2)
                vlabel = str(verdict.get("verdict", "")).lower()
                if vlabel == "expected_change":
                    assessment_label = "Expected change (benign profile)"
                elif vlabel == "malicious":
                    assessment_label = "Malicious / high-risk (demo profile)"
                elif vlabel == "malicious_likely":
                    assessment_label = "Model or fallback assessment"
                else:
                    assessment_label = vlabel.replace("_", " ") or "Investigator output"
                ir = str(report["incident"].get("risk", "")).upper()
                vr = str(verdict.get("risk", "")).upper()
                if ir and vr and ir != vr:
                    baseline_note = (
                        f"Note: raw feature baseline for this upload is {ir}; the headline risk and narrative "
                        "follow the investigator (demo/benign short-circuit or LLM), same as the CLI."
                    )
            except Exception as exc:
                error = f"Failed to process upload: {exc}"
            finally:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    risk_class = "risk-low"
    investigation_status = "AUTO-REMEDIATED"
    if verdict:
        risk_value = str(verdict.get("risk", "LOW")).upper()
        risk_class = {"HIGH": "risk-high", "MEDIUM": "risk-medium", "LOW": "risk-low"}.get(risk_value, "risk-low")
        if verdict.get("verdict") == "expected_change":
            investigation_status = "No automated containment (observation only)"

    return render_template_string(
        PAGE_TEMPLATE,
        verdict=verdict,
        report_json=report_json,
        error=error,
        chain_matched=chain_matched,
        event_count=event_count,
        risk_class=risk_class,
        investigation_status=investigation_status,
        assessment_label=assessment_label,
        baseline_note=baseline_note,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
