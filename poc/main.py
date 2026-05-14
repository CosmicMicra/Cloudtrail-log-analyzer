import argparse
import json
import os
from dataclasses import asdict
from typing import Any, Dict, List

try:
    from poc.src.baseline import BaselineEngine
    from poc.src.config import demo_skip_llm, get_investigator_backend
    from poc.src.detect_chain import detect_privilege_escalation_chain
    from poc.src.ingest import load_cloudtrail_records
    from poc.src.investigator_benign import (
        investigate_benign_hardcoded,
        is_benign_tagged_admin_workflow_events,
        is_benign_tagged_admin_workflow_incident,
    )
    from poc.src.investigator_demo import (
        investigate_demo_hardcoded,
        is_demo_console_backup_admin_events,
        is_demo_console_backup_admin_scenario,
    )
    from poc.src.investigator_gemini import investigate_with_gemini
    from poc.src.investigator_langchain import investigate_with_langchain
    from poc.src.models import Incident, NormalizedEvent
    from poc.src.normalize import normalize_records
    from poc.src.remediation import dry_run_actions
    from poc.src.render_html import build_html_alert
    from poc.src.render_terminal import build_terminal_card
    from poc.src.scoring import score_features
except ModuleNotFoundError:
    from src.baseline import BaselineEngine
    from src.config import demo_skip_llm, get_investigator_backend
    from src.detect_chain import detect_privilege_escalation_chain
    from src.ingest import load_cloudtrail_records
    from src.investigator_benign import (
        investigate_benign_hardcoded,
        is_benign_tagged_admin_workflow_events,
        is_benign_tagged_admin_workflow_incident,
    )
    from src.investigator_demo import (
        investigate_demo_hardcoded,
        is_demo_console_backup_admin_events,
        is_demo_console_backup_admin_scenario,
    )
    from src.investigator_gemini import investigate_with_gemini
    from src.investigator_langchain import investigate_with_langchain
    from src.models import Incident, NormalizedEvent
    from src.normalize import normalize_records
    from src.remediation import dry_run_actions
    from src.render_html import build_html_alert
    from src.render_terminal import build_terminal_card
    from src.scoring import score_features


def _assemble_incident(events: List[NormalizedEvent], feature_snapshots: List[Dict[str, Any]]) -> Incident:
    chain = detect_privilege_escalation_chain(events)
    highest = max(feature_snapshots, key=lambda item: item["features"]["event_score"])
    risk = "HIGH" if chain.matched else highest["features"]["risk"]
    confidence = 0.93 if chain.matched else round(min(0.85, highest["features"]["event_score"]), 2)

    summary = (
        f"A suspicious IAM escalation chain was detected from {highest['event']['source_ip']} "
        f"by {highest['event']['actor_name']}."
        if chain.matched
        else "Anomalous IAM activity was detected and investigated."
    )

    timeline = [
        {
            "ts": event.ts,
            "event_name": event.event_name,
            "actor_arn": event.actor_arn,
            "source_ip": event.source_ip,
            "target": event.target or "",
        }
        for event in events
    ]
    return Incident(
        incident_id="inc-001",
        summary=summary,
        risk=risk,
        confidence=confidence,
        primary_actor=highest["event"]["actor_arn"],
        source_ip=highest["event"]["source_ip"],
        timeline=timeline,
        chain=chain,
        feature_snapshots=feature_snapshots,
        remediation_actions=dry_run_actions(),
    )


def run_pipeline(input_path: str) -> Dict[str, Any]:
    records = load_cloudtrail_records(input_path)
    events = normalize_records(records)
    baseline = BaselineEngine()

    feature_snapshots: List[Dict[str, Any]] = []
    for event in events:
        features = score_features(baseline.compute_features(event))
        feature_snapshots.append(
            {
                "event": asdict(event),
                "features": asdict(features),
            }
        )

    incident = _assemble_incident(events, feature_snapshots)
    backend = get_investigator_backend()
    if (
        demo_skip_llm()
        or is_demo_console_backup_admin_events(events)
        or is_demo_console_backup_admin_scenario(incident)
    ):
        verdict = investigate_demo_hardcoded(incident)
    elif (
        is_benign_tagged_admin_workflow_events(events)
        or is_benign_tagged_admin_workflow_incident(incident)
    ):
        verdict = investigate_benign_hardcoded(incident)
    elif backend == "langchain":
        verdict = investigate_with_langchain(incident)
    else:
        verdict = investigate_with_gemini(incident)
    terminal_output = build_terminal_card(incident, verdict)
    html_output = build_html_alert(incident, verdict)

    return {
        "incident": incident,
        "verdict": verdict,
        "terminal_output": terminal_output,
        "html_output": html_output,
    }


def run(input_path: str, out_dir: str) -> None:
    result = run_pipeline(input_path)
    incident = result["incident"]
    verdict = result["verdict"]
    terminal_output = result["terminal_output"]
    html_output = result["html_output"]

    os.makedirs(out_dir, exist_ok=True)
    report_path = os.path.join(out_dir, "incident_report.json")
    html_path = os.path.join(out_dir, "alert.html")

    report = {
        "incident": asdict(incident),
        "verdict": verdict.to_dict(),
    }

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
    with open(html_path, "w", encoding="utf-8") as file:
        file.write(html_output)

    print(terminal_output)
    print("")
    print(f"Saved report: {report_path}")
    print(f"Saved html:   {html_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CloudTrail log analyzer IAM POC pipeline runner")
    parser.add_argument("--input", required=True, help="Path to CloudTrail JSON input file")
    parser.add_argument("--out", required=True, help="Output directory for artifacts")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.input, args.out)
