import json
from typing import List

from pydantic import BaseModel, Field

from .config import get_gemini_api_key, get_gemini_model
from .investigator_benign import investigate_benign_hardcoded, is_benign_tagged_admin_workflow_incident
from .investigator_demo import investigate_demo_hardcoded, is_demo_console_backup_admin_scenario
from .investigator_gemini import investigate_with_gemini
from .models import Incident, Verdict


class TracingVerdictSchema(BaseModel):
    verdict: str = Field(description="Short verdict label")
    risk: str = Field(description="LOW, MEDIUM, or HIGH")
    confidence: float = Field(description="0-1 confidence score")
    executive_summary: str = Field(description="Short summary in plain English")
    what_happened: str = Field(description="Incident explanation for user")
    what_we_did: List[str] = Field(description="Actions performed by system")
    what_user_should_do: List[str] = Field(description="Recommended user actions")
    attack_chain: List[str] = Field(description="Observed chain summary")
    chain_status: str = Field(description="Chain match status text")
    timeline_summary: List[str] = Field(description="Human-readable timeline")
    mitre_mapping: List[str] = Field(description="MITRE mapping bullets")
    cis_mapping: List[str] = Field(description="CIS mapping bullets")
    technical_summary: str = Field(description="Technical details")


def _timeline_lines(incident: Incident) -> List[str]:
    return [
        f"{event['ts']} UTC - {event['event_name']} by {event['actor_arn']} from {event['source_ip']}"
        for event in incident.timeline
    ]


def investigate_with_langchain(incident: Incident) -> Verdict:
    if is_demo_console_backup_admin_scenario(incident):
        return investigate_demo_hardcoded(incident)
    if is_benign_tagged_admin_workflow_incident(incident):
        return investigate_benign_hardcoded(incident)
    api_key = get_gemini_api_key()
    if not api_key:
        return investigate_with_gemini(incident)

    try:
        from langchain.output_parsers import PydanticOutputParser
        from langchain.prompts import PromptTemplate
        from langchain_google_genai import ChatGoogleGenerativeAI
    except Exception:
        return investigate_with_gemini(incident)

    parser = PydanticOutputParser(pydantic_object=TracingVerdictSchema)
    llm = ChatGoogleGenerativeAI(
        model=get_gemini_model(),
        google_api_key=api_key,
        temperature=0,
    )

    prompt = PromptTemplate(
        template=(
            "You are a cloud security tracing agent.\n"
            "Return only JSON that matches this schema:\n{format_instructions}\n\n"
            "Rules:\n"
            "- Use plain English for a non-technical founder.\n"
            "- Do not invent events.\n"
            "- If chain not fully matched, state that clearly.\n\n"
            "Incident summary: {summary}\n"
            "Risk: {risk}\n"
            "Confidence: {confidence}\n"
            "Attack chain matched: {chain_matched}\n"
            "Attack chain expected: {attack_chain}\n"
            "Timeline: {timeline}\n"
            "Remediation actions already listed: {actions}\n"
        ),
        input_variables=[
            "summary",
            "risk",
            "confidence",
            "chain_matched",
            "attack_chain",
            "timeline",
            "actions",
        ],
        partial_variables={"format_instructions": parser.get_format_instructions()},
    )

    try:
        chain = prompt | llm | parser
        parsed = chain.invoke(
            {
                "summary": incident.summary,
                "risk": incident.risk,
                "confidence": incident.confidence,
                "chain_matched": incident.chain.matched,
                "attack_chain": json.dumps(incident.chain.attack_chain),
                "timeline": json.dumps(incident.timeline[-8:]),
                "actions": json.dumps(incident.remediation_actions),
            }
        )
        return Verdict(
            verdict=parsed.verdict,
            risk=parsed.risk,
            confidence=float(parsed.confidence),
            what_happened=parsed.what_happened,
            what_we_did=parsed.what_we_did,
            what_user_should_do=parsed.what_user_should_do,
            attack_chain=parsed.attack_chain,
            technical_summary=parsed.technical_summary,
            executive_summary=parsed.executive_summary,
            timeline_summary=parsed.timeline_summary or _timeline_lines(incident),
            mitre_mapping=parsed.mitre_mapping,
            cis_mapping=parsed.cis_mapping,
            chain_status=parsed.chain_status,
        )
    except Exception:
        return investigate_with_gemini(incident)
