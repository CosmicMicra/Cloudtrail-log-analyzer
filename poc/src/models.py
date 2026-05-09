from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NormalizedEvent:
    event_id: str
    ts: str
    event_name: str
    event_source: str
    actor_arn: str
    actor_name: str
    account_id: str
    target: Optional[str]
    source_ip: str
    user_agent: str
    region: str
    raw: Dict[str, Any]


@dataclass
class EventFeatures:
    f_hour_anom: float
    f_ip_novelty: float
    f_iam_rarity: float
    event_score: float
    risk: str


@dataclass
class ChainMatch:
    matched: bool
    attack_chain: List[str] = field(default_factory=list)
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    actor_arn: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class Incident:
    incident_id: str
    summary: str
    risk: str
    confidence: float
    primary_actor: str
    source_ip: str
    timeline: List[Dict[str, Any]]
    chain: ChainMatch
    feature_snapshots: List[Dict[str, Any]]
    remediation_actions: List[str]


@dataclass
class Verdict:
    verdict: str
    risk: str
    confidence: float
    what_happened: str
    what_we_did: List[str]
    what_user_should_do: List[str]
    attack_chain: List[str]
    technical_summary: str
    executive_summary: str = ""
    timeline_summary: List[str] = field(default_factory=list)
    mitre_mapping: List[str] = field(default_factory=list)
    cis_mapping: List[str] = field(default_factory=list)
    chain_status: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
