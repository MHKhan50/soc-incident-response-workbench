from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]


def now():
    return datetime.now(timezone.utc).isoformat()


class Evidence(BaseModel):
    evidence_id: str
    kind: str
    summary: str
    confidence: float = Field(ge=0, le=1)
    source: str = "synthetic"


class Incident(BaseModel):
    case_id: str
    title: str
    category: str
    severity_hint: int = Field(ge=1, le=5)
    description: str
    indicators: list[str] = Field(default_factory=list)
    status: str = "new"
    created_at: str = Field(default_factory=now)
    source: str = "synthetic"  # synthetic | wazuh
    first_seen: str = ""
    last_seen: str = ""
    mitre_tactics: list[str] = Field(default_factory=list)
    raw_alerts: list[dict] = Field(default_factory=list)


class Finding(BaseModel):
    agent: str
    assessment: str
    confidence: float = Field(ge=0, le=1)
    evidence_ids: list[str] = Field(default_factory=list)


class ResponseAction(BaseModel):
    action_id: str
    action: str
    rationale: str
    simulated_only: bool = True
    requires_approval: bool = True


class ResponsePlan(BaseModel):
    plan_id: str
    case_id: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: Severity
    summary: str
    findings: list[Finding]
    actions: list[ResponseAction]
    verifier_passed: bool
    verifier_notes: list[str]
    status: Literal["pending_approval", "approved", "executed", "rejected"] = "pending_approval"
    created_at: str = Field(default_factory=now)


class AuditEvent(BaseModel):
    event_id: str
    case_id: str
    event_type: str
    detail: str
    timestamp: str = Field(default_factory=now)
