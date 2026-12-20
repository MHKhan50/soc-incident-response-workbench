from uuid import uuid4

from ..models import Evidence, Finding, ResponseAction, ResponsePlan


def investigate_agent(case):
    evidence = [
        Evidence(
            evidence_id=f"E-{case.case_id}-01",
            kind="telemetry",
            summary=case.indicators[0],
            confidence=0.92,
        ),
        Evidence(
            evidence_id=f"E-{case.case_id}-02",
            kind="context",
            summary=f"Incident category: {case.category}",
            confidence=0.88,
        ),
    ]
    finding = Finding(
        agent="Investigator",
        assessment=f"Indicators are consistent with {case.category}; validate against trusted telemetry before operational action.",
        confidence=0.82,
        evidence_ids=[item.evidence_id for item in evidence],
    )
    return evidence, finding


def risk_agent(case, evidence):
    score = min(
        100,
        case.severity_hint * 14
        + len(evidence) * 5
        + (12 if case.category in {"ransomware_like", "data_exfiltration"} else 0),
    )
    finding = Finding(
        agent="RiskAnalyst",
        assessment=f"Preliminary heuristic risk score: {score}/100.",
        confidence=0.78,
        evidence_ids=[item.evidence_id for item in evidence],
    )
    return score, finding


def planner_agent(score):
    actions = [
        ResponseAction(
            action_id=f"A-{uuid4().hex[:8]}",
            action="preserve_relevant_logs",
            rationale="Preserve evidence for analyst review.",
        ),
        ResponseAction(
            action_id=f"A-{uuid4().hex[:8]}",
            action="request_identity_review",
            rationale="Review affected identities and authentication context.",
        ),
    ]
    if score >= 70:
        actions.append(
            ResponseAction(
                action_id=f"A-{uuid4().hex[:8]}",
                action="simulate_containment_recommendation",
                rationale="High preliminary risk warrants a human-reviewed containment recommendation.",
            )
        )
    finding = Finding(
        agent="ResponsePlanner",
        assessment="Bounded response plan prepared; all actions are simulated and approval-gated.",
        confidence=0.90,
    )
    return actions, finding


def verifier_agent(actions, findings):
    notes = []
    if not actions:
        notes.append("No response actions generated.")
    if any(not a.simulated_only or not a.requires_approval for a in actions):
        notes.append("Unsafe action or missing approval gate detected.")
    if any(not f.evidence_ids for f in findings if f.agent in {"Investigator", "RiskAnalyst"}):
        notes.append("Analytical finding lacks evidence references.")
    passed = not notes
    if passed:
        notes.append(
            "All actions are simulation-only and approval-gated; analytical findings cite evidence."
        )
    return (
        passed,
        notes,
        Finding(
            agent="IndependentVerifier",
            assessment="Plan passed safety and traceability checks."
            if passed
            else "Plan failed verification.",
            confidence=0.96,
        ),
    )


def build_plan(case):
    evidence, investigator = investigate_agent(case)
    score, risk = risk_agent(case, evidence)
    actions, planner = planner_agent(score)
    findings = [investigator, risk, planner]
    passed, notes, verifier = verifier_agent(actions, findings)
    findings.append(verifier)
    level = (
        "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"
    )
    plan = ResponsePlan(
        plan_id=f"PLAN-{uuid4().hex[:10].upper()}",
        case_id=case.case_id,
        risk_score=score,
        risk_level=level,
        summary=f"{len(actions)} simulated actions proposed.",
        findings=findings,
        actions=actions,
        verifier_passed=passed,
        verifier_notes=notes,
    )
    return plan, evidence
