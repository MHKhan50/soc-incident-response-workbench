from uuid import uuid4

from ..models import Evidence, Finding, ResponseAction, ResponsePlan

TACTIC_WEIGHT = {
    "Impact": 25,
    "Exfiltration": 20,
    "Lateral Movement": 15,
    "Privilege Escalation": 12,
    "Credential Access": 10,
    "Execution": 8,
    "Persistence": 8,
    "Defense Evasion": 6,
}

CATEGORY_ACTIONS = {
    "credential_stuffing": [
        (
            "review_affected_accounts",
            "Check the targeted accounts; reset any that signed in after the failures.",
        ),
        (
            "recommend_block_source_ip",
            "Recommend blocking the source IP at the firewall, after checking it is not a known partner.",
        ),
    ],
    "ransomware_like": [
        (
            "recommend_isolate_host",
            "Recommend isolating the host from the network while files are checked.",
        ),
        ("verify_offline_backups", "Confirm that offline backups exist and are untouched."),
    ],
    "data_exfiltration": [
        (
            "review_outbound_transfers",
            "Identify what left the network, where to, and under which account.",
        ),
        ("recommend_block_destination", "Recommend blocking the destination after confirmation."),
    ],
    "lateral_movement": [
        ("recommend_isolate_host", "Recommend isolating the host the movement started from."),
        ("review_admin_sessions", "Review administrator sessions on the hosts reached."),
    ],
    "privilege_escalation": [
        ("review_admin_changes", "Review new administrator rights and group changes.")
    ],
    "suspicious_script": [
        ("collect_script_sample", "Collect the script and its parent process for analysis.")
    ],
    "web_attack": [
        ("review_web_logs", "Check whether any request succeeded (HTTP 200 on the attacked path)."),
        ("recommend_waf_rule", "Recommend a WAF or web-server rule for the pattern."),
    ],
    "vulnerability": [
        ("schedule_patch", "Schedule the patch; prioritise CVEs in the CISA KEV catalogue.")
    ],
    "file_integrity": [
        ("confirm_change_owner", "Confirm who changed the file and whether it was planned.")
    ],
}


def investigate_agent(case):
    if case.raw_alerts:
        return _investigate_alerts(case)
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


def _investigate_alerts(case):
    """Evidence from real Wazuh alerts: one item per distinct rule, highest level first. These are observed log
    lines, so their confidence is 1.0; the finding's confidence grows with how many distinct rules agree."""
    by_rule = {}
    for a in case.raw_alerts:
        r = by_rule.setdefault(a["rule_id"], {**a, "count": 0})
        r["count"] += 1
    rules = sorted(by_rule.values(), key=lambda r: (-int(r["level"] or 0), -r["count"]))[:6]
    evidence = [
        Evidence(
            evidence_id=f"E-{case.case_id}-{i:02d}",
            kind="wazuh_alert",
            summary=f"rule {r['rule_id']} (level {r['level']}) x{r['count']}: {r['description']}",
            confidence=1.0,
            source=f"wazuh rule {r['rule_id']}, first at {r['timestamp']}",
        )
        for i, r in enumerate(rules, 1)
    ]
    tactics = ", ".join(case.mitre_tactics) or "no MITRE mapping in the rules"
    finding = Finding(
        agent="Investigator",
        assessment=(
            f"{len(case.raw_alerts)} alert(s), {len(by_rule)} distinct rule(s) on one host and source; "
            f"pattern: {case.category} ({tactics}). Confirm with the host owner before any action."
        ),
        confidence=round(
            min(0.9, 0.55 + 0.1 * min(len(by_rule), 3) + (0.05 if case.mitre_tactics else 0)), 2
        ),
        evidence_ids=[e.evidence_id for e in evidence],
    )
    return evidence, finding


def _alert_score(case):
    """0..100 from the Wazuh rule level (up to 50), volume (up to 15), the most damaging MITRE tactic (up to 25)
    and known CVEs (10). Every part is shown in the finding, so the number can be checked by hand."""
    import math

    level = max(int(a["level"] or 0) for a in case.raw_alerts)
    parts = {
        "rule level": round(level / 15 * 50),
        "volume": min(15, round(math.log10(len(case.raw_alerts)) * 8)),
        "tactic": max([TACTIC_WEIGHT.get(t, 0) for t in case.mitre_tactics] or [0]),
        "cve": 10 if any(i.startswith("cve=") for i in case.indicators) else 0,
        "ransom note name": 20 if "ransom_note_like_file=true" in case.indicators else 0,
        "login after failures": 20
        if any(i.startswith("success_after_failures=") for i in case.indicators)
        else 0,
    }
    return min(100, sum(parts.values())), parts


def risk_agent(case, evidence):
    if case.raw_alerts:
        score, parts = _alert_score(case)
        return score, Finding(
            agent="RiskAnalyst",
            assessment="Risk "
            + f"{score}/100 = "
            + " + ".join(f"{k} {v}" for k, v in parts.items()),
            confidence=0.8,
            evidence_ids=[e.evidence_id for e in evidence],
        )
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


def planner_agent(score, category=None):
    if category in CATEGORY_ACTIONS:
        actions = [
            ResponseAction(
                action_id=f"A-{uuid4().hex[:8]}",
                action="preserve_relevant_logs",
                rationale="Keep the alerts and the host logs for the investigation.",
            )
        ]
        actions += [
            ResponseAction(action_id=f"A-{uuid4().hex[:8]}", action=a, rationale=r)
            for a, r in CATEGORY_ACTIONS[category]
        ]
        return actions, Finding(
            agent="ResponsePlanner",
            assessment=f"Plan for {category}: recommendations only; a person approves each one.",
            confidence=0.85,
        )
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
    actions, planner = planner_agent(score, case.category if case.raw_alerts else None)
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
