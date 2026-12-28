import json
from pathlib import Path

import pytest

from socsentry import service
from socsentry.agents.pipeline import build_plan
from socsentry.report import render
from socsentry.wazuh import category, group, incidents_from_file, read_alerts

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "wazuh-alerts-sample.json"


@pytest.fixture
def cases():
    return {c.category: c for c in incidents_from_file(SAMPLE)}


def test_reads_and_skips_broken_lines():
    alerts = read_alerts(SAMPLE)
    assert len(alerts) == 26 and all("rule" in a for a in alerts)


def test_groups_by_host_source_and_time(cases):
    assert set(cases) == {"credential_stuffing", "ransomware_like", "web_attack", "vulnerability"}
    brute = cases["credential_stuffing"]
    assert len(brute.raw_alerts) == 14 and "source_ip=185.220.101.45" in brute.indicators


def test_informational_alerts_are_dropped():
    assert not any(
        a["rule"]["id"] == "1002" for g in group(read_alerts(SAMPLE)) for a in g["alerts"]
    )


def test_new_window_starts_a_new_incident():
    base = json.loads(SAMPLE.read_text().splitlines()[0])
    late = dict(base, timestamp="2026-12-20T05:00:00.000+0000")
    assert len(group([base, late], window_min=30)) == 2
    assert len(group([base, late], window_min=600)) == 1


def test_login_after_failures_is_flagged_and_scored(cases):
    c = cases["credential_stuffing"]
    assert "success_after_failures=deploy" in c.indicators
    plan, _ = build_plan(c)
    assert "login after failures 20" in plan.findings[1].assessment and plan.risk_level == "high"


def test_ransom_note_raises_impact_case(cases):
    c = cases["ransomware_like"]
    assert "ransom_note_like_file=true" in c.indicators and "Impact" in c.mitre_tactics
    plan, _ = build_plan(c)
    assert plan.risk_score >= 70 and any(a.action == "recommend_isolate_host" for a in plan.actions)


def test_evidence_points_to_real_rules_and_score_adds_up(cases):
    plan, ev = build_plan(cases["credential_stuffing"])
    assert ev[0].summary.startswith("rule 5712 (level 10)") and ev[0].source.startswith(
        "wazuh rule 5712"
    )
    parts = plan.findings[1].assessment.split("=")[1]
    assert sum(int(x.strip().split()[-1]) for x in parts.split("+")) == plan.risk_score


def test_every_action_stays_simulated_and_approval_gated(cases):
    for c in cases.values():
        plan, _ = build_plan(c)
        assert plan.verifier_passed and all(
            a.simulated_only and a.requires_approval for a in plan.actions
        )


def test_category_falls_back_to_groups_then_initial_access():
    mk = lambda groups, tactic=None: {
        "rule": {"groups": groups, **({"mitre": {"tactic": [tactic]}} if tactic else {})}
    }
    assert category([mk(["web", "attack"], "Initial Access")]) == "web_attack"
    assert category([mk(["misc"], "Initial Access")]) == "initial_access"
    assert category([mk(["misc"])]) == "security_alerts"


def test_ingest_is_idempotent_and_report_in_both_languages(tmp_path, monkeypatch):
    monkeypatch.setattr(service.db, "DB_PATH", tmp_path / "t.db")
    assert service.ingest_wazuh(SAMPLE) == 4 and service.ingest_wazuh(SAMPLE) == 0
    cid = next(c["case_id"] for c in service.list_cases() if c["category"] == "credential_stuffing")
    plan = service.investigate(cid)
    case = service.get_case(cid)
    ur, en = render(case, plan, "ur-roman"), render(case, plan, "en")
    assert "Khatra: Zyada" in ur.replace("**", "") and "manzoori" in ur
    assert (
        "login KAMYAB ho gaya" in ur and "web-server-01 pe 14 alerts, IP 185.220.101.45 se." in ur
    )
    assert "Risk: High" in en.replace("**", "") and "approval" in en
