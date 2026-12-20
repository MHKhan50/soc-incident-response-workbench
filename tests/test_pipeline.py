from socsentry.agents.pipeline import build_plan
from socsentry.scenarios import SCENARIOS


def test_scenarios_generate_verified_simulation_plans():
    for case in SCENARIOS:
        plan, evidence = build_plan(case)
        assert plan.verifier_passed
        assert 0 <= plan.risk_score <= 100
        assert evidence
        assert all(a.simulated_only and a.requires_approval for a in plan.actions)


def test_ransomware_scenario_is_high_risk():
    plan, _ = build_plan(SCENARIOS[2])
    assert plan.risk_score >= 70
    assert plan.risk_level in {"high", "critical"}
