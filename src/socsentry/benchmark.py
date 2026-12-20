from statistics import mean

from .agents.pipeline import build_plan
from .scenarios import SCENARIOS


def run_benchmark():
    scores, refs, passed, baseline = [], [], 0, []
    for case in SCENARIOS:
        plan, _ = build_plan(case)
        scores.append(plan.risk_score)
        refs.append(len({eid for finding in plan.findings for eid in finding.evidence_ids}))
        passed += int(plan.verifier_passed)
        baseline.append(min(100, case.severity_hint * 20))
    return {
        "dataset": "four deterministic synthetic scenarios",
        "n_cases": len(SCENARIOS),
        "staged_agent": {
            "mean_risk_score": round(mean(scores), 2),
            "mean_evidence_reference_count": round(mean(refs), 2),
            "verifier_pass_rate": round(passed / len(SCENARIOS), 3),
        },
        "single_pass_baseline": {"mean_risk_score": round(mean(baseline), 2)},
        "limitations": [
            "Synthetic cases only.",
            "Heuristic scores are not calibrated probabilities.",
            "Small smoke benchmark; no real-world efficacy claim.",
        ],
    }
