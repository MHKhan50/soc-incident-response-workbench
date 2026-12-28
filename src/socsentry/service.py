from uuid import uuid4

from . import db
from .agents.pipeline import build_plan
from .models import AuditEvent, Incident
from .scenarios import SCENARIOS


def audit(case_id, event_type, detail):
    event = AuditEvent(
        event_id=f"AUD-{uuid4().hex[:12]}", case_id=case_id, event_type=event_type, detail=detail
    )
    db.put("audit", event.event_id, event.model_dump())
    return event


def seed():
    db.init_db()
    for case in SCENARIOS:
        db.put("cases", case.case_id, case.model_dump())
        audit(case.case_id, "case_seeded", "Synthetic scenario loaded.")
    return len(SCENARIOS)


def ingest_wazuh(path, window_min=30, min_level=3):
    """Reads a Wazuh alerts.json file and stores one case per grouped incident. Re-reading the same file
    adds nothing new (the case id comes from host, source and first time)."""
    from .wazuh import incidents_from_file

    db.init_db()
    new = 0
    for inc in incidents_from_file(path, window_min, min_level):
        if db.get("cases", inc.case_id):
            continue
        db.put("cases", inc.case_id, inc.model_dump())
        audit(inc.case_id, "case_ingested", f"From Wazuh alerts ({len(inc.raw_alerts)} alerts).")
        new += 1
    return new


def list_cases():
    db.init_db()
    return db.all_rows("cases")


def get_case(case_id):
    db.init_db()
    return db.get("cases", case_id)


def investigate(case_id):
    payload = get_case(case_id)
    if not payload:
        raise KeyError(case_id)
    case = Incident.model_validate(payload)
    plan, evidence = build_plan(case)
    db.put("plans", plan.plan_id, plan.model_dump())
    payload["status"] = "investigated"
    payload["evidence"] = [item.model_dump() for item in evidence]
    db.put("cases", case_id, payload)
    audit(
        case_id, "investigation_completed", f"Plan {plan.plan_id} created; risk={plan.risk_score}."
    )
    return plan.model_dump()


def get_plan(plan_id):
    db.init_db()
    return db.get("plans", plan_id)


def approve(plan_id):
    plan = get_plan(plan_id)
    if not plan:
        raise KeyError(plan_id)
    if not plan["verifier_passed"]:
        raise ValueError("Plan failed independent verification.")
    if plan["status"] != "pending_approval":
        raise ValueError("Only pending plans can be approved.")
    plan["status"] = "approved"
    db.put("plans", plan_id, plan)
    audit(plan["case_id"], "human_approved", f"Operator approved {plan_id}.")
    return plan


def execute(plan_id):
    plan = get_plan(plan_id)
    if not plan:
        raise KeyError(plan_id)
    if plan["status"] != "approved":
        raise ValueError("Human approval is required before simulated execution.")
    if not all(a["simulated_only"] and a["requires_approval"] for a in plan["actions"]):
        raise ValueError("Safety invariant violated; execution blocked.")
    plan["status"] = "executed"
    db.put("plans", plan_id, plan)
    audit(
        plan["case_id"],
        "simulation_executed",
        "Simulation recorded; no external systems contacted.",
    )
    return plan


def audit_for_case(case_id):
    db.init_db()
    return db.for_case("audit", case_id)


def export_case(case_id):
    case = get_case(case_id)
    if not case:
        raise KeyError(case_id)
    return {"case": case, "plans": db.for_case("plans", case_id), "audit": audit_for_case(case_id)}
