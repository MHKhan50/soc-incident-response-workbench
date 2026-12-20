from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from . import db, service

app = FastAPI(
    title="SOCSENTRY AgentOps",
    version="0.1.0",
    description="Local-first, human-governed defensive incident response simulator.",
)
STATIC = Path(__file__).parent / "static"


@app.on_event("startup")
def startup():
    db.init_db()


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "mode": "local-simulation-only"}


@app.get("/api/cases")
def cases():
    return service.list_cases()


@app.get("/api/cases/{case_id}")
def case_detail(case_id: str):
    case = service.get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case


@app.post("/api/seed")
def seed():
    return {"seeded": service.seed()}


@app.post("/api/cases/{case_id}/investigate")
def investigate(case_id: str):
    try:
        return service.investigate(case_id)
    except KeyError:
        raise HTTPException(404, "Case not found") from None


@app.get("/api/plans/{plan_id}")
def plan_detail(plan_id: str):
    plan = service.get_plan(plan_id)
    if not plan:
        raise HTTPException(404, "Plan not found")
    return plan


@app.post("/api/plans/{plan_id}/approve")
def approve(plan_id: str):
    try:
        return service.approve(plan_id)
    except KeyError:
        raise HTTPException(404, "Plan not found") from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/plans/{plan_id}/execute")
def execute(plan_id: str):
    try:
        return service.execute(plan_id)
    except KeyError:
        raise HTTPException(404, "Plan not found") from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/cases/{case_id}/audit")
def audit(case_id: str):
    if not service.get_case(case_id):
        raise HTTPException(404, "Case not found")
    return service.audit_for_case(case_id)


@app.get("/api/cases/{case_id}/export")
def export_case(case_id: str):
    try:
        return service.export_case(case_id)
    except KeyError:
        raise HTTPException(404, "Case not found") from None
