import pytest

pytest.importorskip("fastapi", reason='API tests need the web extras: pip install -e ".[dev]"')
pytest.importorskip("httpx", reason="FastAPI TestClient needs httpx")
from fastapi.testclient import TestClient

from socsentry import db
from socsentry.api import app


def test_api_and_execution_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "api.db")
    db.init_db()
    client = TestClient(app)
    assert client.get("/api/health").json()["status"] == "ok"
    client.post("/api/seed")
    plan = client.post("/api/cases/INC-1003/investigate").json()
    assert client.post(f"/api/plans/{plan['plan_id']}/execute").status_code == 409
    assert client.post(f"/api/plans/{plan['plan_id']}/approve").status_code == 200
    assert client.post(f"/api/plans/{plan['plan_id']}/execute").status_code == 200
