import pytest

from socsentry import db, service


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    db.init_db()
    yield


def test_human_approval_is_required():
    service.seed()
    plan = service.investigate("INC-1001")
    with pytest.raises(ValueError, match="Human approval"):
        service.execute(plan["plan_id"])
    assert service.approve(plan["plan_id"])["status"] == "approved"
    assert service.execute(plan["plan_id"])["status"] == "executed"


def test_unknown_case_rejected():
    with pytest.raises(KeyError):
        service.investigate("INC-UNKNOWN")


def test_audit_trail_records_investigation():
    service.seed()
    service.investigate("INC-1002")
    events = service.audit_for_case("INC-1002")
    assert any(e["event_type"] == "investigation_completed" for e in events)
