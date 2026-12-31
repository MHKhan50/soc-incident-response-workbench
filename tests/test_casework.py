import json
from datetime import datetime
from pathlib import Path

from socsentry import casework as W
from socsentry.casework_cli import main

X = Path(__file__).resolve().parents[1] / "examples" / "casework"


def alerts():
    return [
        a for f in ("defender.json", "elastic.ndjson", "splunk.csv") for a in W.read_alerts(X / f)
    ]


def test_normalise_tools_and_cases():
    al = alerts()
    assert {a["tool"] for a in al} == {"defender", "elastic", "splunk"}
    assert al[0]["user"] == "sara" and al[0]["ip"] == "198.51.100.23"
    cases = W.group_cases(al)
    assert len(cases) == 3
    rw = next(c for c in cases if "elastic" in c["tools"])
    assert rw["severity"] == "critical" and len(rw["alerts"]) == 2
    assert W.affected(rw)["systems"] == ["fs02"]
    found = W.iocs(rw["alerts"])
    assert found["domain"] == ["pay-now-files.xyz"] and len(found["hash"]) == 1
    intel = {**W.load_intel(X / "misp.json"), **W.load_intel(X / "abuseipdb.csv")}
    m = W.intel_matches(found, intel)
    assert {x["indicator"] for x in m} == {"pay-now-files.xyz", "a" * 64}


def test_playbooks_reports():
    cases = {W.playbook(c)["playbook"]: c for c in W.group_cases(alerts())}
    assert set(cases) == {"ransomware", "account_takeover", "phishing"}
    pb = W.playbook(cases["ransomware"])
    assert list(pb["phases"]) == W.PHASES and "Propose isolating" in pb["phases"]["Containment"][0]
    d = W.ico_draft(cases["account_takeover"], "Example Ltd", 120, ["names", "emails"])
    assert "72 hours" in d and "24 December 2026 09:02" in d
    assert "Time to detect: 30 minutes" in W.review(
        cases["account_takeover"], datetime(2026, 12, 21, 9, 32), datetime(2026, 12, 21, 13)
    )
    assert "needs approval" in W.management_summary(cases["phishing"])


def test_metrics_roles_agreement(tmp_path):
    m = W.mttd_mttr(
        [
            {
                "started": "2026-12-01T10:00:00",
                "detected": "2026-12-01T10:30:00",
                "resolved": "2026-12-01T14:30:00",
            },
            {
                "started": "2026-12-02T10:00:00",
                "detected": "2026-12-02T11:30:00",
                "resolved": "2026-12-02T13:30:00",
            },
        ]
    )
    assert m["mttd_minutes_mean"] == 60 and m["mttr_hours_mean"] == 3.0
    wl = W.workload(
        [
            {"analyst": "A", "severity": "critical"},
            {"analyst": "A", "severity": "high"},
            {"analyst": "B", "severity": "low"},
            {"analyst": "B", "severity": "low", "status": "closed"},
        ]
    )
    assert wl[0]["analyst"] == "A" and wl[0]["overloaded"]
    cases = W.group_cases(alerts())
    ag = W.agreement(cases, {cases[0]["id"]: "high", cases[1]["id"]: cases[1]["severity"]})
    assert ag["cases"] == 2 and ag["exact"] == 0.5 and ag["tool_higher"] == 1
    log = tmp_path / "audit.jsonl"
    assert not W.audit(log, "zara", "analyst", "approve", "CASE-001")
    assert W.audit(log, "lee", "lead", "approve", "CASE-001")
    recs = [json.loads(x) for x in log.read_text().splitlines()]
    assert recs[1]["prev"] == recs[0]["hash"]


def test_intel_lookup_logtriage_and_cli(tmp_path):
    fake = lambda url, h: json.dumps({"data": {"ipAddress": "1.2.3.4", "abuseConfidenceScore": 7}})  # noqa: E731
    assert W.abuseipdb_check("1.2.3.4", "k", fake)["abuseConfidenceScore"] == 7
    lt = tmp_path / "lt.json"
    lt.write_text(
        json.dumps(
            [
                {
                    "title": "INC-001: password_spraying",
                    "severity": "HIGH",
                    "source": "logtriage",
                    "entities": ["203.0.113.9"],
                    "techniques": ["T1110.003 Brute Force"],
                    "timeline": [{"ts": "2026-12-21T03:10:01"}],
                }
            ]
        )
    )
    a = W.read_alerts(lt)[0]
    assert a["tool"] == "logtriage" and a["ip"] == "203.0.113.9" and a["severity"] == "high"
    assert "<svg" in W.dashboard(W.group_cases(alerts()))
    out = tmp_path / "o"
    rc = main(
        [
            str(X / "defender.json"),
            str(X / "elastic.ndjson"),
            str(lt),
            "--intel",
            str(X / "misp.json"),
            "--org",
            "Example Ltd",
            "--out",
            str(out),
        ]
    )
    assert (
        rc == 0 and (out / "CASE-001_ico_draft.md").exists() and (out / "dashboard.html").exists()
    )
    cj = json.loads((out / "cases.json").read_text())
    assert any(c["intel"] for c in cj)
