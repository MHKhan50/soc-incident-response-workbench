# SOCSentry: SOC Incident Response Workbench

Version `0.1.0`

A local-first, human-governed Agentic AI workbench for defensive cybersecurity incident triage and response planning.

## Safety boundary
This is a research and training simulator. It uses synthetic incidents and local SQLite storage only. It does not scan networks, access endpoints, run shell commands, quarantine real files, block accounts, or connect to production systems. All response actions are simulated and require explicit human approval.

## Features
- FastAPI service and interactive API documentation
- Browser dashboard
- Staged agents: Investigator, Risk Analyst, Response Planner, Independent Verifier
- Human approval gate and simulated execution
- Four synthetic scenarios: credential stuffing, suspicious script, ransomware-like activity, possible data exfiltration
- SQLite persistence, audit trail, JSON export, CLI and tests

## macOS setup
```bash
cd soc-incident-response-workbench
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
socsentry seed
socsentry serve
```
Open http://127.0.0.1:8000 and http://127.0.0.1:8000/docs.

Second terminal:
```bash
cd soc-incident-response-workbench
source .venv/bin/activate
socsentry list
socsentry investigate INC-1001
socsentry export INC-1001 --out reports/INC-1001.json
```

## Workflow
1. Load synthetic cases.
2. Run an investigation.
3. Review findings, risk score and response plan.
4. Approve the plan as the human operator.
5. Execute the plan in simulation only.
6. Inspect the audit trail or export the case.

## API
- `GET /api/health`
- `GET /api/cases`
- `GET /api/cases/{case_id}`
- `POST /api/seed`
- `POST /api/cases/{case_id}/investigate`
- `GET /api/plans/{plan_id}`
- `POST /api/plans/{plan_id}/approve`
- `POST /api/plans/{plan_id}/execute`
- `GET /api/cases/{case_id}/audit`
- `GET /api/cases/{case_id}/export`

## Evaluation
```bash
pytest -q
socsentry benchmark
```
The benchmark uses four synthetic cases and is a smoke evaluation, not evidence of real-world security efficacy. Risk scores are transparent heuristics, not calibrated probabilities.

## Research questions
- Does staged investigation improve evidence coverage versus a single-pass baseline?
- How often does independent verification detect unsafe or unsupported plans?
- How does a human approval gate affect simulated response execution?

See `docs/RESEARCH_PROTOCOL.md`, `docs/ARCHITECTURE.md` and `docs/THREAT_MODEL.md`.

## Status

Version 0.1.0, prototype. 5 tests pass; the API test runs once the dev extras are installed (`pip install -e ".[dev]"`). Incidents are synthetic; the workbench never scans or touches live systems.
