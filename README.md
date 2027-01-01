# SOCSentry: SOC Incident Response Workbench

[![CI](https://github.com/MHKhan50/soc-incident-response-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKhan50/soc-incident-response-workbench/actions/workflows/ci.yml)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25132816.svg)](https://doi.org/10.5281/zenodo.25132816)

Version `0.1.0`

A local-first, human-governed Agentic AI workbench for defensive cybersecurity incident triage and response planning.

**Main finding (real data):** A threshold set on training traffic does not hold on NSL-KDD's test traffic.

## Easy start (no terminal needed)

1. Download this repository (green **Code** button → **Download ZIP**) and unzip it, or clone it.
2. On a Mac, double-click **`start.command`** (the first time, right-click → Open, because it was downloaded).
   On Windows or Linux, run the same steps by hand: `pip install -e .` then `(socsentry seed >/dev/null 2>&1; sleep 3; open "http://127.0.0.1:8000" 2>/dev/null || xdg-open "http://127.0.0.1:8000" 2>/dev/null) &
socsentry serve`.
3. The page opens in your browser.

The page opens at http://127.0.0.1:8000 with the built-in example cases loaded; nothing is sent anywhere and no action runs without your approval.

## Real alerts: Wazuh

[Wazuh](https://wazuh.com) is the free, open-source SIEM that small companies and managed security providers can
run without licence fees. Its manager writes every alert to `/var/ossec/logs/alerts/alerts.json`, one JSON object
per line. SOCSentry turns that file into cases:

```bash
socsentry ingest-wazuh /path/to/alerts.json            # or the sample: examples/wazuh-alerts-sample.json
socsentry list
socsentry investigate WZ-1220-CA6858
socsentry report WZ-1220-CA6858 --lang ur-roman         # or --lang en
```

- **Grouping:** alerts from the same host and source IP (or rule group) within 30 minutes form one case
  (`--window`); alerts below rule level 3 are ignored (`--min-level`). Re-reading a file adds no duplicates.
- **Evidence:** one item per distinct Wazuh rule, highest level first, each pointing to the rule id and the time
  of its first alert.
- **Category** comes from the MITRE ATT&CK tactics Wazuh attaches to its rules (Impact, Exfiltration, Lateral
  Movement, Credential Access...), then from rule groups (authentication, web attack, vulnerability, file
  integrity).
- **Risk** is a sum the analyst can check by hand, printed in the finding: rule level (up to 50) + volume (up to
  15) + the most damaging tactic (up to 25) + a known CVE (10) + a successful login after failures (20) + a file
  named like a ransom note (20), capped at 100.
- **Plan:** actions for that category (for example "review affected accounts" and "recommend blocking the source
  IP" for a brute force that ended in a login). Every action is a recommendation, simulated and approval-gated.
- **Owner report** in English or Roman Urdu, filled only from the case and the plan, for the person who has to
  say yes.

On the sample file: an SSH brute force from one IP that ends in a successful login is **high (72)**; file changes
with a ransom-note-like file are **high (75)**; a CVE on the firewall is **medium (43)**; blocked SQL injection
attempts (HTTP 403) are **low (27)**.

## Real-data study: do intrusion detectors catch attack families they never saw?

`ids_study/ids_study.py` runs a leave-one-family-out test on two public intrusion benchmarks: NSL-KDD (Tavallaee et
al., 2009; 125,973 training and 22,544 test connections, 4 attack families) and UNSW-NB15 (Moustafa
and Slay, 2015; 82,332 training and 175,341 test records, 9 families). Data is read from public copies and not
redistributed here. For each family, a random forest is trained on normal traffic and every other family; an
isolation forest is trained on normal traffic only. Each alarm threshold is set so that 1% of held-out normal
training traffic raises an alarm. The table gives the share of test attacks of that family that raise an alarm.

**NSL-KDD** (false alarms on normal *test* traffic: random forest 9.7%, isolation forest 1.2%)

| Family | Train attacks | Test attacks | RF, family seen | RF, family held out | Isolation forest |
|---|---|---|---|---|---|
| DoS | 45,927 | 7,458 | 0.96 | 0.79 | 0.71 |
| Probe | 11,656 | 2,421 | 1.00 | 0.94 | 0.70 |
| R2L | 995 | 2,754 | 0.42 | 0.20 | 0.01 |
| U2R | 52 | 200 | 0.85 | 0.71 | 0.14 |

**UNSW-NB15** (false alarms on normal test traffic: random forest 0.9%, isolation forest 1.7%)

| Family | Train attacks | Test attacks | RF, family seen | RF, family held out | Isolation forest |
|---|---|---|---|---|---|
| Analysis | 677 | 2,000 | 0.73 | 0.72 | 0.01 |
| Backdoor | 583 | 1,746 | 0.97 | 0.96 | 0.00 |
| DoS | 4,089 | 12,264 | 0.97 | 0.96 | 0.00 |
| Exploits | 11,132 | 33,393 | 0.95 | 0.94 | 0.00 |
| Fuzzers | 6,062 | 18,184 | 0.18 | 0.14 | 0.02 |
| Generic | 18,871 | 40,000 | 1.00 | 0.23 | 0.49 |
| Reconnaissance | 3,496 | 10,491 | 0.97 | 0.67 | 0.00 |
| Shellcode | 378 | 1,133 | 0.79 | 0.62 | 0.00 |
| Worms | 44 | 130 | 0.91 | 0.91 | 0.00 |

![NSL-KDD](ids_study/results/ids_nslkdd.png)
![UNSW-NB15](ids_study/results/ids_unsw.png)

Findings:

1. **A threshold set on training traffic does not hold on NSL-KDD's test traffic.** Set for 1% false alarms, the
   random forest raises alarms on 9.7% of normal test connections, because the test split was collected
   differently. On UNSW-NB15 the same rule gives 0.9%. NSL-KDD recall figures therefore come at about ten
   times the intended false-alarm rate.
2. **Holding a family out costs recall on NSL-KDD**: DoS 0.96 to 0.79, R2L 0.42 to 0.20, U2R 0.85 to 0.71.
   R2L is hard even when seen, partly because the test split holds attack types absent from training.
3. **On UNSW-NB15 most families are caught almost as well when held out** (Analysis, Backdoor, DoS, Exploits,
   Worms change by at most 0.02). The forest learns "attack versus normal" rather than each family, so these
   families look alike in the features. The exceptions are Generic (1.00 to 0.23),
   Reconnaissance (0.97 to 0.67) and Shellcode (0.79 to 0.62). Fuzzers are hard either way (0.18).
4. **A detector trained on normal traffic alone is not a safety net at a 1% false-alarm budget.** The isolation
   forest catches 0-2% of most UNSW-NB15 families (49% of Generic) and 1-71% of NSL-KDD families.

Limits: flow features only; one model of each kind with default settings; one seed; family labels as published
(UNSW-NB15 labels are known to be noisy). Kaggle CPU notebooks: `notebooks/ids_nslkdd_cpu.ipynb`,
`notebooks/ids_unsw_cpu.ipynb`.

## Safety boundary
It reads alerts and plans responses; it never acts. Input is either the built-in synthetic scenarios or a Wazuh
`alerts.json` export, read as a file. Storage is local SQLite. It does not scan networks, access endpoints, run shell commands, quarantine real files, block accounts, or connect to production systems. All response actions are simulated and require explicit human approval.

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

## Limits
- The Wazuh reader has been tested on the documented alert format and the sample file, not yet on a live
  deployment; field names from custom decoders may need a mapping.
- Grouping is by host and source within a time window; an attack spread across many hosts shows as several cases.
- The risk weights are set by hand and are not calibrated on labelled incidents; treat the score as an ordering
  aid, not a probability.
- The ransom-note check looks at file names in the alert text only.

- **Real-data study:** Flow features only; one model of each kind with default settings; one seed; family labels as published (UNSW-NB15 labels are known to be noisy).
- **Prototype:** In the prototype, incidents are synthetic; the workbench never scans or touches live systems.

## Roadmap

Open questions:

- Does staged investigation improve evidence coverage versus a single-pass baseline?
- How often does independent verification detect unsafe or unsupported plans?
- How does a human approval gate affect simulated response execution?

See `docs/RESEARCH_PROTOCOL.md`, `docs/ARCHITECTURE.md` and `docs/THREAT_MODEL.md`.

## Development

```bash
make install   # dependencies
make test      # unit tests
make lint      # ruff lint and format check
make run       # socsentry --help
make docker    # build the image and run the CLI
```

Every push runs lint and tests on Python 3.10 and 3.12 (GitHub Actions).


## Use it as an MCP server

MCP (Model Context Protocol) is the open standard agents and AI apps use to find and call each other's tools.
`socsentry-mcp` (or `python -m socsentry.mcp_server`) starts SOCSentry as an MCP server over stdio, with no extra
packages: listing cases, investigating, Wazuh ingest, reports, export and casework become tools for MUAVİN or any
MCP client. Approving and executing a response plan are not offered; a person does those in SOCSentry.

```json
{"mcpServers": {"socsentry": {"command": "socsentry-mcp"}}}
```

## Authors

**Muzammal Hussain**

Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: [0009-0001-2570-5686](https://orcid.org/0009-0001-2570-5686)).

## Case work across security tools

```bash
python -m socsentry.casework_cli examples/casework/defender.json examples/casework/elastic.ndjson \
    examples/casework/splunk.csv --intel examples/casework/misp.json --intel examples/casework/abuseipdb.csv \
    --org "Example Ltd" --out out
```

- reads alert exports from Elastic, Splunk, Microsoft Defender, CrowdStrike, Wazuh and LogTriage (`cases.json`), and
  recognises the tool by itself
- joins alerts that share a host, account, address or indicator into cases, with a timeline and the affected
  systems and accounts
- pulls out indicators (IPs, hashes, domains) and matches them against threat-intel lists you saved (MISP events,
  AbuseIPDB lists); an optional live AbuseIPDB lookup uses your own key
- phishing, ransomware and account-takeover playbooks laid out by the NIST SP 800-61 phases; every containment step
  is a proposal that an approver must accept
- a management summary, a post-incident review template, and a draft for the ICO's 72-hour personal-data-breach
  report (a draft for the data protection lead; nothing is sent)
- MTTD and MTTR, analyst workload with overload flags, agreement between the tool's severity and the analyst's
- roles (viewer, analyst, lead, admin) with a hash-chained audit log of every attempt, and a dashboard in the four
  project colours
