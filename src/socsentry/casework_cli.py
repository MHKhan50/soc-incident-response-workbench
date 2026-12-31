"""python -m socsentry.casework_cli ALERT_FILES... [--intel list.csv] [--org "Name"] [--decisions d.json]
[--out out]   (Elastic, Splunk, Defender, CrowdStrike, Wazuh or LogTriage cases.json; read-only)"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import casework as W


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="socsentry.casework_cli")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument(
        "--tool",
        default="auto",
        choices=["auto", "elastic", "splunk", "defender", "crowdstrike", "wazuh", "logtriage"],
    )
    ap.add_argument(
        "--intel",
        type=Path,
        action="append",
        default=[],
        help="saved MISP JSON, AbuseIPDB CSV/JSON or a plain list",
    )
    ap.add_argument(
        "--org", help="organisation name: also write an ICO 72-hour report draft per case"
    )
    ap.add_argument("--decisions", type=Path, help='analyst severities {"CASE-001": "high"}')
    ap.add_argument("--out", type=Path, default=Path("out"))
    a = ap.parse_args(argv)
    alerts = [x for f in a.files for x in W.read_alerts(f, a.tool)]
    intel = {}
    for p in a.intel:
        intel.update(W.load_intel(p))
    cases = W.group_cases(alerts)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "cases.json").write_text(
        json.dumps([W.case_json(c, intel) for c in cases], indent=1), encoding="utf-8"
    )
    (a.out / "dashboard.html").write_text(W.dashboard(cases), encoding="utf-8")
    for c in cases:
        (a.out / f"{c['id']}_review.md").write_text(W.review(c), encoding="utf-8")
        if a.org:
            (a.out / f"{c['id']}_ico_draft.md").write_text(W.ico_draft(c, a.org), encoding="utf-8")
    if a.decisions:
        ag = W.agreement(cases, json.loads(a.decisions.read_text(encoding="utf-8")))
        (a.out / "agreement.json").write_text(json.dumps(ag, indent=1), encoding="utf-8")
    for c in cases:
        print(W.management_summary(c))
    print(f"\n{len(alerts)} alerts, {len(cases)} cases; written to {a.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
