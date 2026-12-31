"""Case work for an incident: alerts from many tools in one shape, evidence joined into cases, a timeline, affected
systems and accounts, indicators (IOCs), matches against threat-intel lists, playbooks laid out by NIST SP 800-61
phases, a management summary, a draft for the ICO's 72-hour personal-data-breach report, a post-incident review,
MTTD/MTTR, analyst workload, agreement with analyst decisions and role-based permissions.

Read-only and defensive. Containment steps are proposals: a person with the right role approves each one. The ICO
report is a draft for the data protection lead; nothing is sent.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median
from typing import Callable, Dict, Iterable, List, Optional

BLUE, YELLOW, GREEN, RED = "#1F5AA6", "#F2B705", "#5BAE5B", "#D62828"
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|io|ru|cn|xyz|top|biz|co|uk|online|site)\b", re.I
)
SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def _ts(v) -> Optional[datetime]:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return datetime.utcfromtimestamp(v / 1000 if v > 1e11 else v)
    s = str(v).replace("Z", "").replace("+00:00", "")
    for f in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(s[:26], f)
        except ValueError:
            pass
    return None


def _get(d: Dict, *paths, default=""):
    for p in paths:
        if d.get(p) not in (None, "", []):
            return d[p]
        cur = d
        for k in p.split("."):
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                cur = None
                break
        if cur not in (None, "", []):
            return cur
    return default


def _sev(v) -> str:
    if isinstance(v, (int, float)):
        return "critical" if v >= 90 else "high" if v >= 70 else "medium" if v >= 40 else "low"
    s = str(v).lower()
    return s if s in SEV else {"informational": "low", "info": "low"}.get(s, "medium")


def normalise(row: Dict, tool: str) -> Dict:
    """One alert shape from Elastic, Splunk, Microsoft Defender, CrowdStrike, Wazuh or LogTriage."""
    if tool == "elastic":
        a = {
            "ts": _get(row, "@timestamp", "timestamp"),
            "title": _get(
                row, "kibana.alert.rule.name", "rule.name", "signal.rule.name", "message"
            ),
            "severity": _get(
                row, "kibana.alert.severity", "signal.rule.severity", "event.severity"
            ),
            "host": _get(row, "host.name", "host.hostname"),
            "user": _get(row, "user.name"),
            "ip": _get(row, "source.ip", "client.ip"),
            "technique": _get(row, "threat.technique.id", "kibana.alert.rule.threat.technique.id"),
        }
    elif tool == "splunk":
        a = {
            "ts": _get(row, "_time", "time"),
            "title": _get(row, "search_name", "rule_name", "signature"),
            "severity": _get(row, "urgency", "severity"),
            "host": _get(row, "dest", "host"),
            "user": _get(row, "user"),
            "ip": _get(row, "src", "src_ip"),
            "technique": _get(row, "annotations.mitre_attack", "mitre_technique_id"),
        }
    elif tool == "defender":
        ev = row.get("evidence") or [{}]
        a = {
            "ts": _get(row, "createdDateTime", "alertCreationTime", "firstActivity"),
            "title": _get(row, "title"),
            "severity": _get(row, "severity"),
            "host": _get(row, "computerDnsName", "deviceName")
            or next((e.get("deviceDnsName") for e in ev if e.get("deviceDnsName")), ""),
            "user": next(
                (
                    e.get("userAccount", {}).get("accountName", "")
                    for e in ev
                    if e.get("userAccount")
                ),
                "",
            )
            or _get(row, "accountName"),
            "ip": next((e.get("ipAddress") for e in ev if e.get("ipAddress")), ""),
            "technique": ",".join(row.get("mitreTechniques") or []),
        }
    elif tool == "crowdstrike":
        a = {
            "ts": _get(row, "created_timestamp", "timestamp"),
            "title": _get(row, "display_name", "name", "scenario"),
            "severity": _get(row, "severity_name", "max_severity_displayname", "severity"),
            "host": _get(row, "device.hostname", "hostname"),
            "user": _get(row, "user_name"),
            "ip": _get(row, "device.external_ip", "local_ip"),
            "technique": _get(row, "technique_id"),
        }
    elif tool == "logtriage":
        a = {
            "ts": (row.get("timeline") or [{}])[0].get("ts"),
            "title": row.get("title", ""),
            "severity": row.get("severity", "medium"),
            "host": "",
            "user": "",
            "ip": next((x for x in row.get("entities", []) if IPV4.fullmatch(x)), ""),
            "technique": ",".join(t.split()[0] for t in row.get("techniques", [])),
        }
    else:  # wazuh
        a = {
            "ts": _get(row, "timestamp"),
            "title": _get(row, "rule.description"),
            "severity": _get(row, "rule.level", default=5),
            "host": _get(row, "agent.name"),
            "user": _get(row, "data.srcuser", "data.dstuser"),
            "ip": _get(row, "data.srcip"),
            "technique": ",".join(_get(row, "rule.mitre.id", default=[]) or []),
        }
        lvl = a["severity"]
        a["severity"] = _sev(int(lvl) * 6.5) if str(lvl).isdigit() else lvl
    a["ts"] = _ts(a["ts"])
    a["severity"] = _sev(a["severity"])
    a["tool"] = tool
    a["raw"] = json.dumps(row, default=str)[:2000]
    a["user"] = str(a["user"] or "")
    return a


def detect_tool(row: Dict) -> str:
    keys = set(row)
    flat = json.dumps(row)
    if "@timestamp" in keys or "kibana.alert.rule.name" in flat:
        return "elastic"
    if "_time" in keys or "search_name" in keys:
        return "splunk"
    if "mitreTechniques" in keys or "alertCreationTime" in keys or "computerDnsName" in keys:
        return "defender"
    if "device" in keys and ("created_timestamp" in keys or "display_name" in keys):
        return "crowdstrike"
    if row.get("source") == "logtriage":
        return "logtriage"
    return "wazuh"


def read_alerts(path: Path, tool: str = "auto") -> List[Dict]:
    text = Path(path).read_text(encoding="utf-8")
    if Path(path).suffix.lower() == ".csv":
        rows = list(csv.DictReader(io.StringIO(text)))
    elif text.lstrip().startswith("["):
        rows = json.loads(text)
    elif text.lstrip().startswith("{") and "\n{" not in text.strip():
        d = json.loads(text)
        rows = d.get("value") or d.get("resources") or d.get("results") or [d]
    else:
        rows = [json.loads(x) for x in text.splitlines() if x.strip()]
    return [normalise(r, detect_tool(r) if tool == "auto" else tool) for r in rows]


def iocs(alerts: Iterable[Dict]) -> Dict[str, List[str]]:
    ips, hashes, domains = set(), set(), set()
    for a in alerts:
        blob = a.get("raw", "") + " " + a.get("ip", "")
        ips.update(i for i in IPV4.findall(blob) if not i.startswith(("10.", "192.168.", "127.")))
        hashes.update(h.lower() for h in SHA256.findall(blob))
        hashes.update(
            h.lower() for h in MD5.findall(blob) if not any(h.lower() in x for x in hashes)
        )
        domains.update(d.lower() for d in DOMAIN.findall(blob))
    return {"ip": sorted(ips), "hash": sorted(hashes), "domain": sorted(domains)}


def group_cases(alerts: List[Dict], window: timedelta = timedelta(hours=2)) -> List[Dict]:
    """Alerts sharing a host, user, IP or indicator within the window become one case."""
    cases: List[Dict] = []
    for a in sorted(alerts, key=lambda a: a["ts"] or datetime.min):
        keys = {("host", a["host"]), ("user", a["user"]), ("ip", a["ip"])} - {
            ("host", ""),
            ("user", ""),
            ("ip", ""),
        }
        keys |= {("ioc", x) for v in iocs([a]).values() for x in v}
        for c in cases:
            near = not (a["ts"] and c["end"]) or a["ts"] - c["end"] <= window
            if near and keys & c["keys"]:
                c["alerts"].append(a)
                c["keys"] |= keys
                c["end"] = a["ts"] or c["end"]
                break
        else:
            cases.append({"alerts": [a], "keys": keys, "start": a["ts"], "end": a["ts"]})
    out = []
    for i, c in enumerate(cases, 1):
        al = c["alerts"]
        out.append(
            {
                "id": f"CASE-{i:03d}",
                "start": c["start"],
                "end": c["end"],
                "severity": max((x["severity"] for x in al), key=lambda s: SEV[s]),
                "titles": sorted({x["title"] for x in al}),
                "tools": sorted({x["tool"] for x in al}),
                "techniques": sorted({t for x in al for t in str(x["technique"]).split(",") if t}),
                "alerts": al,
            }
        )
    return sorted(out, key=lambda c: (-SEV[c["severity"]], c["start"] or datetime.min))


def timeline(case: Dict) -> List[Dict]:
    return [
        {
            "ts": a["ts"].isoformat() if a["ts"] else None,
            "what": a["title"],
            "host": a["host"],
            "user": a["user"],
            "tool": a["tool"],
        }
        for a in sorted(case["alerts"], key=lambda a: a["ts"] or datetime.min)
    ]


def affected(case: Dict) -> Dict[str, List[str]]:
    return {
        "systems": sorted({a["host"] for a in case["alerts"] if a["host"]}),
        "accounts": sorted({a["user"] for a in case["alerts"] if a["user"]}),
    }


def load_intel(path: Path) -> Dict[str, Dict]:
    """A threat-intel list saved locally: MISP event JSON, AbuseIPDB blacklist CSV/JSON, or a plain list."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    out = {}
    if p.suffix.lower() == ".csv":
        for r in csv.DictReader(io.StringIO(text)):
            v = r.get("ipAddress") or r.get("indicator") or r.get("value") or ""
            out[v.lower()] = {
                "source": p.stem,
                "score": r.get("abuseConfidenceScore", ""),
                "info": r.get("info", ""),
            }
        return out
    if text.lstrip()[:1] in "[{":
        d = json.loads(text)
        ev = d.get("Event", d) if isinstance(d, dict) else {}
        for at in ev.get("Attribute", []) if isinstance(ev, dict) else []:
            out[str(at.get("value", "")).lower()] = {
                "source": "MISP",
                "type": at.get("type", ""),
                "info": ev.get("info", ""),
            }
        for r in d.get("data", []) if isinstance(d, dict) else d if isinstance(d, list) else []:
            if isinstance(r, dict) and r.get("ipAddress"):
                out[r["ipAddress"]] = {
                    "source": "AbuseIPDB",
                    "score": r.get("abuseConfidenceScore", ""),
                }
        return out
    return {
        ln.strip().lower(): {"source": p.stem}
        for ln in text.splitlines()
        if ln.strip() and not ln.startswith("#")
    }


def intel_matches(found: Dict[str, List[str]], intel: Dict[str, Dict]) -> List[Dict]:
    return [
        {"indicator": x, "type": k, **intel[x]} for k, v in found.items() for x in v if x in intel
    ]


def abuseipdb_check(ip: str, key: str, opener: Callable = None) -> Dict:
    """Optional live lookup with your own key (read-only). `opener(url, headers)` is replaceable for tests."""
    import urllib.parse
    import urllib.request

    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip})
    headers = {"Key": key, "Accept": "application/json"}
    if opener is None:

        def opener(u, h):
            with urllib.request.urlopen(urllib.request.Request(u, headers=h), timeout=15) as r:
                return r.read().decode()

    return json.loads(opener(url, headers)).get("data", {})


PLAYBOOKS = {
    "phishing": {
        "match": r"phish|malicious (email|link|url)|credential harvest|suspicious email",
        "Preparation": [
            "Mail filtering and reporting button in place",
            "Know who can pull e-mails",
        ],
        "Detection & Analysis": [
            "Find every recipient of the message",
            "Check who clicked or replied",
            "Collect sender, links and attachment hashes",
        ],
        "Containment": [
            "Propose pulling the message from all mailboxes",
            "Propose blocking the sender domain",
            "Propose password reset for anyone who entered credentials",
        ],
        "Eradication & Recovery": [
            "Remove any mailbox rules the attacker added",
            "Confirm MFA on affected accounts",
        ],
        "Post-Incident": ["Share a short warning with staff", "Record what got through and why"],
    },
    "ransomware": {
        "match": r"ransom|encrypt(ed|ion) files|shadow cop(y|ies) delet|vssadmin|mass file rename",
        "Preparation": ["Offline backups tested", "Contact list for leadership and insurer"],
        "Detection & Analysis": [
            "Identify first infected host and time",
            "Find the ransom note and variant",
            "Check for data taken out before encryption",
        ],
        "Containment": [
            "Propose isolating affected hosts from the network",
            "Propose disabling accounts used by the attacker",
            "Do not power off: keep memory",
        ],
        "Eradication & Recovery": [
            "Rebuild from clean images",
            "Restore from backups checked clean",
            "Reset privileged passwords",
        ],
        "Post-Incident": [
            "Decide on ICO and police reporting with the data protection lead",
            "Review backup and patch gaps",
        ],
    },
    "account_takeover": {
        "match": r"impossible travel|unfamiliar sign-in|password spray|brute force|valid accounts|odd login|"
        r"mfa fatigue|token theft|new admin",
        "Preparation": ["MFA everywhere", "Sign-in logs kept 90 days"],
        "Detection & Analysis": [
            "List sign-ins for the account in the last 30 days",
            "Check new devices, MFA methods and mailbox rules",
            "Check admin changes made by the account",
        ],
        "Containment": [
            "Propose ending all sessions and resetting the password",
            "Propose removing unknown MFA methods",
        ],
        "Eradication & Recovery": [
            "Undo changes the attacker made",
            "Confirm the owner has access again",
        ],
        "Post-Incident": ["Check how the password was obtained", "Tighten conditional access"],
    },
}
PHASES = [
    "Preparation",
    "Detection & Analysis",
    "Containment",
    "Eradication & Recovery",
    "Post-Incident",
]


def playbook(case: Dict) -> Dict:
    text = " ".join(case["titles"]).lower()
    name = next((k for k, v in PLAYBOOKS.items() if re.search(v["match"], text)), "general")
    pb = PLAYBOOKS.get(name)
    steps = {ph: (pb[ph] if pb else ["Collect evidence and decide next steps"]) for ph in PHASES}
    return {
        "playbook": name,
        "phases": steps,
        "approval": "Every containment step is a proposal; an approver role must accept it.",
    }


def management_summary(case: Dict) -> str:
    af = affected(case)
    pb = playbook(case)
    dur = ""
    if case["start"] and case["end"]:
        dur = f" over {(case['end'] - case['start']).total_seconds() / 3600:.1f} hours"
    return (
        f"{case['id']} ({case['severity']}): {len(case['alerts'])} alerts from "
        f"{', '.join(case['tools'])}{dur}. Systems: {', '.join(af['systems']) or 'none named'}; accounts: "
        f"{', '.join(af['accounts']) or 'none named'}. Looks like {pb['playbook'].replace('_', ' ')}. "
        f"Next: {pb['phases']['Containment'][0]} (needs approval)."
    )


def ico_draft(
    case: Dict,
    org: str,
    people_affected: Optional[int] = None,
    data_types: Optional[List[str]] = None,
    aware_at: Optional[datetime] = None,
) -> str:
    """Draft for the UK GDPR Article 33 report: due within 72 hours of becoming aware. A draft for the data
    protection lead to complete and decide on; it is not sent."""
    aware = aware_at or case["start"] or datetime.now()
    due = aware + timedelta(hours=72)
    af = affected(case)
    return "\n".join(
        [
            f"# Personal data breach report (draft) — {org}",
            "",
            f"Became aware: {aware:%d %B %Y %H:%M}. Report due to the ICO by {due:%d %B %Y %H:%M} (72 hours).",
            "",
            "## What happened",
            management_summary(case),
            "",
            "## Personal data involved",
            f"Types: {', '.join(data_types) if data_types else 'TO CONFIRM'}",
            f"Approximate number of people: {people_affected if people_affected is not None else 'TO CONFIRM'}",
            "",
            "## Likely consequences",
            "TO CONFIRM with the data protection lead.",
            "",
            "## Measures taken or proposed",
            *[f"- {s}" for s in playbook(case)["phases"]["Containment"]],
            "",
            "## Systems",
            ", ".join(af["systems"]) or "TO CONFIRM",
            "",
            "## Contact",
            "Data protection lead: TO CONFIRM",
            "",
            "If the breach is unlikely to risk people's rights and freedoms, it may not need reporting; record the "
            "reasons either way. If the risk is high, the people affected must also be told.",
        ]
    )


def review(
    case: Dict,
    detected_at: Optional[datetime] = None,
    resolved_at: Optional[datetime] = None,
    notes: str = "",
) -> str:
    t = timeline(case)
    lines = [f"# Post-incident review: {case['id']}", "", "## Timeline", ""] + [
        f"- {x['ts']}: {x['what']} ({x['host'] or x['user'] or x['tool']})" for x in t
    ]
    if detected_at and case["start"]:
        lines += [
            "",
            f"Time to detect: {(detected_at - case['start']).total_seconds() / 60:.0f} minutes",
        ]
    if resolved_at and detected_at:
        lines += [
            f"Time to resolve: {(resolved_at - detected_at).total_seconds() / 3600:.1f} hours"
        ]
    lines += [
        "",
        "## What went well",
        "- ",
        "",
        "## What to improve",
        "- ",
        "",
        "## Actions (owner, date)",
        "- ",
        "",
        f"Notes: {notes}" if notes else "",
    ]
    return "\n".join(lines)


def mttd_mttr(records: List[Dict]) -> Dict:
    """records: started, detected, resolved (ISO times). Median and mean, in minutes and hours."""
    d = [
        (_ts(r["detected"]) - _ts(r["started"])).total_seconds() / 60
        for r in records
        if r.get("detected") and r.get("started")
    ]
    s = [
        (_ts(r["resolved"]) - _ts(r["detected"])).total_seconds() / 3600
        for r in records
        if r.get("resolved") and r.get("detected")
    ]
    return {
        "cases": len(records),
        "mttd_minutes_mean": round(sum(d) / len(d), 1) if d else None,
        "mttd_minutes_median": round(median(d), 1) if d else None,
        "mttr_hours_mean": round(sum(s) / len(s), 2) if s else None,
        "mttr_hours_median": round(median(s), 2) if s else None,
    }


def workload(
    assignments: List[Dict], hours_per_case: Optional[Dict[str, float]] = None
) -> List[Dict]:
    """assignments: analyst, severity, status. Weighted load: a critical case counts more than a low one."""
    w = hours_per_case or {"critical": 8, "high": 4, "medium": 2, "low": 0.5}
    by = defaultdict(lambda: {"open": 0, "hours": 0.0})
    for a in assignments:
        if a.get("status", "open") != "closed":
            by[a["analyst"]]["open"] += 1
            by[a["analyst"]]["hours"] += w.get(a.get("severity", "medium"), 2)
    rows = [{"analyst": k, **v} for k, v in by.items()]
    mean = sum(r["hours"] for r in rows) / len(rows) if rows else 0
    for r in rows:
        r["overloaded"] = r["hours"] > 1.5 * mean
    return sorted(rows, key=lambda r: -r["hours"])


def agreement(cases: List[Dict], decisions: Dict[str, str]) -> Dict:
    """Tool severity vs the analyst's final severity per case id."""
    rows = [(c["severity"], decisions[c["id"]].lower()) for c in cases if c["id"] in decisions]
    if not rows:
        return {"cases": 0}
    exact = sum(a == b for a, b in rows) / len(rows)
    within = sum(abs(SEV[a] - SEV.get(b, 2)) <= 1 for a, b in rows) / len(rows)
    over = sum(SEV[a] > SEV.get(b, 2) for a, b in rows)
    return {
        "cases": len(rows),
        "exact": round(exact, 3),
        "within_one_level": round(within, 3),
        "tool_higher": over,
        "tool_lower": sum(SEV[a] < SEV.get(b, 2) for a, b in rows),
    }


ROLES = {
    "viewer": {"read"},
    "analyst": {"read", "comment", "propose"},
    "lead": {"read", "comment", "propose", "approve"},
    "admin": {"read", "comment", "propose", "approve", "manage_users"},
}


def allowed(role: str, action: str) -> bool:
    return action in ROLES.get(role, set())


def audit(path: Path, who: str, role: str, action: str, case_id: str) -> bool:
    """Log every attempt; return whether the role may do it."""
    ok = allowed(role, action)
    prev = ""
    p = Path(path)
    if p.exists() and p.read_text().strip():
        prev = json.loads(p.read_text().strip().splitlines()[-1])["hash"]
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "who": who,
        "role": role,
        "action": action,
        "case": case_id,
        "allowed": ok,
        "prev": prev,
    }
    rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return ok


def dashboard(cases: List[Dict], title: str = "SOCSentry cases") -> str:
    cnt = Counter(c["severity"] for c in cases)
    colors = {"critical": RED, "high": YELLOW, "medium": BLUE, "low": GREEN}
    top = max(cnt.values(), default=1)
    bars = "".join(
        f'<text x="0" y="{30 + i * 40}">{s}</text><rect x="80" y="{15 + i * 40}" '
        f'width="{300 * cnt[s] / top:.0f}" height="24" fill="{colors[s]}"/>'
        f'<text x="{86 + 300 * cnt[s] / top:.0f}" y="{32 + i * 40}">{cnt[s]}</text>'
        for i, s in enumerate(["critical", "high", "medium", "low"])
    )
    rows = "".join(
        f"<tr><td>{c['id']}</td><td>{c['severity']}</td><td>{', '.join(c['titles'])[:80]}</td>"
        f"<td>{len(c['alerts'])}</td><td>{playbook(c)['playbook']}</td></tr>"
        for c in cases
    )
    return (
        f"<!doctype html><meta charset='utf-8'><title>{title}</title><body style='font-family:sans-serif;"
        f"max-width:960px;margin:2em auto'><h1 style='color:{BLUE}'>{title}</h1><svg width='460' "
        f"height='180' font-size='12'>{bars}</svg><table border='1' cellpadding='4' style='border-collapse:"
        f"collapse'><tr><th>Case</th><th>Severity</th><th>Alerts</th><th>#</th><th>Playbook</th></tr>{rows}"
        f"</table><p>Containment steps need an approver; nothing is changed by this page.</p></body>"
    )


def case_json(case: Dict, intel: Optional[Dict[str, Dict]] = None) -> Dict:
    found = iocs(case["alerts"])
    return {
        "id": case["id"],
        "severity": case["severity"],
        "start": case["start"].isoformat() if case["start"] else None,
        "tools": case["tools"],
        "techniques": case["techniques"],
        "affected": affected(case),
        "iocs": found,
        "intel": intel_matches(found, intel or {}),
        "timeline": timeline(case),
        "playbook": playbook(case),
        "summary": management_summary(case),
    }
