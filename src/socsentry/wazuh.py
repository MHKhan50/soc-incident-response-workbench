"""Real alerts in: reads Wazuh alerts (alerts.json, one JSON object per line) and groups them into incidents.

Wazuh is the free, open-source SIEM most small companies and MSSPs in Pakistan can afford. Its manager writes every
alert to /var/ossec/logs/alerts/alerts.json. This module only READS that file (or an export of it): it never
talks to the Wazuh API, the agents or the network.

Grouping: alerts from the same host and the same source IP (or the same rule group when there is no source IP)
that arrive within `window_min` minutes of each other form one incident. Every incident keeps the raw alerts it
was built from, so each finding can point to the alert lines behind it.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterable, List

from .models import Incident


# Wazuh rule levels run 0..15 (https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html)
def level_to_hint(level: int) -> int:
    return 5 if level >= 12 else 4 if level >= 10 else 3 if level >= 7 else 2 if level >= 4 else 1


TACTIC_CATEGORY = [  # first match wins, most damaging first
    ("Impact", "ransomware_like"),
    ("Exfiltration", "data_exfiltration"),
    ("Lateral Movement", "lateral_movement"),
    ("Credential Access", "credential_stuffing"),
    ("Privilege Escalation", "privilege_escalation"),
    ("Execution", "suspicious_script"),
    ("Persistence", "persistence"),
]
GROUP_CATEGORY = [
    (
        {"authentication_failed", "authentication_failures", "brute_force", "invalid_login"},
        "credential_stuffing",
    ),
    ({"web", "attack", "sql_injection", "xss"}, "web_attack"),
    ({"vulnerability-detector"}, "vulnerability"),
    ({"rootcheck", "syscheck", "fim"}, "file_integrity"),
]


RANSOM_NOTE = re.compile(
    r"(readme|how|help)[_\-]?(to[_\-]?)?(restore|decrypt|recover)|decrypt[_\-]?(files|instructions)"
    r"|restore[_\-]?my[_\-]?files|\.locked\b|\.encrypted\b",
    re.I,
)


def _ts(s: str) -> datetime:
    s = (s or "").replace("Z", "+00:00")
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":  # Wazuh writes +0000
        s = s[:-2] + ":" + s[-2:]
    return datetime.fromisoformat(s)


def read_alerts(path) -> List[Dict]:
    """Reads alerts.json; skips blank and broken lines (a log being written can end mid-line)."""
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if isinstance(a, dict) and a.get("rule") and a.get("timestamp"):
            out.append(a)
    return out


def _srcip(a: Dict) -> str:
    d = a.get("data") or {}
    return (
        d.get("srcip")
        or d.get("src_ip")
        or (d.get("win") or {}).get("eventdata", {}).get("ipAddress", "")
        or ""
    )


def _key(a: Dict) -> tuple:
    host = (a.get("agent") or {}).get("name", "manager")
    groups = (a.get("rule") or {}).get("groups") or ["ungrouped"]
    return host, _srcip(a) or "group:" + groups[-1]


def category(alerts: Iterable[Dict]) -> str:
    tactics = {t for a in alerts for t in ((a["rule"].get("mitre") or {}).get("tactic") or [])}
    for t, cat in TACTIC_CATEGORY:
        if t in tactics:
            return cat
    groups = {g for a in alerts for g in a["rule"].get("groups") or []}
    for gs, cat in GROUP_CATEGORY:
        if groups & gs:
            return cat
    return "initial_access" if "Initial Access" in tactics else "security_alerts"


def group(alerts: List[Dict], window_min: int = 30, min_level: int = 3) -> List[Dict]:
    """Groups alerts into incidents. Alerts below `min_level` (informational) are ignored."""
    alerts = sorted(
        (a for a in alerts if int(a["rule"].get("level", 0)) >= min_level),
        key=lambda a: _ts(a["timestamp"]),
    )
    open_: Dict[tuple, Dict] = {}
    done: List[Dict] = []
    gap = timedelta(minutes=window_min)
    for a in alerts:
        k, t = _key(a), _ts(a["timestamp"])
        g = open_.get(k)
        if g and t - g["last"] > gap:
            done.append(open_.pop(k))
            g = None
        if not g:
            g = open_[k] = {"host": k[0], "source": k[1], "first": t, "last": t, "alerts": []}
        g["alerts"].append(a)
        g["last"] = t
    return sorted(done + list(open_.values()), key=lambda g: g["first"])


def to_incident(g: Dict) -> Incident:
    al = g["alerts"]
    levels = [int(a["rule"].get("level", 0)) for a in al]
    top = max(al, key=lambda a: int(a["rule"].get("level", 0)))
    mitre = sorted({t for a in al for t in ((a["rule"].get("mitre") or {}).get("id") or [])})
    tactics = sorted({t for a in al for t in ((a["rule"].get("mitre") or {}).get("tactic") or [])})
    rules = sorted({(a["rule"].get("id", "?"), a["rule"].get("description", "")) for a in al})
    users = sorted(
        {
            u
            for a in al
            for u in [(a.get("data") or {}).get("dstuser"), (a.get("data") or {}).get("srcuser")]
            if u
        }
    )
    cves = sorted(
        {((a.get("data") or {}).get("vulnerability") or {}).get("cve") for a in al} - {None}
    )
    src = g["source"] if not g["source"].startswith("group:") else ""
    digest = (
        hashlib.sha1(f"{g['host']}|{g['source']}|{g['first'].isoformat()}".encode())
        .hexdigest()[:6]
        .upper()
    )
    indicators = [f"alerts={len(al)}", f"max_rule_level={max(levels)}", f"host={g['host']}"]
    indicators += [f"source_ip={src}"] if src else []
    indicators += [f"users={','.join(users[:5])}"] if users else []
    indicators += [f"mitre={','.join(mitre)}"] if mitre else []
    indicators += [f"cve={','.join(cves[:5])}"] if cves else []
    fail_t = [
        _ts(a["timestamp"])
        for a in al
        if {"authentication_failed", "authentication_failures"} & set(a["rule"].get("groups") or [])
    ]
    ok_after = [
        a
        for a in al
        if "authentication_success" in (a["rule"].get("groups") or [])
        and fail_t
        and _ts(a["timestamp"]) > min(fail_t)
    ]
    if ok_after:
        who = (ok_after[0].get("data") or {}).get("dstuser", "")
        indicators.append("success_after_failures=" + (who or "true"))
    notes = [a for a in al if RANSOM_NOTE.search(a.get("full_log") or "")]
    if notes:
        indicators.append("ransom_note_like_file=true")
    minutes = max(1, round((g["last"] - g["first"]).total_seconds() / 60))
    return Incident(
        case_id=f"WZ-{g['first'].strftime('%m%d')}-{digest}",
        title=top["rule"].get("description", "Wazuh alert")[:120],
        category=category(al),
        severity_hint=level_to_hint(max(levels)),
        description=(
            f"{len(al)} Wazuh alert(s) on {g['host']}"
            + (f" from {src}" if src else "")
            + f" over {minutes} min, {len(rules)} distinct rule(s)"
            + (f"; MITRE tactics: {', '.join(tactics)}" if tactics else "")
            + "."
        ),
        indicators=indicators,
        source="wazuh",
        first_seen=g["first"].isoformat(),
        last_seen=g["last"].isoformat(),
        mitre_tactics=tactics,
        raw_alerts=[
            {
                "timestamp": a["timestamp"],
                "rule_id": a["rule"].get("id"),
                "level": a["rule"].get("level"),
                "description": a["rule"].get("description", ""),
                "full_log": (a.get("full_log") or "")[:400],
            }
            for a in al[:50]
        ],
    )


def incidents_from_file(path, window_min: int = 30, min_level: int = 3) -> List[Incident]:
    return [to_incident(g) for g in group(read_alerts(path), window_min, min_level)]
