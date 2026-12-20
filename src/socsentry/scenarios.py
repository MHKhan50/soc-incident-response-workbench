from .models import Incident

SCENARIOS = [
    Incident(
        case_id="INC-1001",
        title="Repeated authentication failures",
        category="credential_stuffing",
        severity_hint=4,
        description="Synthetic identity telemetry shows a burst of failed sign-ins followed by one success.",
        indicators=["auth_failures=184", "distinct_accounts=31", "success_after_failures=true"],
    ),
    Incident(
        case_id="INC-1002",
        title="Unusual script execution chain",
        category="suspicious_script",
        severity_hint=3,
        description="Synthetic endpoint event sequence contains an encoded-script indicator and unusual process ancestry.",
        indicators=[
            "encoded_script_flag=true",
            "parent_process=office_app",
            "unsigned_script=true",
        ],
    ),
    Incident(
        case_id="INC-1003",
        title="Ransomware-like file activity",
        category="ransomware_like",
        severity_hint=5,
        description="Synthetic file telemetry indicates rapid modifications and a suspicious extension burst.",
        indicators=["file_changes_per_minute=920", "extension_burst=true", "backup_access=true"],
    ),
    Incident(
        case_id="INC-1004",
        title="Possible outbound data transfer anomaly",
        category="data_exfiltration",
        severity_hint=4,
        description="Synthetic flow summary shows unusual outbound volume outside the normal activity window.",
        indicators=["outbound_mb=740", "baseline_mb=45", "off_hours=true"],
    ),
]
