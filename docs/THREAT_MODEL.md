# Threat model and safety constraints

## Assets
Synthetic incident records, findings, response plans and local audit records.

## Main risks
Unsupported conclusions, unsafe recommendations, accidental confusion between simulated and real containment, and local database tampering.

## Controls
- Analytical findings reference evidence IDs.
- Independent verification checks action safety invariants.
- Every response action is simulation-only and approval-gated.
- Execution is blocked unless the plan passes verification and is explicitly approved.
- No scanning, endpoint access, shell execution or production integrations.

## Limitations
This is not a production security product. SQLite is not tamper-evident. Risk scores are heuristics. Operational use would require security review, access control, monitoring, reliable telemetry and tested integrations.
