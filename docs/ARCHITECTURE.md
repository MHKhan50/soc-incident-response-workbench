# Architecture

SOCSENTRY has four layers: browser dashboard/API, workflow service, specialised agent pipeline, and SQLite persistence.

- Investigator: turns synthetic indicators into evidence records and traceable findings.
- Risk Analyst: computes a transparent heuristic score, not a probability.
- Response Planner: proposes bounded simulated actions.
- Independent Verifier: checks simulation-only flags, approval requirements and evidence references.

The service layer enforces the approval gate. The browser interface is not the security boundary. All scenarios are deterministic synthetic examples; identifiers are generated for each run.
