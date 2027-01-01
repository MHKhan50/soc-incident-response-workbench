"""SOCSentry as an MCP server, so other agents and MCP clients can use its tools.

    python -m socsentry.mcp_server

The case tools come from the typer commands, listed by hand (typer is not argparse); casework comes from its own
parser. Approving and executing a response plan are not offered: a person does those in SOCSentry itself.
"""

from __future__ import annotations

from .agent_mcp import serve, tools_for

APP = "socsentry.cli:app"
TOOLS = [
    {"name": "list_cases", "description": "List the open security cases.", "command": ["list"], "params": {}},
    {"name": "investigate", "description": "Investigate a case and draft a response plan (nothing is executed).",
     "command": ["investigate"], "params": {"case_id": {"required": True, "description": "case id, e.g. CASE-001"}}},
    {"name": "ingest_wazuh", "description": "Turn a Wazuh alerts.json file into cases (read-only).",
     "command": ["ingest-wazuh"], "params": {
         "path": {"required": True, "description": "path to alerts.json"},
         "window": {"type": "integer", "flag": "--window", "description": "minutes between alerts of one incident"},
         "min_level": {"type": "integer", "flag": "--min-level", "description": "ignore alerts below this level"}}},
    {"name": "report", "description": "Plain-language report for the business owner (after investigate).",
     "command": ["report"], "params": {"case_id": {"required": True, "description": "case id"},
                                       "lang": {"flag": "--lang", "enum": ["en", "ur-roman"], "description": "language"}}},
    {"name": "export", "description": "Export a case as JSON.", "command": ["export"], "out_flag": "--out",
     "out_name": "case.json", "params": {"case_id": {"required": True, "description": "case id"}}},
]
for t in TOOLS:
    t["entry"] = APP
NAME = "SOCSentry"
VERSION = "0.1.0"


def main() -> None:
    serve(NAME, VERSION, APP, TOOLS + tools_for(["socsentry.casework_cli:main"]))


if __name__ == "__main__":
    main()
