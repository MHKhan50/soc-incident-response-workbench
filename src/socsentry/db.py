import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.environ.get("SOCSENTRY_DB", "socsentry.db"))


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS cases(case_id TEXT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS plans(plan_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(event_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, payload TEXT NOT NULL);
        """)


def put(table, key, payload):
    keys = {"cases": "case_id", "plans": "plan_id", "audit": "event_id"}
    if table not in keys:
        raise ValueError("Unsupported table")
    with connect() as conn:
        if table == "cases":
            conn.execute(
                "INSERT OR REPLACE INTO cases (case_id, payload) VALUES (?, ?)",
                (key, json.dumps(payload)),
            )
        else:
            # plans and audit events belong to a case; store its id so for_case() can find them
            case_id = payload.get("case_id")
            if not case_id:
                raise ValueError(f"{table} payload needs a case_id")
            conn.execute(
                f"INSERT OR REPLACE INTO {table} ({keys[table]}, case_id, payload) VALUES (?, ?, ?)",
                (key, case_id, json.dumps(payload)),
            )


def get(table, key):
    keys = {"cases": "case_id", "plans": "plan_id", "audit": "event_id"}
    if table not in keys:
        raise ValueError("Unsupported table")
    with connect() as conn:
        row = conn.execute(f"SELECT payload FROM {table} WHERE {keys[table]}=?", (key,)).fetchone()
    return json.loads(row["payload"]) if row else None


def all_rows(table):
    if table not in {"cases", "plans", "audit"}:
        raise ValueError("Unsupported table")
    with connect() as conn:
        rows = conn.execute(f"SELECT payload FROM {table} ORDER BY rowid").fetchall()
    return [json.loads(row["payload"]) for row in rows]


def for_case(table, case_id):
    if table not in {"plans", "audit"}:
        raise ValueError("Unsupported table")
    with connect() as conn:
        rows = conn.execute(
            f"SELECT payload FROM {table} WHERE case_id=? ORDER BY rowid", (case_id,)
        ).fetchall()
    return [json.loads(row["payload"]) for row in rows]
