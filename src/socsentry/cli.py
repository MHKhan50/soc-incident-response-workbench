import json
from pathlib import Path

import typer
import uvicorn
from rich import print
from rich.table import Table

from . import service

app = typer.Typer(help="SOCSENTRY local incident-response workbench")


@app.command()
def seed():
    print(f"[green]Loaded {service.seed()} synthetic cases.[/green]")


@app.command("list")
def list_cases():
    table = Table(title="SOCSENTRY Cases")
    for col in ("Case ID", "Title", "Category", "Status"):
        table.add_column(col)
    for case in service.list_cases():
        table.add_row(case["case_id"], case["title"], case["category"], case["status"])
    print(table)


@app.command()
def investigate(case_id: str):
    try:
        print_json(service.investigate(case_id))
    except KeyError:
        raise typer.BadParameter("Unknown case ID. Run socsentry list.") from None


@app.command()
def approve(plan_id: str):
    try:
        print_json(service.approve(plan_id))
    except (KeyError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def execute(plan_id: str):
    try:
        print_json(service.execute(plan_id))
    except (KeyError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def export(case_id: str, out: Path = typer.Option(Path("reports/case.json"), "--out")):
    try:
        payload = service.export_case(case_id)
    except KeyError:
        raise typer.BadParameter("Unknown case ID.") from None
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[green]Exported:[/green] {out}")


@app.command()
def benchmark():
    from .benchmark import run_benchmark

    result = run_benchmark()
    Path("reports").mkdir(exist_ok=True)
    Path("reports/benchmark.json").write_text(json.dumps(result, indent=2))
    print_json(result)


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000):
    uvicorn.run("socsentry.api:app", host=host, port=port)


def print_json(obj):
    print("```json")
    print(json.dumps(obj, indent=2))
    print("```")
