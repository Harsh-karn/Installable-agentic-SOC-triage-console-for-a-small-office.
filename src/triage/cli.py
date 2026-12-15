"""Command-line tool (`socctl`) used by installers, Docker init jobs, and operators."""

from __future__ import annotations

import argparse
import json
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import httpx
from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.agent.llm import OpenAICompatibleLLMClient
from triage.agent.worker import process_pending_cases, retry_case_triage, triage_case
from triage.config import get_settings
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import AgentRun, Case, Client
from triage.reports.daily import build_daily_report, render_standalone_report_html
from triage.rules.engine import evaluate_rules
from triage.web.auth import ensure_user


def _resolve_rules_dir(raw_dir: str) -> Path:
    """Resolve rules folder relative to project root when a relative path is given."""
    rules_dir = Path(raw_dir)
    return rules_dir if rules_dir.is_absolute() else PROJECT_ROOT / rules_dir


def run_migrations() -> None:
    """Apply Alembic database migrations up to the latest revision."""
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", get_settings().effective_database_url)
    command.upgrade(cfg, "head")


def cmd_ingest(path: Path) -> None:
    """Ingest a log directory and run all detection rules on new events."""
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    rules_dir = _resolve_rules_dir(settings.ingest.rules_dir)

    with session_scope(factory) as session:
        ingest_summary = ingest_directory(
            session,
            path,
            default_year=settings.ingest.default_year,
        )
        rule_summary = evaluate_rules(session, rules_dir)

    engine.dispose()
    print(
        f"Ingested {ingest_summary.events_added} events across "
        f"{ingest_summary.sources_processed} sources "
        f"({ingest_summary.lines_failed} failed lines). "
        f"Raised {rule_summary.alerts_created} alerts / {rule_summary.cases_created} cases."
    )


def cmd_rules_run() -> None:
    """Re-run all YAML detection rules against existing events in the database."""
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    rules_dir = _resolve_rules_dir(settings.ingest.rules_dir)

    with session_scope(factory) as session:
        rule_summary = evaluate_rules(session, rules_dir)

    engine.dispose()
    print(
        f"Evaluated {rule_summary.rules_loaded} rules: "
        f"{rule_summary.alerts_created} new alerts, {rule_summary.cases_created} new cases."
    )


def cmd_triage(case_id: int | None = None, limit: int | None = None) -> None:
    """Run the AI triage loop synchronously on one case or all queued cases."""
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    llm = OpenAICompatibleLLMClient(
        settings.llm,
        api_key=settings.secrets.llm_api_key.get_secret_value(),
    )

    if case_id is not None:
        with session_scope(factory) as session:
            retry_case_triage(session, case_id)
        outcome = triage_case(
            engine=engine,
            session_factory=factory,
            case_id=case_id,
            llm=llm,
            settings=settings,
        )
        print(f"Case #{case_id}: {outcome}")
    else:
        results = process_pending_cases(
            engine=engine,
            session_factory=factory,
            llm=llm,
            settings=settings,
            limit=limit,
        )
        triaged = sum(1 for _, o in results if o == "triaged")
        untriaged = sum(1 for _, o in results if o == "untriaged")
        print(
            f"Processed {len(results)} queued case(s): "
            f"{triaged} triaged, {untriaged} untriaged (fallback)."
        )

    engine.dispose()


def cmd_create_user(username: str, password: str, role: str) -> None:
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    with session_scope(factory) as session:
        user = ensure_user(session, username=username, password=password, role=role)
        user_id = user.id
    engine.dispose()
    print(f"User '{username}' (id={user_id}, role={role}) ready.")


def cmd_create_admin() -> None:
    """Create the initial admin account using ADMIN_USERNAME / ADMIN_PASSWORD from .env."""
    settings = get_settings()
    pw = (
        settings.secrets.admin_password.get_secret_value()
        if settings.secrets.admin_password is not None
        else ""
    )
    if not pw:
        raise SystemExit("ADMIN_PASSWORD must be set in .env or environment to create admin.")
    cmd_create_user(settings.secrets.admin_username, pw, "admin")


def cmd_report(report_date_str: str, client_name: str | None, out_path: Path | None) -> None:
    try:
        parsed_date = date.fromisoformat(report_date_str.strip())
    except ValueError as exc:
        raise SystemExit(f"Invalid --date '{report_date_str}': expected YYYY-MM-DD.") from exc

    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)

    with session_scope(factory) as session:
        if client_name:
            clients = list(session.scalars(select(Client).where(Client.name == client_name)).all())
            if not clients:
                raise SystemExit(f"Client '{client_name}' not found.")
        else:
            clients = list(session.scalars(select(Client).order_by(Client.name.asc())).all())
            if not clients:
                raise SystemExit("No clients in database. Ingest logs first.")

        out_dir = Path(settings.reports.output_dir)
        if not out_dir.is_absolute():
            out_dir = PROJECT_ROOT / out_dir

        written: list[Path] = []
        for client in clients:
            report = build_daily_report(session, client=client, report_date=parsed_date)
            html_doc = render_standalone_report_html(report)
            if out_path is not None and len(clients) == 1:
                target = out_path if out_path.is_absolute() else PROJECT_ROOT / out_path
            else:
                base_dir = out_path if out_path is not None else out_dir
                if not base_dir.is_absolute():
                    base_dir = PROJECT_ROOT / base_dir
                target = base_dir / f"report-{client.name}-{parsed_date.isoformat()}.html"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(html_doc, encoding="utf-8")
            written.append(target)

    engine.dispose()
    for p in written:
        print(f"Wrote daily report: {p}")


def cmd_pull_model(model_override: str | None = None) -> None:
    """Tell Ollama to download the configured model and re-queue cases waiting on it."""
    settings = get_settings()
    model_name = model_override or settings.llm.model
    parsed = urlparse(settings.llm.base_url)
    ollama_root = f"{parsed.scheme}://{parsed.netloc}"
    pull_url = f"{ollama_root}/api/pull"
    print(f"Pulling Ollama model '{model_name}' via {pull_url}...")

    last_status = ""
    with (
        httpx.Client(
            timeout=httpx.Timeout(connect=10.0, read=600.0, write=10.0, pool=5.0),
            trust_env=False,
        ) as c,
        c.stream("POST", pull_url, json={"name": model_name, "stream": True}) as resp,
    ):
        resp.raise_for_status()
        for line in resp.iter_lines():
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if err := data.get("error"):
                raise SystemExit(f"Ollama pull error: {err}")
            status = str(data.get("status") or "")
            if status and status != last_status:
                print(f"  [{model_name}] {status}")
                last_status = status
    print(f"Model '{model_name}' is ready.")

    # Re-queue cases that entered fallback only because the model had not finished pulling yet.
    try:
        engine = create_db_engine(settings.effective_database_url, echo=False)
        factory = create_session_factory(engine)
        requeued = 0
        with session_scope(factory) as session:
            untriaged_cases = session.scalars(
                select(Case).where(Case.triage_state == "untriaged")
            ).all()
            for case in untriaged_cases:
                latest_run = session.scalar(
                    select(AgentRun)
                    .where(AgentRun.case_id == case.id)
                    .order_by(AgentRun.id.desc())
                    .limit(1)
                )
                if (
                    latest_run is not None
                    and latest_run.error
                    and "not found, try pulling it first" in latest_run.error
                    and retry_case_triage(session, case.id)
                ):
                    requeued += 1
        engine.dispose()
        if requeued:
            print(f"Re-queued {requeued} case(s) waiting on initial model download.")
    except Exception as exc:
        # Don't fail model setup if the DB isn't initialized yet; just skip re-queuing.
        print(f"Note: skipped startup case re-queue ({exc}).")


def main() -> None:
    parser = argparse.ArgumentParser(prog="socctl", description="SOC Triage Console CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("migrate", help="Run Alembic database migrations to head")

    ingest_p = sub.add_parser("ingest", help="Ingest logs from directory and evaluate rules")
    ingest_p.add_argument("--path", type=Path, default=Path("sample"), help="Log directory path")

    sub.add_parser("rules-run", help="Evaluate detection rules against ingested events")

    triage_p = sub.add_parser("triage", help="Run triage agent on queued cases or a specific case")
    triage_p.add_argument("--case-id", type=int, default=None, help="Retry/triage a single case ID")
    triage_p.add_argument("--limit", type=int, default=None, help="Max queued cases to process")

    sub.add_parser("create-admin", help="Create initial admin user from ADMIN_USERNAME/PASSWORD")

    user_p = sub.add_parser("create-user", help="Create an analyst/admin user")
    user_p.add_argument("--username", required=True)
    user_p.add_argument("--password", required=True)
    user_p.add_argument("--role", default="analyst", choices=["analyst", "admin"])

    rep_p = sub.add_parser("report", help="Generate daily HTML client report(s)")
    rep_p.add_argument("--date", required=True, help="Report date in YYYY-MM-DD")
    rep_p.add_argument("--client", default=None, help="Optional client name")
    rep_p.add_argument("--out", type=Path, default=None, help="Output file or directory")

    pull_p = sub.add_parser("pull-model", help="Pull configured LLM model into Ollama")
    pull_p.add_argument("--model", default=None, help="Optional model name override")

    args = parser.parse_args()
    if args.command == "migrate":
        run_migrations()
        print("Database migrated to head.")
    elif args.command == "ingest":
        target = args.path if args.path.is_absolute() else PROJECT_ROOT / args.path
        cmd_ingest(target)
    elif args.command == "rules-run":
        cmd_rules_run()
    elif args.command == "triage":
        cmd_triage(case_id=args.case_id, limit=args.limit)
    elif args.command == "create-admin":
        cmd_create_admin()
    elif args.command == "create-user":
        cmd_create_user(args.username, args.password, args.role)
    elif args.command == "report":
        cmd_report(args.date, args.client, args.out)
    elif args.command == "pull-model":
        cmd_pull_model(args.model)


if __name__ == "__main__":
    main()
