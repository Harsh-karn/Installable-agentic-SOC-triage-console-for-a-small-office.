"""Command-line interface (`socctl`) for migrations, log ingestion, and rule evaluation."""

from __future__ import annotations

import argparse
from pathlib import Path

from alembic import command
from alembic.config import Config

from triage import PROJECT_ROOT
from triage.config import get_settings
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.rules.engine import evaluate_rules


def run_migrations() -> None:
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", get_settings().effective_database_url)
    command.upgrade(cfg, "head")


def cmd_ingest(path: Path) -> None:
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    rules_dir = Path(settings.ingest.rules_dir)
    if not rules_dir.is_absolute():
        rules_dir = PROJECT_ROOT / rules_dir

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
    settings = get_settings()
    engine = create_db_engine(settings.effective_database_url, echo=settings.database.echo)
    factory = create_session_factory(engine)
    rules_dir = Path(settings.ingest.rules_dir)
    if not rules_dir.is_absolute():
        rules_dir = PROJECT_ROOT / rules_dir

    with session_scope(factory) as session:
        rule_summary = evaluate_rules(session, rules_dir)

    engine.dispose()
    print(
        f"Evaluated {rule_summary.rules_loaded} rules: "
        f"{rule_summary.alerts_created} new alerts, {rule_summary.cases_created} new cases."
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="socctl", description="SOC Triage Console CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("migrate", help="Run Alembic database migrations to head")

    ingest_p = sub.add_parser("ingest", help="Ingest logs from directory and evaluate rules")
    ingest_p.add_argument("--path", type=Path, default=Path("sample"), help="Log directory path")

    sub.add_parser("rules-run", help="Evaluate detection rules against ingested events")

    args = parser.parse_args()
    if args.command == "migrate":
        run_migrations()
        print("Database migrated to head.")
    elif args.command == "ingest":
        target = args.path if args.path.is_absolute() else PROJECT_ROOT / args.path
        cmd_ingest(target)
    elif args.command == "rules-run":
        cmd_rules_run()


if __name__ == "__main__":
    main()
