"""``manar-soc-agent enroll`` and ``manar-soc-agent run``."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from .config import Settings
from .graph import run_incident
from .identity import EnrollmentError, enroll
from .report import render_report

_LOG_FIELDS = ("action", "decision", "approval_status", "outcome", "task_id", "status")


class _JsonFormatter(logging.Formatter):
    """JSON lines on stderr (the report is stdout): event names and ids, never prompt content."""

    def format(self, record: logging.LogRecord) -> str:
        out = {"level": record.levelname, "event": record.getMessage()}
        out |= {k: getattr(record, k) for k in _LOG_FIELDS if hasattr(record, k)}
        return json.dumps(out)


def _setup_logging() -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonFormatter())
    logger = logging.getLogger("manar_agents")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="manar-soc-agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="exchange a one-time token for an mTLS identity")
    p_enroll.add_argument("--token", required=True)
    p_enroll.add_argument("--tenant", required=True, help="tenant slug")
    p_enroll.add_argument("--agent", required=True, help="agent slug")

    p_run = sub.add_parser("run", help="investigate and contain one Defender incident")
    p_run.add_argument("--task", required=True, help="Manar task id")
    p_run.add_argument("--incident", required=True, help="Defender XDR incident id")
    p_run.add_argument("--out", type=Path, help="also write the markdown report here")
    p_run.add_argument("--json-out", type=Path, help="also write the run's facts as JSON here")

    args = parser.parse_args(argv)
    settings = Settings.from_env()
    _setup_logging()
    log = logging.getLogger("manar_agents")

    if args.command == "enroll":
        try:
            ident = enroll(
                settings.api_endpoint,
                args.token,
                args.tenant,
                args.agent,
                settings.identity_dir,
                allow_http_localhost=settings.allow_http_localhost,
                ca_fingerprint=settings.ca_fingerprint,
            )
        except EnrollmentError as exc:
            print(exc, file=sys.stderr)
            return 1
        print(f"enrolled agent://{args.tenant}/{args.agent}; identity in {ident.directory}")
        return 0

    try:
        facts = asyncio.run(run_incident(settings, args.task, args.incident))
    except EnrollmentError as exc:
        print(exc, file=sys.stderr)
        return 1
    log.info("run_finished", extra={"task_id": args.task, "status": facts["status"]})
    report = render_report(facts)
    if args.out:
        args.out.write_text(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(facts, indent=2, default=str) + "\n")
    print(report)
    return 0 if facts["status"] == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
