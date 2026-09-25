"""Final incident report (markdown). Every action appears with Manar's decision and outcome."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from .actions import ActionRecord


def _cell(value: object) -> str:
    text = "—" if value is None or value == "" else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _outcome(a: ActionRecord) -> str:
    if a.outcome == "UNKNOWN":
        return "UNKNOWN — needs reconciliation"
    return a.outcome or "not executed"


def render_report(
    *,
    task_id: str,
    incident_id: str,
    status: str,
    summary: str | None,
    actions: list[ActionRecord],
) -> str:
    lines = [
        f"# Incident report — Defender incident {incident_id}",
        "",
        f"- Task: `{task_id}`",
        f"- Generated: {datetime.now(UTC).isoformat(timespec='seconds')}",
        f"- Run status: **{status}**",
        f"- Actions requested: {len(actions)}",
        "",
        "## Summary (model-written, not verified by Manar)",
        "",
        summary.strip() if summary and summary.strip() else "_No summary was produced._",
        "",
        "## Actions",
        "",
        "| # | Action | Resource | Mutating | Manar decision | Approval id | Approval | Outcome"
        " | Notes |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for i, a in enumerate(actions, 1):
        notes = "; ".join(
            n
            for n in (
                a.reason if a.decision in ("DENY", "APPROVAL_REQUIRED") else None,
                "content withheld by Manar" if a.withheld else None,
                a.note,
            )
            if n
        )
        lines.append(
            "| "
            + " | ".join(
                _cell(v)
                for v in (
                    i,
                    f"`{a.action_id}`",
                    a.resource,
                    "yes" if a.mutating else "no",
                    a.decision,
                    a.approval_id,
                    a.approval_status,
                    _outcome(a),
                    notes,
                )
            )
            + " |"
        )
    reconcile = [a for a in actions if a.outcome == "UNKNOWN"]
    if reconcile:
        lines += ["", "## Needs reconciliation", ""]
        lines += [
            f"- `{a.action_id}` on `{a.resource}` params `{json.dumps(a.params, sort_keys=True)}`"
            " — outcome unknown; the agent did not retry. Check the target system."
            for a in reconcile
        ]
    return "\n".join(lines) + "\n"
