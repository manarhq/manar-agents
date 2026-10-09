"""Incident report: a facts table built from Manar's responses, plus the model's rationales.

``run_facts`` is the machine-readable record of a run (``--json-out``); ``render_report`` turns
exactly that record into markdown, so the two never disagree. Nothing in the facts comes from
the model except each proposal's ``rationale``, which is shown under its own labelled heading.
Tool payloads (``ActionRecord.data``) are never included.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from .actions import ActionRecord, withheld_why

RECORD_FIELDS = (
    "action_id",
    "tool_id",
    "resource",
    "params",
    "mutating",
    "decision",
    "reason",
    "approval_id",
    "approval_status",
    "outcome",
    "withheld",
    "note",
    "requested_at",
    "finished_at",
    "rationale",
)


def run_facts(
    *, task_id: str, incident_id: str, stop_reason: str | None, actions: list[ActionRecord]
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for i, a in enumerate(actions, 1):
        row: dict[str, Any] = {"n": i} | {k: getattr(a, k) for k in RECORD_FIELDS}
        row["outcome"] = a.outcome or "not executed"
        row["withheld_why"] = withheld_why(a.data) if a.withheld else None
        rows.append(row)
    return {
        "incident_id": incident_id,
        "task_id": task_id,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "status": "stopped" if stop_reason else "completed",
        "stop_reason": stop_reason,
        "actions": rows,
        "totals": {
            "requested": len(rows),
            "reads": sum(not r["mutating"] for r in rows),
            "mutating": sum(r["mutating"] for r in rows),
            "decision": dict(Counter(r["decision"] or "none" for r in rows)),
            "outcome": dict(Counter(r["outcome"] for r in rows)),
            "withheld": sum(r["withheld"] for r in rows),
        },
    }


def _cell(value: object) -> str:
    text = "-" if value is None or value == "" else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "-"


def render_report(facts: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = facts["actions"]
    totals = facts["totals"]
    title = facts.get("title")
    lines = [
        f"# Run report: {title}"
        if title
        else f"# Incident report: Defender incident {facts['incident_id']}",
        "",
        *([] if title else [f"- Incident: `{facts['incident_id']}`"]),
        f"- Task: `{facts['task_id']}`",
        f"- Generated: {facts['generated_at']}",
        f"- Run status: **{facts['status']}**",
    ]
    if facts["stop_reason"]:
        lines.append(f"- Stop reason: {facts['stop_reason']}")
    lines += [
        f"- Totals: {totals['requested']} requested ({totals['reads']} reads,"
        f" {totals['mutating']} mutating); decisions: {_counts(totals['decision'])};"
        f" outcomes: {_counts(totals['outcome'])}; withheld: {totals['withheld']}",
        "",
        "## Actions (as recorded from Manar's responses)",
        "",
        "| # | Action | Resource | Mutating | Manar decision | Reason | Approval id | Approval"
        " | Outcome | Requested | Finished | Notes |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        notes = "; ".join(n for n in (r["withheld_why"], r["note"]) if n)
        cells = (
            r["n"],
            f"`{r['action_id']}`",
            r["resource"],
            "yes" if r["mutating"] else "no",
            r["decision"],
            r["reason"],
            r["approval_id"],
            r["approval_status"],
            r["outcome"],
            r["requested_at"],
            r["finished_at"],
            notes,
        )
        lines.append("| " + " | ".join(_cell(v) for v in cells) + " |")

    withheld = [r for r in rows if r["withheld"]]
    if withheld:
        lines += ["", "## Withheld or redacted", ""]
        lines += [f"- #{r['n']} `{r['action_id']}`: {r['withheld_why']}" for r in withheld]

    reconcile = [r for r in rows if r["outcome"] == "UNKNOWN"]
    if reconcile:
        lines += ["", "## Needs reconciliation", ""]
        lines += [
            f"- #{r['n']} `{r['action_id']}` on `{r['resource']}` params"
            f" `{json.dumps(r['params'], sort_keys=True, default=str)}`: outcome UNKNOWN; the"
            " agent did not retry. Check the target system."
            for r in reconcile
        ]

    proposed = [r for r in rows if r["rationale"]]
    if proposed:
        lines += ["", "## Model rationale (generated, not verified)", ""]
        lines += [f"- #{r['n']} `{r['action_id']}`: {_cell(r['rationale'])}" for r in proposed]
    return "\n".join(lines) + "\n"
