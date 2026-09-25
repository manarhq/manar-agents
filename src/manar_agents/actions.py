"""One governed action: request it, wait for a human if Manar says so, redeem the grant once.

Invariants:
- Manar decides. The agent never executes anything itself.
- A request whose outcome we cannot know (transport failure on a mutating call, or Manar says
  ``UNKNOWN``) is recorded as UNKNOWN and never retried: it needs reconciliation by a human.
- A grant is redeemed at most once.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from .manar import Approval, ManarClient, ManarError, ManifestTool, ToolResult

Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], float]

# Manar's workflow flips an unanswered approval to EXPIRED; allow it this long to do so.
EXPIRY_GRACE = timedelta(seconds=60)


@dataclass
class ActionRecord:
    action_id: str
    tool_id: str
    resource: str
    params: Any
    mutating: bool
    decision: str | None = None  # ALLOW | APPROVAL_REQUIRED | DENY | None (no decision seen)
    reason: str | None = None
    approval_id: str | None = None
    approval_status: str | None = None  # APPROVED | DENIED | EXPIRED | TIMED_OUT
    outcome: str | None = None  # SUCCESS | FAILURE | UNKNOWN | None (not executed)
    withheld: bool = False
    note: str | None = None
    data: dict[str, Any] = field(default_factory=dict)  # tool payload; never in the report
    requested_at: str | None = None  # UTC ISO 8601, set by the graph
    finished_at: str | None = None
    rationale: str | None = None  # the model's own words at proposal time; not verified


def is_withheld(data: dict[str, Any]) -> bool:
    """Manar withholds content with ``{withheld: true}``; its DLP redaction uses ``redacted``."""
    inner = data.get("data")
    candidates = [data, inner] if isinstance(inner, dict) else [data]
    return any(c.get("withheld") is True or c.get("redacted") is True for c in candidates)


def withheld_why(data: dict[str, Any]) -> str:
    """Operator-facing reason for withheld content, e.g. ``redacted by Manar DLP (TYPE_EMAIL)``."""
    inner = data.get("data")
    body = inner if isinstance(inner, dict) else data
    if body.get("redacted") is True:
        types = body.get("findingTypes")
        kinds = ", ".join(map(str, types)) if isinstance(types, list) and types else "unspecified"
        return f"redacted by Manar DLP ({kinds})"
    return "withheld by Manar"


def _expired(approval: Approval) -> bool:
    if not approval.expires_at:
        return False
    try:
        expires = datetime.fromisoformat(approval.expires_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    return datetime.now(UTC) > expires + EXPIRY_GRACE


async def wait_for_approval(
    client: ManarClient,
    approval_id: str,
    *,
    deadline: float,
    initial_s: float,
    max_s: float,
    sleep: Sleep = asyncio.sleep,
    clock: Clock = time.monotonic,
) -> Approval | None:
    """Poll with exponential backoff until decided or expired. None = our deadline hit first."""
    delay = initial_s
    while True:
        try:
            approval = await client.get_approval(approval_id)
        except ManarError:
            approval = None  # a GET is safe to repeat; keep polling within the deadline
        if approval is not None:
            if approval.status != "PENDING":
                return approval
            if _expired(approval):
                return approval.model_copy(update={"status": "EXPIRED"})
        if clock() + delay > deadline:
            return None
        await sleep(delay)
        delay = min(delay * 1.5, max_s)


def _apply_executed(record: ActionRecord, result: ToolResult) -> None:
    record.outcome = result.outcome
    record.data = result.data
    record.withheld = is_withheld(result.data)
    if result.outcome == "UNKNOWN":
        record.note = "needs reconciliation: Manar could not confirm the outcome; not retried"
    elif result.outcome == "FAILURE" and isinstance(result.data.get("errorMessage"), str):
        record.note = f"tool failed: {result.data['errorMessage']}"


async def execute_action(
    client: ManarClient,
    tool: ManifestTool,
    resource: str,
    params: Any,
    *,
    deadline: float,
    poll_initial_s: float,
    poll_max_s: float,
    sleep: Sleep = asyncio.sleep,
    clock: Clock = time.monotonic,
) -> ActionRecord:
    """Raises ManarStop (propagated untouched) when Manar says the run must end."""
    record = ActionRecord(
        action_id=tool.action_id,
        tool_id=tool.tool_id,
        resource=resource,
        params=params,
        mutating=tool.mutating or tool.destructive,
    )
    unsure = "UNKNOWN" if record.mutating else "FAILURE"

    try:
        result = await client.call_tool(tool, resource, params)
    except ManarError as exc:
        record.outcome = unsure
        record.note = f"request failed ({exc}); not retried" + (
            ", needs reconciliation" if unsure == "UNKNOWN" else ""
        )
        return record

    if result.status == "DENIED":
        record.decision, record.reason = "DENY", result.reason
        return record
    if result.status == "EXECUTED":
        record.decision = "ALLOW"
        _apply_executed(record, result)
        return record

    record.decision, record.reason = "APPROVAL_REQUIRED", result.reason
    record.approval_id = result.approval_id
    assert result.approval_id is not None  # parse_tool_result guarantees it
    approval = await wait_for_approval(
        client,
        result.approval_id,
        deadline=deadline,
        initial_s=poll_initial_s,
        max_s=poll_max_s,
        sleep=sleep,
        clock=clock,
    )
    if approval is None:
        record.approval_status = "TIMED_OUT"
        record.note = "stopped waiting for approval (run deadline); not executed"
        return record
    record.approval_status = approval.status
    if approval.status != "APPROVED":
        record.note = f"approval {approval.status.lower()}; not executed"
        return record
    if not approval.grant_token:
        record.note = "approved, but the grant is no longer usable (consumed or expired)"
        return record

    try:
        redeemed = await client.redeem(tool, resource, params, approval.grant_token)
    except ManarError as exc:
        record.outcome = unsure
        record.note = f"grant redemption failed ({exc}); not retried" + (
            ", needs reconciliation" if unsure == "UNKNOWN" else ""
        )
        return record
    if redeemed.status == "EXECUTED":
        _apply_executed(record, redeemed)
    elif redeemed.status == "DENIED":
        record.note = f"grant rejected at redemption: {redeemed.reason}; not executed"
    else:
        record.note = "unexpected PENDING on redemption; not executed"
    return record
