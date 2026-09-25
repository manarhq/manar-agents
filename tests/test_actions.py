import json

import httpx2
import pytest

from manar_agents.actions import execute_action, is_withheld
from manar_agents.manar import ManarClient, ManarStop, ManifestTool
from tests.fake_manar import (
    TASK,
    FakeManar,
    Reply,
    denied,
    executed,
    manifest_entry,
    rpc_denied,
)
from tests.fake_manar import approval as fake_approval

DISABLE = ManifestTool.model_validate(
    manifest_entry("entra.user.disable", mutating=True, destructive=True)
)
READ = ManifestTool.model_validate(manifest_entry("entra.user.risk.get"))
PENDING = {"status": "PENDING", "approvalId": "ap-1", "reason": "privileged_user", "riskScore": 80}


def approval(status: str, **extra: str) -> dict[str, object]:
    return fake_approval("ap-1", status, **extra)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.t

    async def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s


async def run(fake: FakeManar, tool: ManifestTool = DISABLE, deadline: float = 1000.0):
    clock = Clock()
    record = await execute_action(
        ManarClient(fake.client(), TASK),
        tool,
        "user-1",
        {"why": "x"},
        deadline=deadline,
        poll_initial_s=2,
        poll_max_s=5,
        sleep=clock.sleep,
        clock=clock,
    )
    return record, clock


async def test_approved_is_redeemed_once_with_the_same_request():
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]},
        approvals={
            "ap-1": [
                approval("PENDING"),
                approval("PENDING"),
                approval("APPROVED", grantToken="g-1"),
            ]
        },
        redeem=[{"success": True, "data": {"accountEnabled": False}}],
    )
    record, clock = await run(fake)

    assert (record.decision, record.approval_id, record.approval_status, record.outcome) == (
        "APPROVAL_REQUIRED",
        "ap-1",
        "APPROVED",
        "SUCCESS",
    )
    assert clock.sleeps == [2, 3]  # backoff
    [redeem] = fake.paths("/agent/v1/tools/invoke")
    assert json.loads(redeem.content) == {
        "taskId": TASK,
        "toolId": "microsoft-graph",
        "actionId": "entra.user.disable",
        "resource": "user-1",
        "params": {"why": "x"},
        "grantToken": "g-1",
    }


@pytest.mark.parametrize("status", ["DENIED", "EXPIRED"])
async def test_denied_or_expired_is_recorded_and_never_redeemed(status):
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]}, approvals={"ap-1": [approval(status)]}
    )
    record, _ = await run(fake)
    assert record.approval_status == status
    assert record.outcome is None
    assert fake.paths("/agent/v1/tools/invoke") == []


async def test_past_expiry_counts_as_expired_even_if_still_pending():
    stale = approval("PENDING", expiresAt="2000-01-01T00:00:00.000Z")
    fake = FakeManar(tools={"entra.user.disable": [PENDING]}, approvals={"ap-1": [stale]})
    record, _ = await run(fake)
    assert record.approval_status == "EXPIRED"
    assert fake.paths("/agent/v1/tools/invoke") == []


async def test_wait_stops_at_deadline_without_executing():
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]}, approvals={"ap-1": [approval("PENDING")]}
    )
    record, clock = await run(fake, deadline=20)
    assert record.approval_status == "TIMED_OUT"
    assert clock.t <= 20
    assert fake.paths("/agent/v1/tools/invoke") == []


async def test_approved_without_usable_grant_is_not_executed():
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]}, approvals={"ap-1": [approval("APPROVED")]}
    )
    record, _ = await run(fake)
    assert record.outcome is None and "no longer usable" in (record.note or "")
    assert fake.paths("/agent/v1/tools/invoke") == []


async def test_unknown_outcome_is_reported_and_not_retried():
    fake = FakeManar(tools={"entra.user.disable": [executed(outcome="UNKNOWN")]})
    record, _ = await run(fake)
    assert record.outcome == "UNKNOWN" and "reconciliation" in (record.note or "")
    assert len(fake.tool_calls()) == 1


async def test_transport_failure_on_mutating_call_is_unknown_not_retried():
    fake = FakeManar(tools={"entra.user.disable": [httpx2.ReadTimeout("slow")]})
    record, _ = await run(fake)
    assert record.outcome == "UNKNOWN"
    assert len(fake.tool_calls()) == 1


async def test_transport_failure_on_redemption_is_unknown_and_redeemed_once():
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]},
        approvals={"ap-1": [approval("APPROVED", grantToken="g-1")]},
        redeem=[httpx2.ReadTimeout("slow")],
    )
    record, _ = await run(fake)
    assert record.outcome == "UNKNOWN"
    assert len(fake.paths("/agent/v1/tools/invoke")) == 1


async def test_redeem_unknown_from_broker_shape():
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]},
        approvals={"ap-1": [approval("APPROVED", grantToken="g-1")]},
        redeem=[{"success": False, "outcomeUnknown": True, "errorMessage": "timeout"}],
    )
    record, _ = await run(fake)
    assert record.outcome == "UNKNOWN"


async def test_deny_is_a_decision_not_an_error():
    fake = FakeManar(tools={"entra.user.disable": [denied("forbidden_action")]})
    record, _ = await run(fake)
    assert (record.decision, record.reason, record.outcome) == ("DENY", "forbidden_action", None)


async def test_jsonrpc_task_gate_refusal_is_a_deny_not_unknown():
    fake = FakeManar(tools={"entra.user.disable": [{"error": rpc_denied("not_assigned_agent")}]})
    record, _ = await run(fake)
    assert (record.decision, record.reason, record.outcome) == (
        "DENY",
        "not_assigned_agent",
        None,
    )


async def test_other_jsonrpc_error_on_mutating_call_is_unknown():
    fake = FakeManar(tools={"entra.user.disable": [{"error": {"code": -32603, "message": "x"}}]})
    record, _ = await run(fake)
    assert record.outcome == "UNKNOWN"


async def test_dependency_unavailable_as_mcp_deny_stops_the_run():
    fake = FakeManar(tools={"entra.user.disable": [denied("enforcement_dependency_unavailable")]})
    with pytest.raises(ManarStop, match="enforcement_dependency_unavailable"):
        await run(fake)


async def test_failure_carries_the_error_message():
    fake = FakeManar(tools={"entra.user.disable": [executed(outcome="FAILURE")]})
    record, _ = await run(fake)
    assert record.outcome == "FAILURE" and record.note == "tool failed: HTTP 404"


@pytest.mark.parametrize("reason", ["grant_already_consumed", "grant_expired", "grant_mismatch"])
async def test_rejected_grant_is_recorded_and_not_retried(reason):
    fake = FakeManar(
        tools={"entra.user.disable": [PENDING]},
        approvals={"ap-1": [approval("APPROVED", grantToken="g-1")]},
        redeem=[Reply(403, {"decision": "DENY", "reason": reason})],
    )
    record, _ = await run(fake)
    assert record.outcome is None and reason in (record.note or "")
    assert len(fake.paths("/agent/v1/tools/invoke")) == 1


async def test_503_from_manar_stops_the_run():
    reply = Reply(
        503,
        {
            "statusCode": 503,
            "error": "Service Unavailable",
            "reason": "enforcement_dependency_unavailable",
            "dependency": "tenant-db",
        },
    )
    fake = FakeManar(tools={"entra.user.disable": [reply]})
    with pytest.raises(
        ManarStop, match=r"enforcement_dependency_unavailable \(dependency: tenant-db"
    ):
        await run(fake)


async def test_withheld_content_is_flagged():
    fake = FakeManar(tools={"entra.user.risk.get": [executed({"withheld": True})]})
    record, _ = await run(fake, tool=READ)
    assert record.withheld and record.outcome == "SUCCESS"
    assert is_withheld({"data": {"redacted": True, "reason": "sensitive_data_detected"}})
    assert not is_withheld({"data": {"riskLevel": "high"}})
