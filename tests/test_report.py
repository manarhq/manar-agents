"""The report is built from recorded Manar responses only; the model adds rationales."""

import json

from manar_agents.actions import ActionRecord
from manar_agents.report import render_report, run_facts

T0, T1 = "2026-09-25T16:33:10+00:00", "2026-09-25T16:34:28+00:00"


def rec(action_id: str, **kw: object) -> ActionRecord:
    base: dict[str, object] = {
        "tool_id": "microsoft-graph",
        "resource": "r-1",
        "params": {},
        "mutating": False,
        "requested_at": T0,
        "finished_at": T1,
    }
    return ActionRecord(action_id=action_id, **(base | kw))  # type: ignore[arg-type]


READ = rec("security.incident.get", decision="ALLOW", outcome="SUCCESS", data={"secret": "x"})
APPROVED = rec(
    "defender.machine.isolate",
    tool_id="microsoft-defender",
    resource="m-1",
    mutating=True,
    decision="APPROVAL_REQUIRED",
    reason="policy_requires_approval",
    approval_id="ap-1",
    approval_status="APPROVED",
    outcome="SUCCESS",
    rationale="Device ran lsass-dump.exe.",
)
DENIED = rec(
    "entra.user.disable",
    resource="u-1",
    mutating=True,
    decision="APPROVAL_REQUIRED",
    reason="policy_requires_approval",
    approval_id="ap-2",
    approval_status="DENIED",
    note="approval denied; not executed",
    rationale="Risky sign-in from 203.0.113.77.",
)
UNKNOWN = rec(
    "entra.user.sessions.revoke",
    resource="u-1",
    mutating=True,
    decision="ALLOW",
    outcome="UNKNOWN",
    params={"a": 1},
    note="needs reconciliation: Manar could not confirm the outcome; not retried",
    rationale="Revoke tokens | stolen.",
)
WITHHELD = rec(
    "entra.user.signins.list",
    decision="ALLOW",
    outcome="SUCCESS",
    withheld=True,
    data={"redacted": True, "findingTypes": ["TYPE_EMAIL"]},
)


def report(*actions: ActionRecord, stop: str | None = None) -> tuple[dict[str, object], str]:
    facts = run_facts(task_id="task-1", incident_id="4201", stop_reason=stop, actions=list(actions))
    return facts, render_report(facts)


def row(text: str, n: int) -> list[str]:
    line = next(li for li in text.splitlines() if li.startswith(f"| {n} |"))
    return [c.strip() for c in line.strip("|").split(" | ")]


def test_approved_and_succeeded():
    facts, text = report(READ, APPROVED)
    assert row(text, 2) == [
        "2",
        "`defender.machine.isolate`",
        "m-1",
        "yes",
        "APPROVAL_REQUIRED",
        "policy_requires_approval",
        "ap-1",
        "APPROVED",
        "SUCCESS",
        T0,
        T1,
        "—",
    ]
    assert "- Run status: **completed**" in text and "Stop reason" not in text
    assert "- Totals: 2 requested (1 reads, 1 mutating)" in text
    assert (
        "## Model rationale (generated, not verified)\n\n- #2 `defender.machine.isolate`:" in text
    )
    assert "## Needs reconciliation" not in text and "## Withheld" not in text
    # no free text from the model beyond rationales, and no tool payloads
    assert "Summary" not in text and "secret" not in text and "secret" not in json.dumps(facts)


def test_denied_is_not_executed():
    _, text = report(DENIED)
    cells = row(text, 1)
    assert cells[4:9] == [
        "APPROVAL_REQUIRED",
        "policy_requires_approval",
        "ap-2",
        "DENIED",
        "not executed",
    ]
    assert cells[-1] == "approval denied; not executed"
    assert "outcomes: not executed 1" in text


def test_unknown_goes_to_needs_reconciliation():
    facts, text = report(UNKNOWN)
    assert row(text, 1)[8] == "UNKNOWN"
    assert (
        "## Needs reconciliation\n\n- #1 `entra.user.sessions.revoke` on `u-1` params"
        ' `{"a": 1}`: outcome UNKNOWN' in text
    )
    assert "Revoke tokens \\| stolen." in text  # model text cannot break the markdown
    assert facts["totals"] == {
        "requested": 1,
        "reads": 0,
        "mutating": 1,
        "decision": {"ALLOW": 1},
        "outcome": {"UNKNOWN": 1},
        "withheld": 0,
    }


def test_withheld_is_noted_with_the_dlp_finding():
    _, text = report(READ, WITHHELD)
    assert row(text, 2)[-1] == "redacted by Manar DLP (TYPE_EMAIL)"
    assert (
        "## Withheld or redacted\n\n- #2 `entra.user.signins.list`: redacted by Manar DLP" in text
    )
    assert "withheld: 1" in text
    assert "Model rationale" not in text  # reads are the graph's, never proposed by the model


def test_stopped_run_names_the_reason_and_keeps_what_was_recorded():
    facts, text = report(READ, stop="stopped by Manar: DENY: llm_budget_exhausted")
    assert facts["status"] == "stopped"
    assert "- Run status: **stopped**" in text
    assert "- Stop reason: stopped by Manar: DENY: llm_budget_exhausted" in text
    assert row(text, 1)[1] == "`security.incident.get`"


def test_json_matches_the_markdown():
    facts, _ = report(READ, APPROVED, DENIED, UNKNOWN, WITHHELD)
    again = json.loads(json.dumps(facts, default=str))
    assert render_report(again) == render_report(facts)
    assert [a["outcome"] for a in again["actions"]] == [
        "SUCCESS",
        "SUCCESS",
        "not executed",
        "UNKNOWN",
        "SUCCESS",
    ]
