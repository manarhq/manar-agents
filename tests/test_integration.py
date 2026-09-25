"""Against a real manar-api stack. Skipped unless MANAR_INTEGRATION=1.

Needs: an enrolled identity in MANAR_IDENTITY_DIR, MANAR_MTLS_ENDPOINT reachable, and
MANAR_TEST_TASK_ID / MANAR_TEST_INCIDENT_ID for a task whose grant set includes
security.incident.get. Approvals on this run must be answered by a human in the console.
"""

import os

import pytest

from manar_agents.config import Settings
from manar_agents.graph import mtls_client, run_incident
from manar_agents.manar import ManarClient
from manar_agents.report import render_report

pytestmark = pytest.mark.skipif(
    os.environ.get("MANAR_INTEGRATION") != "1", reason="set MANAR_INTEGRATION=1 to run"
)


async def test_manifest_over_mtls():
    settings = Settings.from_env()
    async with mtls_client(settings) as http:
        tools = await ManarClient(http, os.environ["MANAR_TEST_TASK_ID"]).tool_manifest()
    assert any(t.action_id == "security.incident.get" for t in tools)


async def test_incident_run_end_to_end():
    facts = await run_incident(
        Settings.from_env(), os.environ["MANAR_TEST_TASK_ID"], os.environ["MANAR_TEST_INCIDENT_ID"]
    )
    report = render_report(facts)
    print(report)
    assert "security.incident.get" in report
    assert facts["status"] == "completed", facts["stop_reason"]
