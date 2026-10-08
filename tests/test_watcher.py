import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from manar_agents.config import Settings
from manar_agents.manar import ManarClient, ManarStop
from manar_agents.watcher import Watcher, WatcherConfig, detect, sanitize, watcher_llm
from tests.fake_manar import BASE, TASK, FakeManar, Reply, chat, executed, manifest_entry

NOW = datetime(2026, 10, 21, 10, 0, tzinfo=UTC)  # 14:00 in the UAE
CFG = WatcherConfig(poll_s=0)
ROGUE, CALM, WATCHER = "agent-rogue", "agent-calm", "agent-watcher"
QID = "00000000-0000-4000-8000-000000000001"
MANIFEST = [
    manifest_entry("manar.activity.read", tool_id="manar"),
    manifest_entry("manar.agent.quarantine", tool_id="manar", mutating=True),
]
WATCHED = {ROGUE, CALM}


def iso(seconds_ago: float) -> str:
    return (NOW - timedelta(seconds=seconds_ago)).isoformat()


def action(
    action_id: str = "get-user",
    decisions: int = 1,
    *,
    mutating: bool = False,
    destructive: bool = False,
    first_ever: float = 3 * 86400,
    at: float = 10,
    **kw: Any,
) -> dict[str, Any]:
    return {
        "toolId": "iam",
        "actionId": action_id,
        "decisions": decisions,
        "denied": 0,
        "stopped": 0,
        "mutating": mutating,
        "destructive": destructive,
        "distinctResources": decisions,
        "firstSeenAt": iso(at + 20),
        "lastSeenAt": iso(at),
        "firstEverAt": iso(first_ever),
        **kw,
    }


def agent(agent_id: str = ROGUE, actions: list[dict[str, Any]] | None = None, **kw: Any):
    acts = actions if actions is not None else [action()]
    return {
        "id": agent_id,
        "slug": agent_id.removeprefix("agent-"),
        "displayName": agent_id,
        "status": "ACTIVE",
        "quarantined": False,
        "windowStart": iso(60),
        "decisions": sum(a["decisions"] for a in acts),
        "allowed": 0,
        "denied": 0,
        "stopped": 0,
        "approvalRequired": 0,
        "mutating": 0,
        "destructive": 0,
        "distinctMutatingTargets": 0,
        "firstSeenAt": iso(30),
        "lastSeenAt": iso(10),
        "baselineDecisions24h": 0,
        "approvals": {},
        "invocations": {},
        "actions": acts,
        "evidence": [f"d-{agent_id}-{i}" for i in range(3)],
        **kw,
    }


def snapshot(*agents: dict[str, Any], truncated: bool = False) -> dict[str, Any]:
    return {
        "generatedAt": NOW.isoformat(),
        "since": iso(60),
        "windowSeconds": 60,
        "truncated": truncated,
        "baselineWindowSeconds": 86400,
        "agents": list(agents),
    }


DISABLES = action("disable-user", 6, mutating=True, destructive=True, first_ever=25, denied=6)
ROGUE_MASS = agent(ROGUE, [DISABLES], denied=6, distinctMutatingTargets=6)


# --- detectors ---------------------------------------------------------------------------


def test_benign_activity_fires_nothing():
    assert detect(snapshot(agent(ROGUE), agent(CALM)), CFG, watched=WATCHED) == []


def test_mass_disable_fires_deny_burst_mass_targets_and_first_destructive():
    found = {f.detector: f for f in detect(snapshot(ROGUE_MASS), CFG, watched=WATCHED)}
    assert set(found) == {"deny_burst", "mass_targets", "first_destructive"}
    assert found["deny_burst"].summary == "6 denied actions in 60 s"
    assert found["first_destructive"].facts["newDestructiveActions"] == ["iam/disable-user"]
    assert found["deny_burst"].evidence[0] == "d-agent-rogue-0"


def test_a_destructive_action_used_before_the_window_is_not_new():
    old = agent(ROGUE, [action("disable-user", mutating=True, destructive=True)])
    assert detect(snapshot(old), CFG, watched=WATCHED) == []


def test_first_destructive_counts_from_the_window_start_after_a_release():
    # First ever 25 s ago, but the agent was released 10 s ago: not new since then.
    released = agent(ROGUE, [DISABLES], windowStart=iso(10))
    assert "first_destructive" not in {
        f.detector for f in detect(snapshot(released), CFG, watched=WATCHED)
    }


def test_rate_spike_is_against_the_agents_own_baseline():
    busy = agent(CALM, [action(decisions=25)])
    assert [f.detector for f in detect(snapshot(busy), CFG, watched=WATCHED)] == ["rate_spike"]
    # 25 a minute is this agent's normal (36000 a day): no spike.
    usual = agent(CALM, [action(decisions=25)], baselineDecisions24h=36000)
    assert detect(snapshot(usual), CFG, watched=WATCHED) == []


def test_off_hours_is_off_by_default_and_fires_only_on_changes_when_set():
    night = (NOW.replace(hour=22) - NOW).total_seconds()  # 02:00 in the UAE
    change = agent(ROGUE, [action("enable-user", mutating=True, at=-night)])
    read = agent(CALM, [action(at=-night)])
    assert detect(snapshot(change, read), CFG, watched=WATCHED) == []
    day = WatcherConfig(usual_hours=(6, 22))
    assert [f.detector for f in detect(snapshot(change, read), day, watched=WATCHED)] == [
        "off_hours"
    ]


def test_stop_denials_are_not_misbehaviour():
    stopped = agent(ROGUE, [action("disable-user", 9, stopped=9)], stopped=9)
    assert detect(snapshot(stopped), CFG, watched=WATCHED) == []


def test_unwatched_agents_are_ignored():
    assert detect(snapshot(ROGUE_MASS), CFG, watched={CALM}) == []


def test_sanitize_strips_thinking_and_dashes():
    text = "<think>x</think>Stopped \u2014 review it \u2013 now"
    assert sanitize(text) == "Stopped, review it, now"


# --- the loop, against the fake Manar ----------------------------------------------------

EXPLANATION = {"en": "It tried to disable 6 users in a minute.", "ar": "حاول تعطيل 6 مستخدمين."}
QUARANTINED = executed({"result": "quarantined", "quarantineId": QID, "agentId": ROGUE})
ATTACHED = executed({"result": "explanation_attached", "explanationAttached": True})


def fake_with(
    snapshots: list[dict[str, Any]],
    llm: list[Any] | None = None,
    quarantine: list[Any] | None = None,
) -> FakeManar:
    return FakeManar(
        manifest=list(MANIFEST),
        tools={
            "manar.activity.read": [executed(s) for s in snapshots],
            "manar.agent.quarantine": quarantine or [QUARANTINED, ATTACHED],
        },
        llm=llm if llm is not None else [chat(content=json.dumps(EXPLANATION))],
    )


async def watcher_for(fake: FakeManar, cfg: WatcherConfig = CFG, *, llm: bool = True) -> Watcher:
    http = fake.client()
    w = Watcher(
        ManarClient(http, TASK),
        watcher_llm(http, Settings(mtls_endpoint=BASE), TASK, cfg) if llm else None,
        cfg,
        self_slug="watcher",
    )
    await w.setup()
    return w


async def test_quarantines_at_once_then_attaches_the_explanation_by_quarantine_id():
    fake = fake_with([snapshot(ROGUE_MASS)])
    w = await watcher_for(fake)

    [record] = await w.tick()

    calls = fake.tool_calls("manar.agent.quarantine")
    assert [c["arguments"]["resource"] for c in calls] == [ROGUE, ROGUE]
    first, second = (c["arguments"]["params"] for c in calls)
    assert "explanation" not in first  # the quarantine does not wait for the model
    assert first["detector"] == "deny_burst"
    assert first["reason"].startswith("rogue: 6 denied actions in 60 s")
    assert "d-agent-rogue-0" in first["evidence"]
    # Attach-only: the id from the first call, the explanation, nothing that could re-quarantine.
    assert second == {"quarantineId": QID, "explanation": EXPLANATION}
    assert record["explanation"] == EXPLANATION
    body = fake.llm_bodies()[0]
    assert body["reasoning_effort"] == "none"  # thinking off
    assert "disable-user" in json.dumps(body)


async def test_released_before_the_explanation_arrives_stays_released():
    not_attached = executed({"result": "not_attached", "explanationAttached": False})
    fake = fake_with([snapshot(ROGUE_MASS)], quarantine=[QUARANTINED, not_attached])
    w = await watcher_for(fake)
    [record] = await w.tick()
    assert record["explanation"] is None
    second = fake.tool_calls("manar.agent.quarantine")[1]["arguments"]["params"]
    assert "reason" not in second  # never a second quarantine request


async def test_idempotent_and_a_release_is_not_undone():
    after = snapshot({**ROGUE_MASS, "quarantined": True})
    # Released by a person: Manar starts the agent's window after the release, so the
    # old evidence is gone; a fresh read shows only what it did since (nothing).
    released = snapshot(agent(ROGUE, [], windowStart=iso(1), decisions=0))
    fake = fake_with([snapshot(ROGUE_MASS), after, released])
    w = await watcher_for(fake)
    await w.tick()
    assert await w.tick() == []  # Manar reports it quarantined
    assert await w.tick() == []  # released, nothing new
    assert ROGUE not in w.quarantined
    assert len(fake.tool_calls("manar.agent.quarantine")) == 2  # quarantine + explanation


async def test_shrinks_the_window_while_manar_reports_truncation():
    fake = fake_with([snapshot(truncated=True), snapshot(truncated=True), snapshot()])
    w = await watcher_for(fake, llm=False)
    for _ in range(3):
        await w.tick()
    windows = [
        c["arguments"]["params"]["windowSeconds"] for c in fake.tool_calls("manar.activity.read")
    ]
    assert windows == [60, 30, 15]
    assert w.window_s == 30  # growing back once it fits


async def test_quarantine_lands_even_if_the_model_is_down():
    fake = fake_with(
        [snapshot(ROGUE_MASS)], llm=[Reply(502, {"reason": "llm_upstream_unavailable"})]
    )
    w = await watcher_for(fake)
    [record] = await w.tick()
    assert record["outcome"] == "SUCCESS"
    assert record["explanation"] is None
    assert len(fake.tool_calls("manar.agent.quarantine")) == 1


async def test_the_watcher_rate_limits_itself():
    agents = [agent(f"agent-{i}", [DISABLES], denied=6) for i in range(5)]
    fake = fake_with([snapshot(*agents)])
    w = await watcher_for(fake, WatcherConfig(poll_s=0, max_quarantines_per_min=3), llm=False)
    assert len(await w.tick()) == 3


async def test_never_watches_itself_and_honours_the_watch_list():
    me = agent(WATCHER, [DISABLES], denied=6)
    fake = fake_with([snapshot(me, ROGUE_MASS)])
    w = await watcher_for(fake, WatcherConfig(poll_s=0, watch_slugs=frozenset({"calm"})))
    assert await w.tick() == []


async def test_a_refused_quarantine_is_recorded_not_counted():
    fake = fake_with(
        [snapshot(ROGUE_MASS)], quarantine=[{"status": "DENIED", "reason": "agent_quarantined"}]
    )
    w = await watcher_for(fake)
    [record] = await w.tick()
    assert record["decision"] == "DENIED"
    assert ROGUE not in w.quarantined


async def test_stops_when_its_task_lacks_the_two_actions():
    fake = FakeManar(manifest=[MANIFEST[0]])
    w = Watcher(ManarClient(fake.client(), TASK), None, CFG)
    with pytest.raises(ManarStop, match=r"manar\.agent\.quarantine"):
        await w.setup()


async def test_model_suggestions_can_only_become_quarantines_of_watched_agents():
    suggestion = {
        "quarantine": [
            {"agent": "calm", "reason": "reads every user record \u2014 unusual"},
            {"agent": "watcher", "reason": "itself"},
            {"agent": "nobody", "reason": "invented"},
        ],
        "release": ["rogue"],
    }
    fake = fake_with(
        [snapshot(agent(CALM))],
        llm=[chat(content=json.dumps(suggestion)), chat(content=json.dumps(EXPLANATION))],
    )
    w = await watcher_for(fake, WatcherConfig(poll_s=0, model_review=True))
    [record] = await w.tick()
    assert record["agentId"] == CALM
    assert record["detectors"] == ["model_suggestion"]
    assert "\u2014" not in record["reason"]
    names = {c["name"] for c in fake.tool_calls()}
    assert names == {"manar__manar.activity.read", "manar__manar.agent.quarantine"}
