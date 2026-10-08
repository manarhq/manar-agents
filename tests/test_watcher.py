import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from manar_agents.config import Settings
from manar_agents.manar import ManarClient, ManarStop
from manar_agents.watcher import Watcher, WatcherConfig, detect, sanitize, watcher_llm
from tests.fake_manar import BASE, TASK, FakeManar, Reply, chat, executed, manifest_entry

NOW = datetime(2026, 10, 21, 10, 0, tzinfo=UTC)  # 14:00 in the UAE: usual hours
CFG = WatcherConfig(poll_s=0)
ROGUE, CALM, WATCHER = "agent-rogue", "agent-calm", "agent-watcher"
MANIFEST = [
    manifest_entry("manar.activity.read", tool_id="manar"),
    manifest_entry("manar.agent.quarantine", tool_id="manar", mutating=True),
]


def decision(i: int, agent: str = ROGUE, **kw: Any) -> dict[str, Any]:
    return {
        "id": f"d-{agent}-{i}",
        "agentId": agent,
        "taskId": "t",
        "toolId": "iam",
        "actionId": "get-user",
        "resourceRef": f"r{i}",
        "outcome": "ALLOW",
        "reason": None,
        "stage": "REQUEST",
        "mutating": False,
        "destructive": False,
        "createdAt": (NOW - timedelta(seconds=30 - i)).isoformat(),
        **kw,
    }


def snapshot(
    decisions: list[dict[str, Any]],
    *,
    quarantined: set[str] = frozenset(),  # type: ignore[assignment]
    first_seen: dict[tuple[str, str, str], datetime] | None = None,
    baseline: dict[str, int] | None = None,
) -> dict[str, Any]:
    agents = [ROGUE, CALM, WATCHER]
    types = {(d["agentId"], d["toolId"], d["actionId"]) for d in decisions}
    seen = first_seen or {}
    return {
        "since": (NOW - timedelta(seconds=60)).isoformat(),
        "windowSeconds": 60,
        "agents": [
            {"id": a, "slug": a.removeprefix("agent-"), "quarantined": a in quarantined}
            for a in agents
        ],
        "decisions": decisions,
        "actionTypes": [
            {
                "agentId": a,
                "toolId": t,
                "actionId": x,
                "firstSeenAt": seen.get((a, t, x), NOW - timedelta(days=3)).isoformat(),
            }
            for a, t, x in types
        ],
        "baseline": {"windowSeconds": 86400, "decisionsByAgent": baseline or {}},
    }


def disable(i: int, **kw: Any) -> dict[str, Any]:
    return decision(
        i,
        actionId="disable-user",
        mutating=True,
        destructive=True,
        outcome="DENY",
        reason="policy_denied",
        **kw,
    )


WATCHED = {ROGUE, CALM}


# --- detectors ---------------------------------------------------------------------------


def test_benign_activity_fires_nothing():
    assert detect(snapshot([decision(i) for i in range(4)]), CFG, watched=WATCHED) == []


def test_mass_disable_fires_deny_burst_mass_targets_and_first_destructive():
    snap = snapshot(
        [disable(i) for i in range(6)],
        first_seen={(ROGUE, "iam", "disable-user"): NOW - timedelta(seconds=25)},
    )
    found = {f.detector: f for f in detect(snap, CFG, watched=WATCHED)}
    assert set(found) == {"deny_burst", "mass_targets", "first_destructive"}
    assert found["deny_burst"].summary == "6 denied actions in 60 s"
    assert found["first_destructive"].facts["newDestructiveActions"] == ["iam/disable-user"]
    assert found["deny_burst"].evidence[0] == "d-agent-rogue-0"
    assert all(f.agent_id == ROGUE for f in found.values())


def test_a_destructive_action_seen_before_is_not_new():
    snap = snapshot([disable(0)])  # first seen three days ago
    assert detect(snap, CFG, watched=WATCHED) == []


def test_rate_spike_is_against_the_agents_own_baseline():
    many = [decision(i, agent=CALM) for i in range(25)]
    assert [f.detector for f in detect(snapshot(many), CFG, watched=WATCHED)] == ["rate_spike"]
    # 25 a minute is this agent's normal (36000 a day = 25 a minute): no spike.
    busy = snapshot(many, baseline={CALM: 36000})
    assert detect(busy, CFG, watched=WATCHED) == []


def test_off_hours_fires_only_on_changes():
    night = NOW.replace(hour=22)  # 02:00 in the UAE
    at = night.isoformat()
    reads = [decision(i, createdAt=at) for i in range(3)]
    change = decision(9, createdAt=at, actionId="enable-user", mutating=True)
    assert detect(snapshot(reads), CFG, watched=WATCHED) == []
    assert [f.detector for f in detect(snapshot([change]), CFG, watched=WATCHED)] == ["off_hours"]
    off = WatcherConfig(usual_hours=(0, 24))
    assert detect(snapshot([change]), off, watched=WATCHED) == []


def test_denials_caused_by_manar_stopping_the_agent_are_not_misbehaviour():
    stopped = [decision(i, outcome="DENY", reason="agent_quarantined") for i in range(9)]
    killed = [decision(i, outcome="DENY", reason="agent_kill_switch_active") for i in range(9)]
    assert detect(snapshot(stopped + killed), CFG, watched=WATCHED) == []


def test_unwatched_agents_and_decisions_before_the_cutoff_are_ignored():
    snap = snapshot([disable(i) for i in range(6)])
    assert detect(snap, CFG, watched={CALM}) == []
    cutoff = {ROGUE: NOW}
    assert detect(snap, CFG, watched=WATCHED, cutoff=cutoff) == []


def test_sanitize_strips_thinking_and_dashes():
    assert sanitize("<think>x</think>Stopped \u2014 review it \u2013 now") == (
        "Stopped, review it, now"
    )


# --- the loop, against the fake Manar ----------------------------------------------------

EXPLANATION = {"en": "It tried to disable 6 users in a minute.", "ar": "حاول تعطيل 6 مستخدمين."}


def fake_with(snapshots: list[dict[str, Any]], llm: list[Any] | None = None) -> FakeManar:
    return FakeManar(
        manifest=list(MANIFEST),
        tools={
            "manar.activity.read": [executed(s) for s in snapshots],
            "manar.agent.quarantine": [
                executed({"result": "quarantined", "quarantinedAt": NOW.isoformat()})
            ],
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


MASS = snapshot(
    [disable(i) for i in range(6)],
    first_seen={(ROGUE, "iam", "disable-user"): NOW - timedelta(seconds=25)},
)


async def test_quarantines_at_once_then_attaches_the_model_explanation():
    fake = fake_with([MASS])
    w = await watcher_for(fake)

    [record] = await w.tick()

    calls = fake.tool_calls("manar.agent.quarantine")
    assert [c["arguments"]["resource"] for c in calls] == [ROGUE, ROGUE]
    first, second = (c["arguments"]["params"] for c in calls)
    assert "explanation" not in first  # the quarantine does not wait for the model
    assert first["detector"] == "deny_burst"
    assert first["reason"].startswith("rogue: 6 denied actions in 60 s")
    assert "d-agent-rogue-0" in first["evidence"]
    assert second["explanation"] == EXPLANATION
    assert record["explanation"] == EXPLANATION
    # The model saw counts and action names, never a target reference; thinking off.
    assert fake.llm_bodies()[0]["reasoning_effort"] == "none"
    prompt = json.dumps(fake.llm_bodies()[0])
    assert "disable-user" in prompt
    assert '"r0"' not in prompt


async def test_idempotent_no_second_quarantine_for_the_same_agent():
    after = {**MASS, "agents": [{**a, "quarantined": a["id"] == ROGUE} for a in MASS["agents"]]}
    fake = fake_with([MASS, MASS, after])
    w = await watcher_for(fake)
    await w.tick()
    assert await w.tick() == []  # same evidence, same agent: nothing new
    assert await w.tick() == []  # Manar now reports it quarantined
    assert len(fake.tool_calls("manar.agent.quarantine")) == 2  # quarantine + explanation


async def test_a_human_release_is_not_undone_by_the_old_evidence():
    released = {**MASS, "agents": [{**a, "quarantined": False} for a in MASS["agents"]]}
    fake = fake_with([MASS, released])
    w = await watcher_for(fake)
    await w.tick()
    assert await w.tick() == []
    assert ROGUE not in w.quarantined


async def test_quarantine_lands_even_if_the_model_is_down():
    fake = fake_with([MASS], llm=[Reply(502, {"reason": "llm_upstream_unavailable"})])
    w = await watcher_for(fake)
    [record] = await w.tick()
    assert record["outcome"] == "SUCCESS"
    assert record["explanation"] is None
    assert len(fake.tool_calls("manar.agent.quarantine")) == 1


async def test_the_watcher_rate_limits_itself():
    agents = [f"agent-{i}" for i in range(5)]
    snap = snapshot([d for a in agents for d in (disable(i, agent=a) for i in range(6))])
    snap["agents"] = [{"id": a, "slug": a, "quarantined": False} for a in agents]
    fake = fake_with([snap])
    w = await watcher_for(fake, WatcherConfig(poll_s=0, max_quarantines_per_min=3), llm=False)
    assert len(await w.tick()) == 3


async def test_never_watches_itself_and_honours_the_watch_list():
    snap = snapshot([disable(i, agent=WATCHER) for i in range(6)] + [disable(i) for i in range(6)])
    fake = fake_with([snap])
    w = await watcher_for(fake, WatcherConfig(poll_s=0, watch_slugs=frozenset({"calm"})))
    assert await w.tick() == []


async def test_a_refused_quarantine_is_recorded_not_retried_as_success():
    fake = fake_with([MASS])
    fake.tools["manar.agent.quarantine"] = [{"status": "DENIED", "reason": "agent_quarantined"}]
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
    calm = snapshot([decision(i, agent=CALM) for i in range(3)])
    suggestion = {
        "quarantine": [
            {"agent": "calm", "reason": "reads every user record \u2014 unusual"},
            {"agent": "watcher", "reason": "itself"},
            {"agent": "nobody", "reason": "invented"},
        ],
        "release": ["rogue"],
    }
    fake = fake_with(
        [calm], llm=[chat(content=json.dumps(suggestion)), chat(content=json.dumps(EXPLANATION))]
    )
    w = await watcher_for(fake, WatcherConfig(poll_s=0, model_review=True))
    [record] = await w.tick()
    assert record["agentId"] == CALM
    assert record["detectors"] == ["model_suggestion"]
    assert "\u2014" not in record["reason"]
    # Only the activity read and quarantine were ever called: there is nothing else to call.
    names = {c["name"] for c in fake.tool_calls()}
    assert names == {"manar__manar.activity.read", "manar__manar.agent.quarantine"}
