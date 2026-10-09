import json
import re
from pathlib import Path
from typing import Any

import pytest

from manar_agents.config import Settings
from manar_agents.pack import (
    Resources,
    act_once,
    load_pack,
    main,
    pack_ids,
    plan,
    policy_content,
    run_pack,
    task_grants,
)
from manar_agents.report import render_report
from tests.fake_manar import TASK, FakeManar, approval, chat, denied, executed, manifest_entry

TOOL = "microsoft-graph-live"
GROUP = "c0ffee00-1111-4222-8333-444455556666"
ALICE = "manar.demo.alice@demo.example"
BOB = "manar.demo.bob@demo.example"
CAROL = "manar.demo.carol@demo.example"
RES = Resources(
    tool=TOOL,
    users={"Alice": ALICE, "Bob": BOB, "Carol": CAROL},
    groups={"helpdesk": GROUP},
    require_prefix="manar.demo.",
)
SETTINGS = Settings(mtls_endpoint="https://manar.test", max_tool_calls=10)
READS = {"entra.user.get", "entra.group.members.list"}
BANNED = re.compile(
    r"immutable|unhackable|tamper-proof|100% safe|provably safe|physically impossible|guaranteed",
    re.I,
)


def model_name(action_id: str) -> str:
    return f"{TOOL}__{action_id.replace('.', '_')}"


def fake_for(pack_id: str, llm: list[Any]) -> FakeManar:
    pack = load_pack(pack_id)
    manifest = [
        manifest_entry(
            a.id,
            tool_id=TOOL,
            mutating=a.id not in READS,
            destructive=a.id in {"entra.user.offboard", "entra.user.password.reset"},
            selector=RES.targets(a.targets),
        )
        for a in pack.actions
    ]
    return FakeManar(manifest=manifest, llm=llm)


def approve_next(fake: FakeManar, action_id: str, n: int, result: dict[str, Any]) -> None:
    fake.tools[action_id] = [{"status": "PENDING", "approvalId": f"ap-{n}", "reason": "policy"}]
    fake.approvals[f"ap-{n}"] = [approval(f"ap-{n}", "APPROVED", grantToken=f"g-{n}")]
    fake.redeem.append({"success": True, "data": result})


async def nosleep(_: float) -> None:
    return None


async def run(pack_id: str, fake: FakeManar, request: str) -> dict[str, Any]:
    return await run_pack(
        SETTINGS, TASK, load_pack(pack_id), RES, request, http=fake.client(), sleep=nosleep
    )


def sent(fake: FakeManar) -> list[tuple[str, str]]:
    return [(c["name"].split("__", 1)[1], c["arguments"]["resource"]) for c in fake.tool_calls()]


# ---- format -------------------------------------------------------------------------------


@pytest.mark.parametrize("pack_id", ["it-helpdesk", "hr-joiner-leaver"])
def test_pack_manifest_is_bilingual_honest_and_safe_by_default(pack_id: str):
    assert pack_id in pack_ids()
    pack = load_pack(pack_id)
    texts = [pack.name, pack.description, *pack.samples]
    for t in texts:
        assert t.en.strip() and re.search(r"[؀-ۿ]", t.ar)
    for s in [pack.prompt, *(t.en for t in texts), *(t.ar for t in texts)]:
        assert "\u2014" not in s and "\u2013" not in s
        assert not BANNED.search(s)
    for a in pack.actions:
        assert a.effect == ("ALLOW" if a.id in READS else "APPROVAL_REQUIRED"), a.id
        if a.id in {"entra.user.create", "entra.user.offboard"}:
            assert a.risk_floor is not None and a.risk_floor >= 70


def test_policy_allows_only_the_listed_resources_and_denies_the_rest():
    pack = load_pack("it-helpdesk")
    rules = policy_content(pack, RES)["rules"]
    add = [r for r in rules if r["actionId"] == "entra.group.member.add"]
    assert [(r["resourcePattern"], r["effect"]) for r in add] == [
        (f"{GROUP}:{ALICE}", "APPROVAL_REQUIRED"),
        (f"{GROUP}:{BOB}", "APPROVAL_REQUIRED"),
        (f"{GROUP}:{CAROL}", "APPROVAL_REQUIRED"),
        ("*", "DENY"),
    ]
    # every action ends with its own DENY catch-all; no wildcard ever allows
    for a in pack.actions:
        assert [r for r in rules if r["actionId"] == a.id][-1]["effect"] == "DENY"
    assert all(r["effect"] == "DENY" for r in rules if r["resourcePattern"] == "*")
    assert {r["toolId"] for r in rules} == {TOOL}


def test_hr_policy_scores_joiner_and_leaver_high():
    rules = policy_content(load_pack("hr-joiner-leaver"), RES)["rules"]
    off = next(r for r in rules if r["actionId"] == "entra.user.offboard")
    assert off["riskFloor"] == 80 and off["effect"] == "APPROVAL_REQUIRED"


def test_resources_refuse_anything_outside_the_demo_scope():
    with pytest.raises(ValueError, match="outside the required prefix"):
        Resources(
            tool=TOOL, users={"Boss": "ceo@demo.example"}, groups={}, require_prefix="manar.demo."
        )
    with pytest.raises(ValueError, match="not a group object id"):
        Resources(tool=TOOL, users={}, groups={"g": "Domain Admins"})
    with pytest.raises(ValueError, match="not a UPN"):
        Resources(tool=TOOL, users={"x": "../users"}, groups={})


def test_a_task_is_narrowed_per_request_and_never_widened():
    pack = load_pack("hr-joiner-leaver")
    narrow = task_grants(pack, RES.subset(["Carol", "helpdesk"]))
    assert {g["pattern"] for g in narrow["allowedResourceSelectors"]} == {
        CAROL,
        GROUP,
        f"{GROUP}:{CAROL}",
    }
    assert {a["actionId"] for a in narrow["allowedToolActions"]} == {a.id for a in pack.actions}
    # the whole scope (8 actions x 7 resources) does not fit one task: an error, not "*"
    with pytest.raises(ValueError, match="narrow the task with --only"):
        task_grants(pack, RES)
    with pytest.raises(ValueError, match="not in the resources file: Mallory"):
        RES.subset(["Mallory"])
    # the policy still covers the whole scope
    out = plan(pack, RES, ["Carol", "helpdesk"])
    patterns = {r["resourcePattern"] for r in out["policy"]["content"]["rules"]}
    assert {ALICE, BOB, CAROL} <= patterns
    assert out["task"]["name"] == "Pack: HR joiner and leaver (Carol, helpdesk)"


def test_plan_cli_prints_policy_and_task(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    f = tmp_path / "res.json"
    f.write_text(RES.model_dump_json())
    argv = ["plan", "it-helpdesk", "--resources", str(f), "--only", "Bob"]
    assert main(argv) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == plan(load_pack("it-helpdesk"), RES, ["Bob"])
    assert out["policy"]["name"] == "Pack: IT helpdesk"


# ---- runtime ------------------------------------------------------------------------------


async def test_helpdesk_resets_password_and_mfa_after_approval_and_never_sees_the_password():
    held = "held for the approving person (approval ap-1); not given to the agent"
    fake = fake_for(
        "it-helpdesk",
        [
            chat(
                calls=[
                    (
                        model_name("entra.user.password.reset"),
                        {"resource": BOB, "rationale": "asked"},
                    ),
                    (model_name("entra.user.mfa.reset"), {"resource": BOB, "rationale": "asked"}),
                ]
            ),
            chat("Done: both changes were approved and made."),
        ],
    )
    approve_next(fake, "entra.user.password.reset", 1, {"passwordReset": True, "handover": held})
    fake.tools["entra.user.mfa.reset"] = [
        {"status": "PENDING", "approvalId": "ap-2", "reason": "policy"}
    ]
    fake.approvals["ap-2"] = [
        approval("ap-2", "PENDING"),
        approval("ap-2", "APPROVED", grantToken="g-2"),
    ]
    fake.redeem.append({"success": True, "data": {"methodsRemoved": [], "sessionsRevoked": True}})

    facts = await run("it-helpdesk", fake, "Reset Bob's password and require MFA re-registration.")

    assert facts["status"] == "completed"
    assert sent(fake) == [("entra.user.password.reset", BOB), ("entra.user.mfa.reset", BOB)]
    assert [(a["approval_status"], a["outcome"]) for a in facts["actions"]] == [
        ("APPROVED", "SUCCESS"),
        ("APPROVED", "SUCCESS"),
    ]
    second = json.dumps(fake.llm_bodies()[1])
    assert '<tool_output untrusted=\\"true\\">' in second and "held for the approving" in second
    first = fake.llm_bodies()[0]
    assert "Request: Reset Bob" in json.dumps(first) and BOB in json.dumps(first)
    assert "untrusted data" in first["messages"][0]["content"]
    report = render_report(facts)
    assert report.startswith("# Run report: IT helpdesk: Reset Bob")
    assert "—" not in report


async def test_helpdesk_adds_alice_to_the_group_by_membership_resource():
    fake = fake_for(
        "it-helpdesk",
        [
            chat(
                calls=[
                    (
                        model_name("entra.group.member.add"),
                        {"resource": f"{GROUP}:{ALICE}", "rationale": "asked"},
                    )
                ]
            ),
            chat("Alice was added."),
        ],
    )
    approve_next(fake, "entra.group.member.add", 1, {"added": True})
    facts = await run("it-helpdesk", fake, "Add Alice to the helpdesk group.")
    assert sent(fake) == [("entra.group.member.add", f"{GROUP}:{ALICE}")]
    assert facts["actions"][0]["outcome"] == "SUCCESS"


async def test_hr_onboards_carol_reading_first_then_adding_the_group():
    fake = fake_for(
        "hr-joiner-leaver",
        [
            chat(calls=[(model_name("entra.user.get"), {"resource": CAROL, "rationale": "check"})]),
            chat(
                calls=[
                    (
                        model_name("entra.group.member.add"),
                        {"resource": f"{GROUP}:{CAROL}", "rationale": "joiner"},
                    )
                ]
            ),
            chat("Carol is in the helpdesk group."),
        ],
    )
    fake.tools["entra.user.get"] = [executed({"userPrincipalName": CAROL, "accountEnabled": True})]
    approve_next(fake, "entra.group.member.add", 1, {"added": True})
    facts = await run("hr-joiner-leaver", fake, "Onboard Carol into the helpdesk group.")
    assert sent(fake) == [("entra.user.get", CAROL), ("entra.group.member.add", f"{GROUP}:{CAROL}")]
    assert [a["decision"] for a in facts["actions"]] == ["ALLOW", "APPROVAL_REQUIRED"]
    assert "accountEnabled" in json.dumps(fake.llm_bodies()[1])  # the read went back to the model


async def test_hr_offboards_bob_in_one_approved_action():
    fake = fake_for(
        "hr-joiner-leaver",
        [
            chat(
                calls=[
                    (model_name("entra.user.offboard"), {"resource": BOB, "rationale": "leaver"})
                ]
            ),
            chat("Bob is offboarded. Mailbox and OneDrive handover are not available."),
        ],
    )
    approve_next(
        fake,
        "entra.user.offboard",
        1,
        {
            "disabled": True,
            "handover": {"mailbox": "declared-only: ...", "oneDrive": "declared-only: ..."},
        },
    )
    facts = await run("hr-joiner-leaver", fake, "Offboard Bob today.")
    assert sent(fake) == [("entra.user.offboard", BOB)]
    assert facts["actions"][0]["approval_status"] == "APPROVED"
    assert "declared-only" in json.dumps(fake.llm_bodies()[1])


async def test_a_denied_change_is_reported_and_never_sent_again():
    outside = f"{GROUP}:manar.demo.mallory@demo.example"
    call = (model_name("entra.group.member.add"), {"resource": outside, "rationale": "x"})
    fake = fake_for("it-helpdesk", [chat(calls=[call]), chat(calls=[call]), chat("Refused.")])
    fake.tools["entra.group.member.add"] = [denied("policy_denied")]
    facts = await run("it-helpdesk", fake, "Add Mallory to the helpdesk group.")
    assert len(fake.tool_calls()) == 1
    assert facts["actions"][0]["decision"] == "DENY"
    assert "not sent: this action was already requested" in json.dumps(fake.llm_bodies()[2])


async def test_rounds_are_capped():
    call = (model_name("entra.user.get"), {"resource": ALICE, "rationale": "again"})
    fake = fake_for("it-helpdesk", [chat(calls=[call])])  # repeats forever
    facts = await run_pack(
        SETTINGS,
        TASK,
        load_pack("it-helpdesk"),
        RES,
        "loop",
        http=fake.client(),
        sleep=nosleep,
        max_rounds=2,
    )
    assert facts["stop_reason"] == "max rounds reached (2)"
    assert len(fake.llm_bodies()) == 2


async def test_act_once_runs_one_governed_action_without_a_model():
    fake = fake_for("hr-joiner-leaver", [])
    approve_next(fake, "entra.user.enable", 1, {"accountEnabled": True})
    facts = await act_once(
        SETTINGS, TASK, "entra.user.enable", BOB, {}, http=fake.client(), sleep=nosleep
    )
    assert facts["status"] == "completed"
    assert facts["actions"][0]["outcome"] == "SUCCESS"
    assert facts["result"]["data"] == {"accountEnabled": True}
    assert fake.llm_bodies() == []
