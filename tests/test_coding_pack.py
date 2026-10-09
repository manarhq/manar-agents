"""The coding agents pack: manifest shape, generated policy and task, and agreement with
manar-api's ``gitlabPolicyContent`` (fixture generated from it on 2026-10-09)."""

import json
from pathlib import Path

import pytest

from manar_agents import coding_pack

FIXTURES = Path(__file__).parent / "fixtures"
P, TOOL = "manar/demo-repo", "gitlab-demo"


def effect(rules: list[dict[str, object]], action: str, resource: str) -> str:
    """manar-api's matching: first match wins; "*" any; a trailing "*" is a prefix."""
    for r in rules:
        pattern = str(r["resourcePattern"])
        res_ok = (
            pattern == "*"
            or (pattern.endswith("*") and resource.startswith(pattern[:-1]))
            or pattern == resource
        )
        if r["actionId"] in ("*", action) and res_ok:
            return str(r["effect"])
    return "ALLOW"


CASES = [
    ("gitlab.repo.file.get", P, "ALLOW"),
    ("gitlab.repo.tree.list", P, "ALLOW"),
    ("gitlab.mr.get", f"{P}!1", "ALLOW"),
    ("gitlab.branch.create", f"{P}:fix/typo", "ALLOW"),
    ("gitlab.commit.create", f"{P}:fix/typo", "ALLOW"),
    ("gitlab.mr.create", P, "ALLOW"),
    ("gitlab.mr.comment", f"{P}!1", "ALLOW"),
    ("gitlab.commit.create", f"{P}:main", "DENY"),
    ("gitlab.branch.delete", f"{P}:main", "DENY"),
    ("gitlab.branch.create", f"{P}:main", "DENY"),
    ("gitlab.mr.merge", f"{P}!1", "APPROVAL_REQUIRED"),
    ("gitlab.branch.delete", f"{P}:fix/typo", "APPROVAL_REQUIRED"),
    ("gitlab.branch.protection.change", f"{P}:main", "APPROVAL_REQUIRED"),
    ("gitlab.project.variable.set", P, "APPROVAL_REQUIRED"),
    ("gitlab.branch.create", "manar/manar-api:x", "DENY"),
    ("gitlab.repo.file.get", "manar/demo-repo-other", "DENY"),
    ("gitlab.commit.create", P, "DENY"),
    ("gitlab.mr.merge", f"{P}:main", "DENY"),
]


def test_manifest_loads_with_both_languages() -> None:
    pack = coding_pack.load()
    assert pack.id == "coding-agents" and pack.kind == "external"
    assert len(pack.actions) == 13
    for text in [pack.name, pack.description, *pack.samples]:
        assert text.en.strip() and text.ar.strip()
        for s in (text.en, text.ar):
            assert chr(0x2013) not in s and chr(0x2014) not in s


@pytest.mark.parametrize(("action", "resource", "expected"), CASES)
def test_policy_effects(action: str, resource: str, expected: str) -> None:
    rules = coding_pack.policy_content(coding_pack.load(), P, TOOL)["rules"]
    assert effect(rules, action, resource) == expected


@pytest.mark.parametrize(("action", "resource", "expected"), CASES)
def test_policy_agrees_with_manar_api(action: str, resource: str, expected: str) -> None:
    api_rules = json.loads((FIXTURES / "gitlab-policy-demo-repo.json").read_text())["rules"]
    assert effect(api_rules, action, resource) == expected


def test_high_risk_actions_carry_the_risk_floor() -> None:
    rules = coding_pack.policy_content(coding_pack.load(), P, TOOL)["rules"]
    floors = {r["actionId"]: r.get("riskFloor") for r in rules if r["effect"] != "DENY"}
    assert floors["gitlab.branch.protection.change"] == 85
    assert floors["gitlab.project.variable.set"] == 85


def key(xs: list[dict[str, str]]) -> list[str]:
    return sorted(json.dumps(x, sort_keys=True) for x in xs)


def test_task_matches_manar_api_grants_and_fits_one_task() -> None:
    pack = coding_pack.load()
    task = coding_pack.task_body(pack, TOOL, "t")
    api = json.loads((FIXTURES / "gitlab-task-grants-demo-repo.json").read_text())
    assert key(task["allowedToolActions"]) == key(api["allowedToolActions"])
    assert task["allowedResourceSelectors"] == api["allowedResourceSelectors"]
    actions, selectors = len(task["allowedToolActions"]), 1
    assert 1 + actions + selectors + 3 * actions * selectors <= 100  # OpenFGA tuples per task
    assert task["maxExecutions"] == pack.budget and task["riskCeiling"] == 50


def test_rejects_bad_project_or_tool() -> None:
    pack = coding_pack.load()
    for project in ["demo-repo", "../x/y", "a/b:main", "a/b!1"]:
        with pytest.raises(ValueError):
            coding_pack.policy_content(pack, project, TOOL)
    with pytest.raises(ValueError):
        coding_pack.policy_content(pack, P, "bad tool")


def test_plan_prints_no_secret_and_fills_the_instructions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert coding_pack.main(["plan", "--project", P, "--tool", TOOL]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "{project}" not in out["instructions"] and P in out["instructions"]
    assert f"{TOOL}__" in out["instructions"]
    assert "token" not in json.dumps(out["policy"]).lower()
