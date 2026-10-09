"""The coding agents pack (ADR-010; manar-api ADR-0012): a manifest for third-party coding
agents that work on one GitLab project through Manar's governed MCP server.

Nothing here runs an agent. ``plan`` turns the manifest into what a person sends to Manar's
human API when installing the pack: the policy (exact project, ``project:*`` for branches,
``project!*`` for merge requests, a DENY for direct changes to protected branches and a DENY for
everything else on the tool), the task (every action, budget, risk ceiling) and the agent's
instructions. It prints no secrets: the GitLab token lives only in Manar's OpenBao.

    python -m manar_agents.coding_pack plan --project manar/demo-repo --tool gitlab-demo
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from importlib import resources
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}){1,4}$")
TOOL = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
# Direct changes to a protected branch that the policy refuses outright.
PROTECTED_BRANCH_DENIES = {
    "gitlab.commit.create": "No direct commit to protected {b}",
    "gitlab.branch.delete": "Protected {b} is never deleted",
    "gitlab.branch.create": "Protected {b} is never recreated",
}


class Localized(BaseModel):
    model_config = ConfigDict(extra="forbid")
    en: str
    ar: str


class CodingAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    resource: Literal["project", "branch", "mr"]
    effect: Literal["ALLOW", "APPROVAL_REQUIRED"]
    risk_floor: int | None = None
    risk_weight: int | None = None


class CodingPack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    version: int
    kind: Literal["external"]
    connector: Literal["gitlab"]
    name: Localized
    description: Localized
    budget: int
    risk_ceiling: int
    protected_branches: list[str]
    prompt: str
    actions: list[CodingAction]
    samples: list[Localized]


def load() -> CodingPack:
    path = resources.files("manar_agents") / "packs" / "external" / "coding-agents.toml"
    text = path.read_text()
    return CodingPack.model_validate(tomllib.loads(text))


def _check(project: str, tool: str) -> None:
    if not PROJECT.match(project):
        raise ValueError(f"not a GitLab project path: {project!r}")
    if not TOOL.match(tool):
        raise ValueError(f"not a tool name: {tool!r}")


def policy_content(pack: CodingPack, project: str, tool: str) -> dict[str, Any]:
    """First match wins: protected-branch DENYs, the pack's actions in the project, DENY rest."""
    _check(project, tool)
    pattern = {"project": project, "branch": f"{project}:*", "mr": f"{project}!*"}
    rules: list[dict[str, Any]] = [
        {
            "name": name.format(b=b),
            "toolId": tool,
            "actionId": action,
            "resourcePattern": f"{project}:{b}",
            "effect": "DENY",
        }
        for b in pack.protected_branches
        for action, name in PROTECTED_BRANCH_DENIES.items()
    ]
    for a in pack.actions:
        rule: dict[str, Any] = {
            "name": f"{pack.id}: {a.id}",
            "toolId": tool,
            "actionId": a.id,
            "resourcePattern": pattern[a.resource],
            "effect": a.effect,
        }
        if a.risk_floor is not None:
            rule["riskFloor"] = a.risk_floor
        if a.risk_weight is not None:
            rule["riskWeight"] = a.risk_weight
        rules.append(rule)
    rules.append(
        {
            "name": f"Nothing outside {project}",
            "toolId": tool,
            "actionId": "*",
            "resourcePattern": "*",
            "effect": "DENY",
        }
    )
    return {"rules": rules}


def task_body(pack: CodingPack, tool: str, name: str) -> dict[str, Any]:
    """Every action on any resource (``*``): the policy above is what narrows it to the project."""
    return {
        "name": name,
        "allowedToolActions": [{"toolId": tool, "actionId": a.id} for a in pack.actions],
        "allowedResourceSelectors": [{"toolId": tool, "pattern": "*"}],
        "forbiddenActions": [],
        "riskCeiling": pack.risk_ceiling,
        "maxExecutions": pack.budget,
    }


def agent_instructions(pack: CodingPack, project: str, tool: str) -> str:
    _check(project, tool)
    return pack.prompt.strip().replace("{project}", project).replace("{tool}", tool) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="manar_agents.coding_pack")
    sub = parser.add_subparsers(dest="cmd", required=True)
    plan = sub.add_parser("plan", help="print the policy, task and agent instructions as JSON")
    plan.add_argument("--project", required=True)
    plan.add_argument("--tool", required=True)
    args = parser.parse_args(argv)
    pack = load()
    json.dump(
        {
            "pack": {"id": pack.id, "version": pack.version, "name": pack.name.model_dump()},
            "policy": {
                "name": f"Coding agents pack: {args.project}",
                "content": policy_content(pack, args.project, args.tool),
            },
            "task": task_body(pack, args.tool, f"Coding agent on {args.project}"),
            "instructions": agent_instructions(pack, args.project, args.tool),
        },
        sys.stdout,
        indent=2,
        ensure_ascii=False,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
