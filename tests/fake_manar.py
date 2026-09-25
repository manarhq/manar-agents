"""An in-process fake of manar-api's agent surface, served through httpx2.MockTransport.

The real ManarClient and the real ChatOpenAI run against it, so the wire handling (paths,
headers, status codes, MCP JSON-RPC, no retries) is what gets tested. It implements the
"Agent contract" section of manar-api docs/adr/ADR-0002-llm-proxy.md, not manar-api's code:
stateless MCP (no Mcp-Session-Id unless ``session_id`` is set), tools/call results with
``success``/``status``/``outcome``, JSON-RPC ``error.data = {status: DENIED}`` refusals,
approval polls that carry ``grantToken`` only when APPROVED and usable.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx2

TASK = "task-1"
BASE = "https://manar.test"
USER_ID = "11111111-2222-3333-4444-555555555555"
MACHINE_ID = "a" * 40

INCIDENT = {
    "id": "42",
    "displayName": "Suspicious sign-in followed by mailbox rule",
    "alerts": [
        {
            "id": "alert-1",
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.userEvidence",
                    "userAccount": {"azureAdUserId": USER_ID, "userPrincipalName": "a@x.test"},
                },
                {
                    "@odata.type": "#microsoft.graph.security.deviceEvidence",
                    "mdeDeviceId": MACHINE_ID,
                },
            ],
        }
    ],
}


def manifest_entry(
    action_id: str,
    *,
    mutating: bool = False,
    destructive: bool = False,
    tool_id: str = "microsoft-graph",
    selector: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "name": f"{tool_id}__{action_id}",
        "toolId": tool_id,
        "actionId": action_id,
        "description": f"fake {action_id}",
        "inputSchema": {"type": "object", "additionalProperties": False, "properties": {}},
        "mutating": mutating,
        "destructive": destructive,
        "resourceSelector": selector if selector is not None else ["*"],
    }


DEFAULT_MANIFEST = [
    manifest_entry("security.incident.get"),
    manifest_entry("entra.user.risk.get"),
    manifest_entry("entra.user.signins.list"),
    manifest_entry("defender.machine.get", tool_id="microsoft-defender"),
    manifest_entry("entra.user.disable", mutating=True, destructive=True),
]


def executed(data: Any = None, outcome: str = "SUCCESS") -> dict[str, Any]:
    """MCP structuredContent of an executed call (ADR-0002 section C)."""
    if outcome == "SUCCESS":
        body: dict[str, Any] = {"success": True, "data": data if data is not None else {}}
    elif outcome == "FAILURE":
        body = {"success": False, "errorMessage": "HTTP 404"}
    else:
        body = {"success": False, "errorMessage": "timeout", "outcomeUnknown": True}
    return {**body, "status": "EXECUTED", "outcome": outcome}


def denied(reason: str) -> dict[str, Any]:
    return {"status": "DENIED", "reason": reason}


def rpc_denied(reason: str) -> dict[str, Any]:
    """A task-gate refusal as a JSON-RPC error (what tools/list returns)."""
    return {
        "code": -32600,
        "message": f"MCP error -32600: DENY: {reason}",
        "data": {"status": "DENIED", "reason": reason},
    }


def approval(approval_id: str, status: str, **extra: Any) -> dict[str, Any]:
    """GET /agent/v1/approvals/{id}; pass grantToken=... only for a usable APPROVED."""
    body: dict[str, Any] = {
        "id": approval_id,
        "status": status,
        "taskId": TASK,
        "toolId": "microsoft-graph",
        "actionId": "entra.user.disable",
        "resource": USER_ID,
        "riskScore": 62,
        "requestedAt": "2026-09-25T16:04:10.000Z",
        "expiresAt": "2999-01-01T00:00:00.000Z",
        **extra,
    }
    if "grantToken" in extra:
        body.setdefault("grantExpiresAt", "2999-01-01T00:05:00.000Z")
    return body


def chat(
    content: str | None = None, calls: list[tuple[str, dict[str, Any]]] | None = None
) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [
            {
                "id": f"call-{i}",
                "type": "function",
                "function": {"name": n, "arguments": json.dumps(a)},
            }
            for i, (n, a) in enumerate(calls)
        ]
    return {
        "id": "cmpl",
        "object": "chat.completion",
        "created": 0,
        "model": "qwen3.5:9b",
        "choices": [
            {"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


@dataclass
class Reply:
    """A raw HTTP reply, for status codes other than 200."""

    status: int
    body: Any


@dataclass
class FakeManar:
    manifest: list[dict[str, Any]] = field(default_factory=lambda: list(DEFAULT_MANIFEST))
    # action id -> queue of structuredContent dicts / Reply / Exception / {"error": ...}
    # (a JSON-RPC error object); the last item repeats
    tools: dict[str, list[Any]] = field(default_factory=dict)
    session_id: str | None = None  # the real server is stateless and never sets one
    approvals: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    redeem: list[Any] = field(default_factory=list)
    llm: list[Any] = field(default_factory=list)
    requests: list[httpx2.Request] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.tools.setdefault("security.incident.get", [executed(INCIDENT)])

    # --- views for assertions ----------------------------------------------------------------
    def paths(self, suffix: str) -> list[httpx2.Request]:
        return [r for r in self.requests if r.url.path.endswith(suffix)]

    def tool_calls(self, action_id: str | None = None) -> list[dict[str, Any]]:
        out = []
        for r in self.paths("/mcp"):
            body = json.loads(r.content)
            if body.get("method") == "tools/call":
                name = body["params"]["name"]
                if action_id is None or name.endswith(f"__{action_id}"):
                    out.append(body["params"])
        return out

    def llm_bodies(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.paths("/agent/v1/llm/chat/completions")]

    # --- transport ---------------------------------------------------------------------------
    def client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(base_url=BASE, transport=httpx2.MockTransport(self.handle))

    @staticmethod
    def _pop(queue: list[Any]) -> Any:
        return queue.pop(0) if len(queue) > 1 else queue[0]

    @staticmethod
    def _respond(item: Any) -> httpx2.Response:
        if isinstance(item, Exception):
            raise item
        if isinstance(item, Reply):
            return httpx2.Response(item.status, json=item.body)
        return httpx2.Response(200, json=item)

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        path = request.url.path
        if path == f"/agent/v1/tasks/{TASK}/tool-manifest":
            return httpx2.Response(200, json={"taskId": TASK, "tools": self.manifest})
        if path == f"/agent/v1/tasks/{TASK}/mcp":
            return self._mcp(json.loads(request.content))
        if path.startswith("/agent/v1/approvals/"):
            return self._respond(self._pop(self.approvals[path.rsplit("/", 1)[1]]))
        if path == "/agent/v1/tools/invoke":
            return self._respond(self._pop(self.redeem))
        if path == "/agent/v1/llm/chat/completions":
            return self._respond(self._pop(self.llm))
        return httpx2.Response(404, json={"message": "not found"})

    def _mcp(self, msg: dict[str, Any]) -> httpx2.Response:
        headers = {"Mcp-Session-Id": self.session_id} if self.session_id else {}
        if msg["method"] == "initialize":
            return httpx2.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "manar-governed-mcp", "version": "1.0.0"},
                    },
                },
                headers=headers,
            )
        if msg["method"] == "notifications/initialized":
            return httpx2.Response(202)
        tool_id, action_id = msg["params"]["name"].split("__", 1)
        if not any(t["toolId"] == tool_id and t["actionId"] == action_id for t in self.manifest):
            item: Any = denied("tool_not_found")
        else:
            item = self._pop(self.tools.get(action_id, [executed({"ok": True})]))
        if isinstance(item, Exception | Reply):
            return self._respond(item)
        if "error" in item:
            return httpx2.Response(
                200, json={"jsonrpc": "2.0", "id": msg["id"], "error": item["error"]}
            )
        is_error = item.get("status") == "DENIED"
        return httpx2.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "content": [{"type": "text", "text": json.dumps(item)}],
                    "structuredContent": item,
                    "isError": is_error,
                },
            },
        )
