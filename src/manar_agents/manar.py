"""Client for manar-api's agent surface (``/agent/v1/*`` on the mTLS listener).

Every request the agent makes after enrollment goes through this class; it is the only place
that knows manar-api's wire shapes, so a contract change is a one-file change.

Tool calls use the governed MCP server (``POST /agent/v1/tasks/{taskId}/mcp``) with a minimal
JSON-RPC client written here instead of the ``mcp`` SDK: we need the raw ``structuredContent``
(PENDING carries the approval id), the HTTP status of the POST (503 must stop the run), and no
hidden retries. Grant redemption uses ``POST /agent/v1/tools/invoke``, which is where manar-api
validates grant tokens.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx2
from pydantic import BaseModel, ConfigDict, Field

MCP_PROTOCOL_VERSION = "2025-06-18"


class ManarStop(Exception):
    """manar-api said stop (enforcement dependency down, budget exhausted, identity refused).

    The run ends cleanly with a report. Never retried.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ManarError(Exception):
    """Unexpected transport or protocol failure. For a mutating call this means UNKNOWN."""


class ManifestTool(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    name: str
    tool_id: str = Field(alias="toolId")
    action_id: str = Field(alias="actionId")
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict, alias="inputSchema")
    mutating: bool
    destructive: bool
    resource_selector: Any = Field(default=None, alias="resourceSelector")


class Approval(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    status: Literal["PENDING", "APPROVED", "DENIED", "EXPIRED"]
    expires_at: str | None = Field(default=None, alias="expiresAt")
    grant_token: str | None = Field(default=None, alias="grantToken")


Outcome = Literal["SUCCESS", "FAILURE", "UNKNOWN"]


@dataclass
class ToolResult:
    status: Literal["EXECUTED", "PENDING", "DENIED"]
    outcome: Outcome | None = None
    reason: str | None = None
    approval_id: str | None = None
    risk_score: float | None = None
    data: dict[str, Any] = field(default_factory=dict)


_META_KEYS = {"status", "outcome", "success", "outcomeUnknown", "reason", "decision"}


def parse_tool_result(body: Any, *, is_error: bool = False) -> ToolResult:
    """Normalise an MCP ``structuredContent`` or a ``/tools/invoke`` body."""
    if not isinstance(body, dict):
        raise ManarError("tool result is not an object")
    status = body.get("status") or ("DENIED" if is_error else "EXECUTED")
    if is_error or status in ("DENIED", "DENY"):
        return ToolResult("DENIED", reason=str(body.get("reason", "denied")))
    if status == "PENDING":
        approval_id = body.get("approvalId")
        if not isinstance(approval_id, str):
            raise ManarError("PENDING result without approvalId")
        risk = body.get("riskScore")
        return ToolResult(
            "PENDING",
            reason=str(body.get("reason", "")),
            approval_id=approval_id,
            risk_score=float(risk) if isinstance(risk, int | float) else None,
        )
    if status != "EXECUTED":
        raise ManarError(f"unknown tool result status {status!r}")
    raw = body.get("outcome")
    outcome: Outcome
    if raw in ("SUCCESS", "FAILURE", "UNKNOWN"):
        outcome = raw
    else:
        # REST shape from the credential broker: {success, outcomeUnknown?, data, errorMessage}.
        # Anything we cannot classify is UNKNOWN, never assumed to have failed.
        if body.get("success") is True:
            outcome = "SUCCESS"
        elif body.get("success") is False and not body.get("outcomeUnknown"):
            outcome = "FAILURE"
        else:
            outcome = "UNKNOWN"
    data = {k: v for k, v in body.items() if k not in _META_KEYS}
    return ToolResult("EXECUTED", outcome=outcome, data=data)


def _json(resp: httpx2.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def _reason(body: Any, default: str) -> str:
    if isinstance(body, dict):
        for key in ("reason", "message"):
            if isinstance(body.get(key), str):
                return str(body[key])
    return default


def _raise_for_stop(resp: httpx2.Response) -> None:
    """Statuses that end the run: never retried, never treated as a tool outcome."""
    body = _json(resp)
    if resp.status_code == 503:
        raise ManarStop(_reason(body, "enforcement_dependency_unavailable"))
    if resp.status_code == 429:
        raise ManarStop(_reason(body, "rate_or_budget_limited"))
    if resp.status_code == 401:
        raise ManarStop("agent_identity_rejected")


class ManarClient:
    def __init__(self, http: httpx2.AsyncClient, task_id: str) -> None:
        # `http` carries base_url = MANAR_MTLS_ENDPOINT and the client certificate.
        self._http = http
        self.task_id = task_id
        self._mcp_url = f"/agent/v1/tasks/{task_id}/mcp"
        self._mcp_session: str | None = None
        self._mcp_ready = False
        self._rpc_id = 0

    async def tool_manifest(self) -> list[ManifestTool]:
        resp = await self._request("GET", f"/agent/v1/tasks/{self.task_id}/tool-manifest")
        _raise_for_stop(resp)
        if resp.status_code != 200:
            raise ManarStop(f"tool_manifest_unavailable:{resp.status_code}")
        body = _json(resp)
        if not isinstance(body, dict) or not isinstance(body.get("tools"), list):
            raise ManarError("malformed tool manifest")
        return [ManifestTool.model_validate(t) for t in body["tools"]]

    async def call_tool(self, tool: ManifestTool, resource: str, params: Any) -> ToolResult:
        await self._mcp_initialize()
        msg = await self._rpc(
            "tools/call",
            {"name": tool.name, "arguments": {"resource": resource, "params": params}},
        )
        if "error" in msg:
            raise ManarError(f"MCP error: {_reason(msg['error'], 'unknown')}")
        result = msg.get("result")
        if not isinstance(result, dict):
            raise ManarError("MCP result missing")
        return parse_tool_result(
            result.get("structuredContent"), is_error=bool(result.get("isError"))
        )

    async def get_approval(self, approval_id: str) -> Approval:
        resp = await self._request("GET", f"/agent/v1/approvals/{approval_id}")
        _raise_for_stop(resp)
        if resp.status_code != 200:
            raise ManarError(f"approval lookup failed: HTTP {resp.status_code}")
        return Approval.model_validate(_json(resp))

    async def redeem(
        self, tool: ManifestTool, resource: str, params: Any, grant_token: str
    ) -> ToolResult:
        """Single-use: the same task/tool/action/resource/params as the original request."""
        resp = await self._request(
            "POST",
            "/agent/v1/tools/invoke",
            json={
                "taskId": self.task_id,
                "toolId": tool.tool_id,
                "actionId": tool.action_id,
                "resource": resource,
                "params": params,
                "grantToken": grant_token,
            },
        )
        _raise_for_stop(resp)
        body = _json(resp)
        if resp.status_code == 403:
            return ToolResult("DENIED", reason=_reason(body, "denied"))
        if resp.status_code == 202:
            return parse_tool_result({"status": "PENDING", **(body or {})})
        if resp.status_code == 200:
            return parse_tool_result({"status": "EXECUTED", **(body or {})})
        raise ManarError(f"grant redemption failed: HTTP {resp.status_code}")

    # --- transport -------------------------------------------------------------------------

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx2.Response:
        try:
            return await self._http.request(method, url, **kwargs)
        except httpx2.HTTPError as exc:
            raise ManarError(f"{method} {url}: {type(exc).__name__}") from exc

    async def _mcp_initialize(self) -> None:
        if self._mcp_ready:
            return
        msg = await self._rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "manar-soc-agent", "version": "0.1.0"},
            },
        )
        if "error" in msg:
            raise ManarStop("mcp_initialize_failed")
        await self._post_mcp({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._mcp_ready = True

    async def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._rpc_id += 1
        rpc_id = self._rpc_id
        resp = await self._post_mcp(
            {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
        )
        if resp.status_code == 403:
            # Refused before dispatch (e.g. task no longer active): a decision, not an error.
            body = _json(resp)
            return {
                "result": {
                    "isError": True,
                    "structuredContent": {"status": "DENIED", "reason": _reason(body, "denied")},
                }
            }
        if resp.status_code != 200:
            raise ManarError(f"MCP {method}: HTTP {resp.status_code}")
        if resp.headers.get("content-type", "").startswith("text/event-stream"):
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    event = json.loads(line[5:].strip())
                    if isinstance(event, dict) and event.get("id") == rpc_id:
                        return event
            raise ManarError(f"MCP {method}: no response in event stream")
        body = _json(resp)
        if not isinstance(body, dict):
            raise ManarError(f"MCP {method}: malformed response")
        return body

    async def _post_mcp(self, payload: dict[str, Any]) -> httpx2.Response:
        headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        }
        if self._mcp_session:
            headers["Mcp-Session-Id"] = self._mcp_session
        resp = await self._request("POST", self._mcp_url, json=payload, headers=headers)
        _raise_for_stop(resp)
        self._mcp_session = resp.headers.get("mcp-session-id", self._mcp_session)
        return resp
