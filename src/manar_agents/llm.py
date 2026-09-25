"""The model, reached only through manar-api's OpenAI-compatible proxy.

The agent never talks to Ollama or Azure OpenAI: ``base_url`` is the proxy on the mTLS listener
and the HTTP client carries the agent certificate. The proxy authenticates by that certificate;
``api_key`` is a placeholder the OpenAI client insists on and the proxy ignores.
"""

from __future__ import annotations

from typing import Any

import httpx2
import openai
from langchain_openai import ChatOpenAI


def build_llm(http: httpx2.AsyncClient, base_url: str, model: str, task_id: str) -> ChatOpenAI:
    return ChatOpenAI(
        model=model,
        base_url=f"{base_url}/agent/v1/llm",
        api_key="unused-manar-authenticates-by-certificate",
        default_headers={"X-Manar-Task-Id": task_id},
        http_async_client=http,
        max_retries=0,  # a DENY, a 503 or an exhausted budget must stop the run, not loop
        temperature=0,
    )


def stop_reason(exc: Exception) -> str:
    """Map an LLM-call failure to the reason recorded in the report."""
    if isinstance(exc, openai.APIStatusError):
        body: Any = exc.body
        if isinstance(body, dict):
            error = body.get("error")
            detail: dict[str, Any] = error if isinstance(error, dict) else body
            reason = detail.get("reason") or detail.get("code") or detail.get("message")
            if isinstance(reason, str) and reason:
                decision = body.get("decision")
                return f"{decision}: {reason}" if decision else reason
        return f"llm_proxy_http_{exc.status_code}"
    if isinstance(exc, openai.APIConnectionError):
        return "llm_proxy_unreachable"
    return f"llm_error:{type(exc).__name__}"
