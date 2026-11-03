"""Runtime configuration, read from the environment only.

Nothing here is a secret: the agent's only credential is its Manar-issued identity
(key + certificate) on disk under ``identity_dir``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    api_endpoint: str = "http://localhost:3000"
    mtls_endpoint: str = "https://127.0.0.1:3443"
    identity_dir: Path = Path(".manar-identity")
    llm_model: str = "qwen3.5:9b"
    max_tool_calls: int = 20
    run_timeout_s: float = 900.0
    # Above manar-api's LLM_UPSTREAM_TIMEOUT_MS (180 s), so a slow model surfaces as Manar's
    # 502 llm_upstream_unavailable instead of a client-side timeout.
    http_timeout_s: float = 200.0
    approval_poll_initial_s: float = 2.0
    approval_poll_max_s: float = 30.0
    # Enrollment over plain http is refused unless this is set and the host is loopback.
    allow_http_localhost: bool = False
    # SHA-256 (hex) of the CA certificate the enrollment response must chain to.
    ca_fingerprint: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        d = cls()
        return cls(
            api_endpoint=os.environ.get("MANAR_API_ENDPOINT", d.api_endpoint).rstrip("/"),
            mtls_endpoint=os.environ.get("MANAR_MTLS_ENDPOINT", d.mtls_endpoint).rstrip("/"),
            identity_dir=Path(os.environ.get("MANAR_IDENTITY_DIR", str(d.identity_dir))),
            llm_model=os.environ.get("MANAR_LLM_MODEL", d.llm_model),
            max_tool_calls=_int("MANAR_MAX_TOOL_CALLS", d.max_tool_calls),
            run_timeout_s=_float("MANAR_RUN_TIMEOUT_S", d.run_timeout_s),
            http_timeout_s=_float("MANAR_HTTP_TIMEOUT_S", d.http_timeout_s),
            approval_poll_initial_s=_float(
                "MANAR_APPROVAL_POLL_INITIAL_S", d.approval_poll_initial_s
            ),
            approval_poll_max_s=_float("MANAR_APPROVAL_POLL_MAX_S", d.approval_poll_max_s),
            allow_http_localhost=os.environ.get("MANAR_ALLOW_HTTP_LOCALHOST") == "1",
            ca_fingerprint=os.environ.get("MANAR_CA_FINGERPRINT") or None,
        )
