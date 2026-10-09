# manar-agents — governed demo agents

Workspace context and the build program: `../docs/CLAUDE.md`, `../docs/MANAR-BUILD-SPEC.md`
(§5.1) and `../docs/MANAR-BUILD-SPEC-ADDENDUM-01.md` (wins). Read them first. This file holds
what is specific to this repo. `README.md` has the full flow and the manar-api contract.

## Stack

Python 3.13, uv (`uv.lock`), LangGraph, langchain-openai (openai 3.x, `httpx2`), cryptography,
pydantic. ruff, mypy (strict), pytest + pytest-asyncio.

## Commands (verified 2026-09-25)

| Task | Command | Baseline |
|---|---|---|
| Install | `uv sync` | |
| Lint | `uv run ruff check .` | pass |
| Format check | `uv run ruff format --check .` | pass |
| Typecheck | `uv run mypy` | 20 files, no issues |
| Tests | `uv run pytest -q` | 82 passed, 2 skipped (integration) (2026-10-09) |
| Integration | `MANAR_INTEGRATION=1 MANAR_TEST_TASK_ID=… MANAR_TEST_INCIDENT_ID=… uv run pytest tests/test_integration.py` | manifest test passed live 2026-09-25; full run: `../docs/reports/FIRST-AGENT-RUN-2026-09-25.md` |
| Enroll | `uv run manar-soc-agent enroll --token … --tenant … --agent …` | |
| Run | `uv run manar-soc-agent run --task … --incident … [--out report.md] [--json-out run.json]` | |
| Image | `docker build -t manar-agents .` | builds; runs as uid 10001 |

## Layout

- `src/manar_agents/identity.py` — P-256 key + CSR (one SAN URI `agent://<tenant>/<agent>`),
  `POST /agents/enroll`, identity files (0600), client `ssl.SSLContext`.
- `src/manar_agents/manar.py` — `ManarClient`: tool manifest, MCP `tools/call` (minimal
  JSON-RPC), approvals, grant redemption. **The only file that knows manar-api's wire shapes.**
- `src/manar_agents/actions.py` — one governed action: request, wait for approval, redeem once;
  UNKNOWN handling.
- `src/manar_agents/llm.py` — `ChatOpenAI` on the proxy with the mTLS client; error → stop reason.
- `src/manar_agents/graph.py` — LangGraph: fetch_incident → gather_evidence → propose → act
  (one model call); run limits; `run_incident()` returns the run's facts.
- `src/manar_agents/watcher.py` — `manar-watcher`: deterministic detectors over
  `manar.activity.read`, quarantine via `manar.agent.quarantine`, model explanation EN/AR
  (manar-api ADR-0009). The explanation goes in an attach-only call keyed on the quarantine id
  (never a second quarantine request); it never has, or asks for, a loosening action.
- `src/manar_agents/pack.py` + `packs/*.toml` — `manar-pack`: pack format (EN/AR names,
  actions with default effect, prompt, samples), policy and task grants generated from a
  workspace resources file (exact rules plus DENY elsewhere), and the generic propose/act
  runtime (at most 4 rounds). Packs: `it-helpdesk`, `hr-joiner-leaver`.
- `src/manar_agents/coding_pack.py` + `packs/external/coding-agents.toml` — the coding agents
  pack for outside agents over Manar's MCP server (GitLab, manar-api ADR-0012): manifest, policy
  and task generation only, no runtime.
- `src/manar_agents/report.py` — `run_facts` (JSON) and `render_report` (markdown from it).
  `cli.py` — `manar-soc-agent`.
- `tests/fake_manar.py` — fake manar-api over `httpx2.MockTransport`. It follows the "Agent
  contract" section of manar-api `docs/adr/ADR-0002-llm-proxy.md` (the authority), not
  manar-api code; change both together.

## Rules for this repo

- **No secrets in the agent.** Its only credential is the identity in `MANAR_IDENTITY_DIR`.
  Never add an LLM endpoint or key, a Graph/Defender client, or a `.env` loader.
- **Only egress is manar-api.** Every request goes through the `httpx2` client built in
  `graph.mtls_client` (`trust_env=False`). Never call Ollama or any provider directly.
- **Manar decides.** The agent never executes an action itself and never works around a
  `DENY`. A 503/429/401 or an LLM proxy refusal stops the run with a report; nothing loops.
- **UNKNOWN is never retried**; grants are redeemed at most once; a mutating request is never
  repeated within a run.
- **Tool output is untrusted data.** Keep the `<tool_output untrusted="true">` wrapper and the
  system-prompt line; withheld content is never re-requested.
- **Report = facts from Manar's responses.** The only model text allowed in it is the
  per-action rationale under "Model rationale (generated, not verified)". No model summary.
- **Logs**: JSON event names and ids only; no prompt content, tool payloads or tokens.
- **Tests** never need Ollama or a running API; integration tests are gated by
  `MANAR_INTEGRATION=1`.
