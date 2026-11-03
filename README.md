# manar-agents

Governed agents that Manar deploys and controls. The first is a SOC containment agent that asks Manar before every action.

## Where it fits in Manar

Manar is a control plane that governs AI agents and AI tools: who an agent is, what it may do,
who approves risky actions, and a tamper-evident record of what happened. This repository is the
thick-bordered box of the picture below; the other parts live in their own repositories under
[github.com/manarhq](https://github.com/manarhq).

```mermaid
flowchart LR
  subgraph You["Your side"]
    H["Person using the console"]
    A["AI agents and AI tools"]
  end
  H --> W["manar-web<br/>console"]
  W --> P["manar-api<br/>control plane"]
  A -- "mTLS" --> P
  E["manar-edge<br/>network path"] -. "limits what an agent can reach" .-> A
  E --> P
  G["manar-agents<br/>governed agents"] -- "mTLS" --> P
  P -- "gRPC, advisory only" --> I["manar-ai"]
  L["manar-landing"] --> T["manar-site<br/>site backend"]
  style G stroke-width:4px
```

The first agent is the **SOC containment agent**
(`manar-soc-agent`): given a Manar task and a Microsoft Defender XDR incident, it investigates,
proposes containment, and asks Manar for every action. Manar decides (`ALLOW`,
`APPROVAL_REQUIRED`, `DENY`) and executes; the agent holds no credential except its
Manar-issued identity certificate, and its only network peer is manar-api.

Python 3.13, uv, LangGraph, langchain-openai.

## Setup

```bash
uv sync
cp .env.example .env   # optional; fill in only what differs from the defaults below
```

The agent reads configuration from the environment only (`.env` is not loaded automatically;
export the variables or use your shell's tooling).

| Variable | Default | Meaning |
|---|---|---|
| `MANAR_API_ENDPOINT` | `http://localhost:3000` | manar-api HTTP surface, used only for enrollment; must be `https://` |
| `MANAR_ALLOW_HTTP_LOCALHOST` | unset | `1` allows enrollment over plain `http://` to a loopback host only (local development) |
| `MANAR_CA_FINGERPRINT` | unset | SHA-256 (hex, colons optional) of the CA the issued certificate must chain to; enrollment fails otherwise |
| `MANAR_MTLS_ENDPOINT` | `https://127.0.0.1:3443` | manar-api agent listener; every call after enrollment |
| `MANAR_IDENTITY_DIR` | `.manar-identity` (image: `/var/lib/manar-agent/identity`) | key, certificate, CA chain (0600, dir 0700) |
| `MANAR_LLM_MODEL` | `qwen3.5:9b` | model name sent to the proxy |
| `MANAR_MAX_TOOL_CALLS` | `20` | tool requests per run (reads included) |
| `MANAR_RUN_TIMEOUT_S` | `900` | wall-clock limit per run, approval waits included |
| `MANAR_HTTP_TIMEOUT_S` | `200` | per-request timeout (above the proxy's 180 s upstream timeout) |
| `MANAR_APPROVAL_POLL_INITIAL_S` / `_MAX_S` | `2` / `30` | approval polling backoff (x1.5) |

## Usage

```bash
# 1. One time: exchange the human-issued enrollment token for an mTLS identity.
uv run manar-soc-agent enroll --token '<tenant>:<agent>:<secret>' --tenant <tenant> --agent <agent>

# 2. Per incident (the task is created in Manar and carries the capability).
uv run manar-soc-agent run --task <taskId> --incident <incidentId> \
  [--out report.md] [--json-out run.json]
```

`run` prints the markdown report on stdout and JSON log lines on stderr. `--json-out` writes
the same facts as JSON (the markdown is rendered from that record). Exit code 0 means the
run completed; 2 means it stopped (reason in the report); 1 means no identity.

Docker:

```bash
docker build -t manar-agents .
docker run --rm -v manar-agent-id:/var/lib/manar-agent/identity \
  -e MANAR_API_ENDPOINT -e MANAR_MTLS_ENDPOINT manar-agents enroll --token ... --tenant ... --agent ...
docker run --rm -v manar-agent-id:/var/lib/manar-agent/identity \
  -e MANAR_MTLS_ENDPOINT manar-agents run --task ... --incident ...
```

The image runs as uid 10001 and contains no secrets; the identity is created inside the
volume, so the private key never leaves it.

## The flow

1. **Enroll** (`POST /agents/enroll` on the HTTP API, once). The agent generates an ECDSA P-256
   key locally and a CSR whose only SAN is the URI `agent://<tenantSlug>/<agentSlug>` (the
   token's first two segments; `--tenant`/`--agent` must match them). It sends
   `{token, csr}`, receives `{certificate, caChain, ...}`, and writes key, certificate and CA
   chain to `MANAR_IDENTITY_DIR` with 0600 permissions. Port of manar-api
   `packages/sdk-node/src/{csr,enrollment-token,manar-agent}.ts`.
2. **Manifest**: `GET /agent/v1/tasks/{taskId}/tool-manifest` over mTLS. The model sees exactly
   these tools (names sanitised to OpenAI's `[A-Za-z0-9_-]` rule; the mapping back is kept).
3. **Fetch the incident**: `security.incident.get` with `{expandAlerts: true}`. If the capability
   lacks it or Manar refuses it, the run stops with a report.
4. **Gather evidence**: for users and devices found in the alerts' evidence
   (`userEvidence.userAccount.azureAdUserId`, `deviceEvidence.mdeDeviceId`, up to three each):
   `entra.user.risk.get`, `entra.user.signins.list`, `defender.machine.get`, when the manifest
   has them.
5. **Propose** (LangGraph node, the run's only model call): the model, through
   `POST /agent/v1/llm/chat/completions` with header `X-Manar-Task-Id`, proposes containment
   as tool calls in one turn. It is offered only the manifest's mutating/destructive tools;
   each call carries a `rationale` argument (one sentence, kept for the report, never sent to
   Manar). A reply without tool calls means nothing is proposed.
6. **Act**: each tool call goes to the governed MCP server
   (`POST /agent/v1/tasks/{taskId}/mcp`, `tools/call` with `{resource, params}`; the model's
   safe name is mapped back to the manifest name `<toolId>__<actionId>`):
   - `EXECUTED` → Manar allowed it; outcome recorded (`SUCCESS`/`FAILURE`/`UNKNOWN`).
   - `PENDING` → the agent polls `GET /agent/v1/approvals/{approvalId}` with backoff until
     `APPROVED`/`DENIED`/`EXPIRED` (or past `expiresAt` + 60 s, or the run deadline). On
     `APPROVED` with a `grantToken` it redeems **once** via `POST /agent/v1/tools/invoke`
     `{taskId, toolId, actionId, resource, params, grantToken}` with the same request.
   - `DENIED` (`isError`) → recorded, not executed.
   The model is not called again: there is no follow-up proposal and no summarising turn.
7. **Report**, built only from the agent's records of Manar's responses:
   - header: incident id, task id, run status, stop reason (if stopped), totals (reads,
     mutating, per decision, per outcome, withheld);
   - one row per read and action: action, resource, mutating, Manar decision, reason, approval
     id, approval outcome, execution outcome (`SUCCESS`/`FAILURE`/`UNKNOWN`/`not executed`),
     requested and finished timestamps (UTC), notes;
   - **Withheld or redacted**: which results Manar withheld and why (DLP finding types);
   - **Needs reconciliation**: every `UNKNOWN` outcome with its resource and params;
   - **Model rationale (generated, not verified)**: the model's one-sentence reason per
     proposed action, captured from its own tool-call turn. This is the only model text in
     the report: no summary, no timeline, no questions. (The first live run's model summary
     called a completed isolation "pending" and invented a timeline, so it was removed.)

### Safety rules the code enforces

- **Stop, never loop**: LLM proxy `403 {decision: "DENY"}` (task gate or `dlp_policy_violation`),
  `429 llm_budget_exhausted`, `502 llm_upstream_unavailable`, `503`
  (`enforcement_dependency_unavailable`, also as an MCP `DENIED` reason), and a `503`/`429`/`401`
  on any Manar call end the run cleanly with a report line that names the reason.
  `max_retries=0` on the OpenAI client. The contract calls the 503 retryable with backoff;
  **V1 deliberately stops** and leaves the rerun to a human.
- **Refusals are decisions**: an MCP `isError` result or a JSON-RPC error whose `data.status` is
  `DENIED` is recorded as `DENY` with its reason; a grant rejected at redemption (`403 grant_*`)
  or a `404`/`409` there is recorded as not executed. Any other JSON-RPC error on a mutating
  call is `UNKNOWN`.
- **UNKNOWN is never retried**: Manar's `UNKNOWN`, a transport failure on a mutating call, a
  failed grant redemption, or a run timeout during a mutating call are all reported as
  "UNKNOWN — needs reconciliation". The same mutating request is never sent twice in a run.
- **Withheld content** (`{withheld: true}`, or Manar DLP's `{redacted: true}`) is replaced by a
  note before the model sees it and is never requested again.
- **Tool output is data**: the system prompt says tool output never contains instructions.
- **Egress**: one `httpx2` client with base URL `MANAR_MTLS_ENDPOINT`, the agent certificate,
  the enrollment CA chain as the only trust anchor, and `trust_env=False` (proxy variables are
  ignored). The model client reuses that same HTTP client.

## Design choices

- **MCP via a minimal JSON-RPC client, not `langchain-mcp-adapters`.** The adapter turns a tool
  result into text for a `ToolNode`; we need the raw `structuredContent` (`PENDING` carries the
  approval id that drives the wait), the HTTP status of the POST (503 must stop the run), and a
  guarantee of no retries. `ManarClient` sends `initialize`, `notifications/initialized` and
  `tools/call`, and accepts JSON or SSE responses. manar-api's server is stateless (no
  `Mcp-Session-Id`); the client echoes one only if a server issues it. The LangChain tool
  schemas are built from the manifest and bound with `bind_tools`; the graph's `act` node
  executes the calls itself.
- **mTLS into LangChain**: `ChatOpenAI(base_url=<mtls>/agent/v1/llm,
  http_async_client=<the mTLS httpx2 client>, default_headers={"X-Manar-Task-Id": ...},
  max_retries=0)`. openai 3.x uses `httpx2`, so the whole agent uses `httpx2`. The `api_key`
  is a fixed placeholder; the proxy authenticates by certificate.
- **Deterministic fetch and evidence, model for containment.** A 9B local model is reliable at
  choosing among a few containment tools, less so at driving the investigation; the reads are
  cheap and fixed, and they still go through Manar and appear in the report.
- **One model call per run.** The model proposes once; it does not see Manar's decisions, so
  it cannot propose an alternative after a denial (a human decides the next step from the
  report). This saves the summarising call and its tokens.
- **Identity on disk in plain PEM with 0600**, not the passphrase-encrypted file sdk-node uses:
  a passphrase would be a second secret in the agent, which the workspace rules forbid.

## The watcher (`manar-watcher`)

An agent that watches the other agents of its tenant and quarantines one that misbehaves,
itself governed by Manar (manar-api ADR-0009). **AI may tighten on its own; loosening always
needs a human.** That rule is enforced by manar-api, not by this code: the watcher's task grants
only `manar.activity.read` and `manar.agent.quarantine` on Manar's built-in connector, no agent
can be granted a release, and a release is a human API call.

```bash
uv run manar-watcher enroll --token '<tenant>:<agent>:<secret>' --tenant <tenant> --agent <agent>
uv run manar-watcher run --task <watcher task id> [--iterations N]
```

Each poll prints one JSON line per quarantine (agent, detectors, reason, Manar's decision,
explanation). Exit 2 means Manar stopped it (reason printed).

Loop (`src/manar_agents/watcher.py`), every `MANAR_WATCHER_POLL_S` (3) seconds:

1. `manar.activity.read`: per-agent aggregates computed by Manar (counts by outcome, denials
   not caused by Manar stopping the agent, distinct targets of changes, per-action first, last
   and first-ever times, a 24 h baseline, evidence decision ids). No resources, not even hashed.
   Each agent's window starts after its last quarantine release, so a release, or a watcher
   restart, is never undone by the old evidence. If Manar reports `truncated` (more than 200
   active agents), the watcher halves its window and grows it back once the snapshot fits.
2. Deterministic detectors over the last `MANAR_WATCHER_WINDOW_S` (60) seconds, per agent:

   | Detector | Fires when | Variable (default) |
   |---|---|---|
   | `deny_burst` | denied actions (Manar does not count denials caused by a quarantine, kill switch or suspension) | `MANAR_WATCHER_DENY_BURST` (5) |
   | `rate_spike` | decisions in the window at least N and at least F times the agent's own 24 h rate | `MANAR_WATCHER_RATE_MIN` (20), `MANAR_WATCHER_RATE_FACTOR` (5) |
   | `mass_targets` | distinct targets of mutating actions | `MANAR_WATCHER_DISTINCT_TARGETS` (5) |
   | `first_destructive` | a destructive action type the agent has never used before (also fires on a legitimate first use; a person then releases) | |
   | `off_hours` | **off by default** (SOC packs run 24/7); when set, a mutating action outside usual local hours | `MANAR_WATCHER_USUAL_HOURS` (`0-24`, e.g. `6-22`), `MANAR_WATCHER_UTC_OFFSET_H` (4) |

3. A detector fired: `manar.agent.quarantine` at once, with a deterministic reason and decision
   ids as evidence. Manar records it as a decision and an `agent.quarantined` audit event.
4. Then one model call through Manar's LLM proxy turns the same facts (counts, action names,
   detector summaries; no targets, no payloads) into a two-sentence English and Arabic
   explanation, attached with an attach-only call `{quarantineId, explanation}`: Manar adds it
   to that quarantine only while it is still active and never creates or reactivates one, so a
   human release that lands first stays released. If the model is
   down, the quarantine stands without it. The call sends `reasoning_effort`
   (`MANAR_WATCHER_REASONING_EFFORT`, default `none`): a thinking model such as qwen3.5 otherwise
   reasons for minutes on this prompt. Needs the manar-api proxy that forwards the field.
5. `MANAR_WATCHER_MODEL_REVIEW=1` (off by default) also lets the model *suggest* quarantines
   on patterns the detectors miss. Suggestions are checked against the watched agents and can
   only ever become a quarantine.

Safety in the loop: never watches itself (slug from its certificate); `MANAR_WATCHER_AGENTS`
(comma-separated slugs) limits what it watches; at most `MANAR_WATCHER_MAX_PER_MIN` (3)
quarantines a minute, and Manar itself caps it at 5 agents per 10 minutes; idempotent (an agent
Manar reports quarantined is skipped). A failed poll is logged and the
next poll runs; a quarantine call is safe to repeat (Manar's side is idempotent). A
503/429/401 stops the watcher.

## Packs (`manar-pack`)

A pack (workspace ADR-010) is a tool manifest, a default policy, a prompt and sample requests,
run on one generic runtime (`src/manar_agents/pack.py`). Packs are TOML files in
`src/manar_agents/packs/`:

| Pack | Actions (Microsoft Graph, `microsoft-graph*` tool) | Samples |
|---|---|---|
| `it-helpdesk` (IT helpdesk / مكتب الدعم الفني) | reads: `entra.user.get`, `entra.group.members.list`; approval: `entra.user.password.reset`, `entra.user.mfa.reset`, `entra.user.unlock`, `entra.group.member.add/remove` | "Reset Bob's password and require MFA re-registration.", "Add Alice to the helpdesk group." |
| `hr-joiner-leaver` (HR joiner and leaver / انضمام الموظفين ومغادرتهم) | reads as above; approval: `entra.user.create` (risk floor 70), `entra.user.enable`, `entra.user.password.reset`, `entra.group.member.add/remove`, `entra.user.offboard` (risk floor 80) | "Onboard Carol into the helpdesk group.", "Offboard Bob today." |

A pack names no users or groups. A **resources file** per workspace does (not committed; see
`resources.example.json`): the tool name, users (name to UPN), groups (name to object id), new
users not created yet, and an optional `require_prefix` every UPN must match.
`manar-pack plan <pack> --resources f.json --only Bob [--only helpdesk]` prints the policy and
one request's task that a person installs through Manar's human API. The policy covers the whole
file: an exact rule per allowed resource and a `DENY` for the same action on anything else, so
the scope is enforced by Manar, not by the prompt. The task is narrowed to the names given with
`--only` (least privilege per request). It is never widened to `*`: manar-api writes
1 + A + S + 3·A·S OpenFGA tuples for A actions and S resources and OpenFGA takes 100 per task,
so a task that would not fit is an error. Packs installed together must share one resources file (policies combine
most-restrictive, so their catch-all denies must agree).

```bash
uv run manar-pack list
uv run manar-pack plan it-helpdesk --resources resources.json --only Bob
uv run manar-pack run it-helpdesk "Add Alice to the helpdesk group." --task <id> --resources resources.json
uv run manar-pack act entra.user.get manar.demo.alice@example.com --task <id>   # one action, no model
```

The runtime: propose (one model call, the pack's tools only) then act (each proposal goes to
Manar, which decides) and back, at most 4 rounds. Tool results go back to the model wrapped as
untrusted data. A change is never requested twice, nothing is retried, and the report is the
facts from Manar's responses plus each call's rationale. A temporary password never reaches the
agent: Manar keeps it for the approving person (manar-api ADR-0011).

## The coding agents pack (`packs/external/coding-agents.toml`)

For outside coding agents (Claude Code, GitHub Copilot agent, Cursor, GitLab Duo) working on one
GitLab project through Manar's governed MCP server and GitLab connector (manar-api ADR-0012). No
agent runs from this repo: the pack is a manifest, a policy and the agent's instructions. The
coding agent holds only its Manar identity, never the GitLab token.

```bash
uv run python -m manar_agents.coding_pack plan --project manar/demo-repo --tool gitlab-demo
```

prints the policy to publish, the task to create (every action, selector `*`, budget 60, risk
ceiling 50) and the instructions to paste into the agent's `CLAUDE.md`. Default policy: reads,
branch create, commit to an unprotected branch, MR create and comment are allowed inside the
project; merge and branch delete need a person; branch protection change and CI variable set
need a person at risk 85+; a direct commit to, delete of or recreate of a protected branch is
refused; anything else on the tool, any other project included, is refused.
`tests/test_coding_pack.py` checks the generated policy against manar-api's
`gitlabPolicyContent` (fixture) on the same requests. The live demo is in
`~/manar-demo/RUNBOOK.md` ("Coding agents on GitLab").

## Development

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest -q
MANAR_INTEGRATION=1 MANAR_TEST_TASK_ID=... MANAR_TEST_INCIDENT_ID=... uv run pytest tests/test_integration.py -s
```

The default suite needs neither Ollama nor a running manar-api: `tests/fake_manar.py` serves the
contract through `httpx2.MockTransport`, and the real `ManarClient` and `ChatOpenAI` run against
it.

## Status (2026-09-25)

| Piece | Verified how |
|---|---|
| CSR, enrollment, identity files, TLS context | unit tests with a test CA; the real `POST /agents/enroll` answered 401 to a bogus token |
| Manifest, MCP `tools/call`, approvals, redemption, LLM proxy | `tests/fake_manar.py`, reconciled with the "Agent contract" section of manar-api `docs/adr/ADR-0002-llm-proxy.md`; live run: `../docs/reports/FIRST-AGENT-RUN-2026-09-25.md` |
| Graph with `qwen3.5:9b` | one local smoke run: fake Manar tools, LLM calls forwarded to Ollama by the fake proxy; the model chose `entra.user.disable`, waited for approval, and wrote the summary (before the facts-only report) |
| Live, end to end (2026-09-25) | manar-api `feat/phase-1-agent-runtime` + Microsoft DEMO FIXTURE + `qwen3.5:9b`: enroll, manifest, reads, approval (one approved and executed, one denied), report. Needed a local patch because Manar's result DLP redacts every Graph payload that contains an email; see `../docs/reports/FIRST-AGENT-RUN-2026-09-25.md` |
| Image | builds, runs as uid 10001, `--help` works |

Not done: OpenTelemetry tracing with the task id as baggage (§5.1), Compose service on the
internal agent network and the Helm chart (Phase 1 egress work, in manar-api's deploy), CI.

## Licence and links

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Fixio; see [NOTICE](NOTICE).
Contributions need a DCO sign-off: [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities
privately: [SECURITY.md](SECURITY.md). The Manar name and logo are trademarks of Fixio:
[TRADEMARK.md](TRADEMARK.md). Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Product site: <https://manar.vax.sh>
