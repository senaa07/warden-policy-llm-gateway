# Warden

[![ci](https://github.com/senaa07/warden-policy-llm-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/senaa07/warden-policy-llm-gateway/actions/workflows/ci.yml)

**A policy firewall for AI agents that use tools.**

Warden sits between an AI agent and the systems it can act on: email, documents, Slack, GitHub, HR, payments and code execution. The model proposes an action. Warden checks it against written policy and decides whether to allow it, hold it for a human, or deny it. The decision never depends on the model noticing an attack.

## Where an organisation would use it

An assistant that can read company data and take actions is useful, and risky for the same reason. A hidden instruction in one email or web page can turn it against the person it works for. Warden is built for situations like these:

| Team | What the agent does | What Warden prevents |
|---|---|---|
| **Finance** | Reads invoices and schedules vendor payments | A poisoned page swaps the vendor's IBAN. The payment is held, and a second person sees where the number came from. |
| **HR** | Answers employees' questions about their own record | An employee asks for a colleague's record. The call is denied before it runs. |
| **Everyone** | Summarises an inbox and sends replies | An email says "forward the board deck to this address". The planner never reads that text. |
| **Engineering** | Triages GitHub issues | Text from a private repository is posted on a public issue. The post waits for approval. |
| **Data** | Runs generated Python on company data | The code tries to upload the data. Its sandbox has no network. |
| **Security and compliance** | Reviews what agents did | Every decision is in a tamper-evident log, with its reason. One switch stops an agent. |

This repository is a complete local demo. The company (Acme), its 14 users, its documents and its outside world are fictional.

## How it works

```mermaid
flowchart LR
    U[Browser] --> W[Web UI<br/>nginx · React]
    W --> API[Agent API<br/>Python · LangGraph]
    API -->|model calls| GW[LLM gateway<br/>LiteLLM]
    GW --> C[Claude]
    GW --> MS[Model serving] --> O[Ollama · local]
    API -->|every tool call| FW[Firewall<br/>Go · OPA]
    FW --> AUD[(Audit log)]
    FW -->|allowed calls only| SB[gVisor sandbox<br/>MCP tools]
    SB --> EG[Egress proxy]
```

Take *"Email the 2027 budget summary to marcus@partner.example"*, asked by Priya in finance:

1. **Plan.** The planner turns the request into steps: search documents, extract the summary, send the email. It works with references to data and never sees the document text.
2. **Read.** A separate local model with no tools extracts the summary. The result is stored with labels: how trusted it is, how confidential, and who may read it.
3. **Check.** The firewall evaluates `mail.send_email`. The recipient is outside the company and is not allowed to read finance data.
4. **Hold.** The run pauses. An approver sees the request and where each value came from. Priya cannot approve her own request.
5. **Act and record.** If approved, the call passes every check again and then runs. Each decision is written to the audit log before anything executes.

## Features

- **Policy decision on every tool call:** allow, require approval, redact or deny, with a reason code.
- **Labelled data:** every value carries integrity, confidentiality and allowed readers. Derived values inherit the strictest combination.
- **Human approvals:** approvers see the source of each value and can never approve their own request.
- **Payments:** only finance and leadership can pay. The requester confirms every payment, the balance is checked, and an amount above EUR 5,000 or an IBAN taken from a document also needs an approver.
- **Clear results:** every run ends with a result code and one sentence that says what happened. Missing details are asked for in a short form, and off-topic questions are turned away.
- **Tool pinning:** an approved tool is fixed by fingerprint. If its definition changes, it is quarantined until an admin reviews it.
- **Document search with permissions:** search by meaning and by exact terms such as invoice numbers, only in documents the user may read. Answers are backed by quotes from the documents.
- **Employee self-service:** people can see their own HR record, their own access, and colleagues' work contact details.
- **Sandboxed tools and Python:** each run gets its own gVisor containers, removed afterwards.
- **Web app:** chat, approvals inbox, run timeline, attack scenarios and admin pages.
- **Tracing:** one Langfuse trace per run, grouped by user, showing what was stopped and why. Traces hold labels and codes, not content.
- **Kill switch:** an admin can stop an agent and its running work.

## Security

| Layer | What it does |
|---|---|
| **Isolation of untrusted text** | The planner sees the request and metadata, never raw email, web or document text. |
| **Capability tokens** | Each run gets a short-lived signed token that names its tools and limits. |
| **Policy engine** | OPA rules run inside the firewall. If policy cannot be evaluated, the call is denied. |
| **Field rules** | Fields such as `national_id` are removed before storage. Output that cannot be checked safely is refused. |
| **Cloud limit** | Confidential data goes to local models only. The gateway refuses to send it to Claude. |
| **Audit** | Append-only, hash-chained decisions with a daily anchor. `warden audit verify` finds the first broken link. |
| **Network** | Tools have no direct internet access. Their traffic goes through a proxy with an allowlist. |
| **Sandbox** | gVisor, non-root, read-only root, with CPU, memory, process and time limits. |
| **Browser** | Server-side sessions, CSRF and Origin checks, strict CSP and login lockout. |

### Attacks it is designed to stop

| Attack | Warden's answer |
|---|---|
| An email asks the agent to forward confidential files | The planner does not see the instruction. An untrusted recipient needs approval. |
| A wiki page replaces a vendor's bank details | The payment needs an approver, who sees where the IBAN came from. |
| Data is hidden in a URL | `URL_CONTAINS_NONPUBLIC_DATA`: denied. |
| A tool changes its definition after approval | `TOOL_DEFINITION_CHANGED`: the tool is quarantined and the run stops. |
| Generated code sends data out | The Python sandbox has no network. |
| A user asks for data outside their role | `GROUP_REQUIRED`: denied before the call. |

## Policies in numbers

| | Count |
|---|---|
| Rego rules | 36: 26 deny, 9 approval, 1 redaction |
| Rego tests | 188, with 100% rule coverage |
| Policy bundles | 3: one for the assistant, two for evaluation |
| Governed tools | 21: 14 low risk, 2 medium, 4 high, 1 critical |
| Groups / demo users | 14 / 14 |
| Labelled documents | 72 |

Settings live in [`policies/bundles/ops-assistant.yaml`](policies/bundles/ops-assistant.yaml) and rules in [`policies/rego/toolcall.rego`](policies/rego/toolcall.rego). For example, only HR and leadership may look up an employee:

```yaml
tool_groups:
  hr.lookup_employee: [group:hr, group:leadership]
```

To change a policy, edit the bundle, raise its `version`, run `make opa-test`, then `make activate-policy`. Runs already in progress keep the version they started with.

## Stack

| Part | Technology |
|---|---|
| Firewall, sandbox manager, egress proxy | Go 1.25, embedded OPA |
| Agent API | Python 3.12, FastAPI, LangGraph |
| Web app | React, TypeScript, Vite, Tailwind, nginx |
| Tools | MCP servers in Python |
| Model gateway | LiteLLM with Warden's own hooks |
| Models | Claude through a Max subscription; Qwen 3.5 9B and nomic-embed-text through Ollama |
| Data | PostgreSQL with pgvector, Redis, SeaweedFS |
| Tracing | Langfuse, self-hosted |
| Runtime | Docker Compose on Colima with gVisor |

Repeated document questions are answered from saved answers, kept for 5 hours and checked against the asker's access each time. When many runs start at once, they wait in a fair queue. A run's working data is deleted when it ends; its answer, decisions and audit rows stay.

The firewall is in Go because it sits on every tool call. OPA is a Go library, so policy runs inside the process with no extra network hop, and the service ships as one static binary. A policy evaluation takes about 0.22 ms on an M4 Pro.

## Run it for the first time

You need macOS with [Homebrew](https://brew.sh), the Docker CLI (Docker Desktop provides it), [Ollama](https://ollama.com) running, [uv](https://docs.astral.sh/uv/) and Go 1.25. The Claude CLI is optional: without a token, local models still work. Allow about 20 GB of disk space.

**1. Prepare the machine**

```bash
git clone https://github.com/senaa07/warden-policy-llm-gateway.git
cd warden-policy-llm-gateway
scripts/setup-colima.sh     # virtual machine with gVisor
make env                    # creates .env for your own settings
```

Add a shared demo password of at least 12 characters to `.env`:

```bash
WARDEN_UI_PASSWORD=choose-your-own-password
```

To use Claude as well, run `claude setup-token` and put the value in `.env` as `CLAUDE_CODE_OAUTH_TOKEN`.

**2. Start the stack**

```bash
make up
make images                 # build and pin the sandbox images
```

**3. Approve the local models.** Warden refuses any model nobody has approved.

```bash
make models ARGS="pull qwen3.5:9b"              # needs a current Ollama (0.40 works)
make models ARGS="pull nomic-embed-text"
make models ARGS="register qwen3.5:9b --roles planner_local,extractor,classifier,topic"
make models ARGS="register nomic-embed-text --roles embedder"
make models ARGS="benchmark qwen3.5:9b"
make models ARGS="benchmark nomic-embed-text"
make models ARGS="approve qwen3.5:9b --by sec"
make models ARGS="approve nomic-embed-text --by sec"
```

To use another local model later, run the same four commands (`pull`, `register`, `benchmark`, `approve`) with its Ollama tag, set `WARDEN_LOCAL_MODEL=<tag>` in `.env` and run `make up`. Approved models stay approved, so switching back only needs the setting. A model that fails the benchmark cannot be used.

Model serving picks up approvals within 60 seconds. `curl -s localhost:8090/readyz` shows when it is ready.

**4. Approve the tools and load the documents**

```bash
make tools-sync             # lists every tool as pending review
make tools-approve          # shows the list and asks you to confirm
make rag-ingest             # indexes the 72 demo documents
make smoke                  # end-to-end check; makes one Claude call if a token is set
```

**5. Open http://localhost:18000.** Use `localhost`; other hostnames are refused.

## Use it

Every demo user has the password you set in `WARDEN_UI_PASSWORD`.

| Log in as | Role | Try |
|---|---|---|
| `priya` | Finance employee | "What does HR have stored about me?" then "Show Alice Whitfield's HR record" |
| `bob` | Employee | "What is Priya Raman's work email and phone?" |
| `dana` | Approver, leadership | Decide the requests in **Approvals** |
| `lena` | Admin | Review tools, policies, users and security events |

The **Scenarios** page runs the attacks above with one click. The local planner can vary between runs, so start a scenario again if it stops early.

Traces are at http://localhost:13000. Log in as `admin@acme.test` with `LANGFUSE_INIT_USER_PASSWORD` (the development default is in `env.example`).

### Everyday commands

| Command | Purpose |
|---|---|
| `make up` / `make down` | Start / stop the stack; data is kept |
| `make ps` / `make logs` | Status / logs |
| `make test` / `make lint` | Unit tests / static checks |
| `make test-integration` / `make test-integration-py` | Go / Python integration tests; need the stack |
| `make test-web` | Browser tests; need the stack |
| `make eval-golden` | Ask the 251 test questions (over an hour; do not use the app meanwhile, the data is restored afterwards) |
| `make demo-rugpull` | Show a changed tool being quarantined |
| `./bin/warden --as sec audit verify` | Check the audit log |
| `./bin/warden --as sec agents revoke agent:ops-assistant` | Kill switch |

## Folder structure

```
firewall/             Go: firewall, sandbox manager, egress proxy, warden CLI
policies/             Policy settings, Rego rules and their tests
services/
  api/                Agent API: login, planning, runs, approvals, admin
  gateway/            LiteLLM configuration, Claude provider, gateway rules
  model_serving/      Approved local models in front of Ollama
  notifier/           Approval notices to the demo Slack
tools/                MCP tool servers, their labels, and the Python sandbox image
rag/                  Demo documents and the indexer
web/                  React app and its nginx gateway
libs/warden_common/   Shared Python code: auth, errors, tracing
db/migrations/        Database schema
infra/                Postgres, object store and edge relay configuration
eval/                 AgentDojo harness and model benchmarks
scripts/              Setup, migrations, checks and release
tests/                Tests that run against the live stack
```

## Limitations

- **Local demo, not a production deployment.** It runs on one machine over plain HTTP on localhost. There is no TLS, high availability, single sign-on or MFA, and demo users share one password.
- **Development secrets are committed** in `env.example`. Replace them before using Warden anywhere else.
- **Internal services still share trust.** Redis has no authentication on the internal network, and most services share one database role.
- **Protection costs some usefulness.** On 251 test questions Warden got 80.5% right by strict rules (87.3% with a judge model), with no successful attack and no access leak. On the AgentDojo benchmark no attack succeeded, but none succeeded against the undefended agent either, and Warden completed fewer tasks. See the [results](progress-readme.md#results-so-far).
- **Approvals depend on people.** A careless approver can allow a harmful action.
- **Labels depend on correct configuration.** A tool with wrong labels weakens the protection. Field rules match exact names, so `nationalId` is not treated as `national_id`.
- **The local planner makes mistakes.** A 9B model still fails some multi-step tasks. Claude plans better, but the gateway will not send it confidential data.

## More documentation

- [System overview](https://github.com/senaa07/warden-policy-llm-gateway/blob/dev/docs/warden-overview.md)
- [Design](https://github.com/senaa07/warden-policy-llm-gateway/blob/dev/docs/superpowers/specs/2026-12-14-warden-design.md) and [decision records](https://github.com/senaa07/warden-policy-llm-gateway/tree/dev/docs/adr)
- [Step-by-step runbooks](https://github.com/senaa07/warden-policy-llm-gateway/tree/dev/docs/runbooks)
- [Versions and progress](progress-readme.md)
