-- migrate:up
-- =========================================================
-- Extensions and enums
-- =========================================================
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE principal_kind   AS ENUM ('user', 'agent', 'service', 'group');
CREATE TYPE integrity_level  AS ENUM ('untrusted', 'trusted');
CREATE TYPE conf_level       AS ENUM ('public', 'internal', 'confidential', 'restricted');
CREATE TYPE tool_status      AS ENUM ('pending_review', 'approved', 'quarantined', 'retired');
CREATE TYPE risk_tier        AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE decision_effect  AS ENUM ('allow', 'allow_redacted', 'require_approval', 'deny');
CREATE TYPE run_status       AS ENUM ('running', 'waiting_approval', 'completed', 'failed', 'halted');
CREATE TYPE approval_status  AS ENUM ('pending', 'approved', 'rejected', 'expired');
CREATE TYPE bundle_status    AS ENUM ('draft', 'tested', 'active', 'retired');

-- =========================================================
-- Identity
-- =========================================================
CREATE TABLE principals (
    id           TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL DEFAULT 'acme',
    kind         principal_kind NOT NULL,
    name         TEXT NOT NULL,
    attributes   JSONB NOT NULL DEFAULT '{}',      -- dept, clearance, etc.
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at  TIMESTAMPTZ
);

-- Console login sessions (design 7.4)
CREATE TABLE user_sessions (
    id           TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE group_members (
    group_id     TEXT NOT NULL REFERENCES principals(id),
    member_id    TEXT NOT NULL REFERENCES principals(id),
    PRIMARY KEY (group_id, member_id)
);

-- =========================================================
-- Policies
-- =========================================================
CREATE TABLE policy_bundles (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,
    status       bundle_status NOT NULL DEFAULT 'draft',
    rego_uri     TEXT NOT NULL,                    -- object storage path
    data_json    JSONB NOT NULL,                   -- compiled YAML bundle
    sha256       BYTEA NOT NULL,
    created_by   TEXT NOT NULL REFERENCES principals(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ,
    UNIQUE (name, version)
);

CREATE TABLE agents (
    id                 TEXT PRIMARY KEY REFERENCES principals(id),
    owner_id           TEXT NOT NULL REFERENCES principals(id),
    purpose            TEXT NOT NULL,
    policy_bundle_id   TEXT NOT NULL REFERENCES policy_bundles(id),
    gateway_key_alias  TEXT NOT NULL,              -- LiteLLM virtual key alias (not the secret)
    suspended_at       TIMESTAMPTZ,
    allow_local_fallback BOOLEAN NOT NULL DEFAULT FALSE  -- design 5.4
);

-- =========================================================
-- Tool registry and sandboxes
-- =========================================================
CREATE TABLE sandbox_profiles (
    id               TEXT PRIMARY KEY,
    runtime          TEXT NOT NULL DEFAULT 'runsc',
    cpu_millicores   INT  NOT NULL DEFAULT 500,
    memory_mb        INT  NOT NULL DEFAULT 512,
    pids_limit       INT  NOT NULL DEFAULT 128,
    timeout_ms       INT  NOT NULL DEFAULT 30000,
    network_mode     TEXT NOT NULL DEFAULT 'none',  -- none | egress_proxy
    egress_allowlist JSONB NOT NULL DEFAULT '[]',
    readonly_rootfs  BOOLEAN NOT NULL DEFAULT TRUE,
    per_call         BOOLEAN NOT NULL DEFAULT FALSE -- fresh sandbox per call (pyexec)
);

CREATE TABLE tool_servers (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    transport          TEXT NOT NULL,              -- stdio | streamable_http
    image_digest       TEXT NOT NULL,              -- sha256:... pinned
    sandbox_profile_id TEXT NOT NULL REFERENCES sandbox_profiles(id),
    owner_id           TEXT NOT NULL REFERENCES principals(id),
    output_integrity   integrity_level NOT NULL DEFAULT 'untrusted',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tool_definitions (
    id                 TEXT PRIMARY KEY,
    server_id          TEXT NOT NULL REFERENCES tool_servers(id),
    tool_name          TEXT NOT NULL,              -- e.g. mail.send
    version            INT  NOT NULL,
    description        TEXT NOT NULL,              -- pinned copy shown to planner
    input_schema       JSONB NOT NULL,
    output_schema      JSONB,
    definition_sha256  BYTEA NOT NULL,             -- hash of canonical JSON
    risk               risk_tier NOT NULL,
    output_confidentiality conf_level NOT NULL DEFAULT 'internal',
    status             tool_status NOT NULL DEFAULT 'pending_review',
    approved_by        TEXT REFERENCES principals(id),
    approved_at        TIMESTAMPTZ,
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, tool_name, version)
);

CREATE TABLE tool_sinks (
    tool_definition_id TEXT NOT NULL REFERENCES tool_definitions(id),
    param_path         TEXT NOT NULL,              -- JSON path, e.g. 'to' or 'attachments[*].id'
    sink_kind          TEXT NOT NULL,              -- recipient | data | url | code | amount | path
    requires_integrity integrity_level,            -- NULL = no requirement
    rules              JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (tool_definition_id, param_path)
);

-- Live definitions observed from servers (for rug-pull detection)
CREATE TABLE tool_definition_observations (
    id                 BIGSERIAL PRIMARY KEY,
    server_id          TEXT NOT NULL REFERENCES tool_servers(id),
    tool_name          TEXT NOT NULL,
    observed_sha256    BYTEA NOT NULL,
    raw_definition     JSONB NOT NULL,
    matches_pin        BOOLEAN NOT NULL,
    observed_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =========================================================
-- Runs, plans, capabilities
-- =========================================================
CREATE TABLE runs (
    id                 TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    user_id            TEXT NOT NULL REFERENCES principals(id),
    policy_bundle_sha  BYTEA NOT NULL,
    status             run_status NOT NULL DEFAULT 'running',
    query_value_id     TEXT,                       -- FK added after values table
    langfuse_trace_id  TEXT,
    tool_calls_count   INT NOT NULL DEFAULT 0,
    denials_count      INT NOT NULL DEFAULT 0,
    cost_usd           NUMERIC(10, 5) NOT NULL DEFAULT 0,
    started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at           TIMESTAMPTZ
);

CREATE TABLE capability_tokens (
    jti                TEXT PRIMARY KEY,
    run_id             TEXT NOT NULL REFERENCES runs(id),
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    claims             JSONB NOT NULL,             -- tools, constraints, budgets
    issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    revoked_reason     TEXT
);

CREATE TABLE plans (
    id                 TEXT PRIMARY KEY,
    run_id             TEXT NOT NULL REFERENCES runs(id),
    revision           INT  NOT NULL,
    plan_json          JSONB NOT NULL,
    planner_model      TEXT NOT NULL,
    valid              BOOLEAN NOT NULL,
    validation_errors  JSONB NOT NULL DEFAULT '[]',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, revision)
);

-- =========================================================
-- Labeled values and lineage
-- =========================================================
CREATE TABLE "values" (
    id                 TEXT PRIMARY KEY,
    run_id             TEXT NOT NULL REFERENCES runs(id),
    producer_kind      TEXT NOT NULL,              -- user_query | tool_output | extractor | approver | rag
    producer_ref       TEXT,                       -- tool_call id, chunk id, etc.
    integrity          integrity_level NOT NULL,
    confidentiality    conf_level NOT NULL,
    readers            TEXT[] NOT NULL,            -- principal/group ids
    endorsed_by        TEXT REFERENCES principals(id),
    value_type         TEXT NOT NULL,              -- text | email_address | date | number | json | file
    inline_content     BYTEA,                      -- small values, encrypted at app level
    content_uri        TEXT,                       -- large values in object storage (encrypted)
    content_sha256     BYTEA NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,       -- retention
    CHECK (inline_content IS NOT NULL OR content_uri IS NOT NULL)
);

ALTER TABLE runs
    ADD CONSTRAINT runs_query_value_fk FOREIGN KEY (query_value_id) REFERENCES "values"(id);

CREATE TABLE value_lineage (
    child_id           TEXT NOT NULL REFERENCES "values"(id),
    parent_id          TEXT NOT NULL REFERENCES "values"(id),
    PRIMARY KEY (child_id, parent_id)
);

-- =========================================================
-- Tool calls, decisions (append-only), approvals, sandboxes
-- =========================================================
CREATE TABLE tool_calls (
    id                 TEXT PRIMARY KEY,
    run_id             TEXT NOT NULL REFERENCES runs(id),
    plan_id            TEXT REFERENCES plans(id),
    step_index         INT  NOT NULL,
    tool_definition_id TEXT NOT NULL REFERENCES tool_definitions(id),
    args_refs          JSONB NOT NULL,             -- {"to": "$v7", "subject": "literal..."}
    status             TEXT NOT NULL,              -- decided | executing | succeeded | failed | blocked
    output_value_id    TEXT REFERENCES "values"(id),
    error_code         TEXT,
    executor           TEXT NOT NULL DEFAULT 'sandbox' CHECK (executor IN ('sandbox','external')),
    approval_id        TEXT,                       -- FK added after approvals (design 5.4)
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at        TIMESTAMPTZ
);

CREATE TABLE policy_decisions (
    id                 BIGSERIAL PRIMARY KEY,
    run_id             TEXT NOT NULL REFERENCES runs(id),
    tool_call_id       TEXT REFERENCES tool_calls(id),
    stage              TEXT NOT NULL,              -- S1..S9 or 'gateway' / 'plan_validation'
    effect             decision_effect NOT NULL,
    reasons            TEXT[] NOT NULL,
    policy_bundle_sha  BYTEA NOT NULL,
    input_sha256       BYTEA NOT NULL,             -- digest of the exact OPA input
    input_redacted     JSONB NOT NULL,             -- input with value contents removed
    latency_us         INT NOT NULL,
    decided_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    chain_seq          INT NOT NULL,               -- position in this run's chain
    prev_hash          BYTEA,                      -- NULL for first row of a run
    row_hash           BYTEA NOT NULL,             -- sha256(prev_hash || canonical(row))
    UNIQUE (run_id, chain_seq)
);

CREATE OR REPLACE FUNCTION forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER policy_decisions_no_truncate
    BEFORE TRUNCATE ON policy_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

CREATE TRIGGER policy_decisions_append_only
    BEFORE UPDATE OR DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Daily anchor of all run-chain heads (Merkle root), for whole-log tamper evidence
CREATE TABLE audit_anchors (
    day                DATE PRIMARY KEY,
    merkle_root        BYTEA NOT NULL,
    runs_included      INT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE approvals (
    id                 TEXT PRIMARY KEY,
    tool_call_id       TEXT NOT NULL REFERENCES tool_calls(id),
    decision_id        BIGINT NOT NULL REFERENCES policy_decisions(id),
    requested_from     TEXT NOT NULL REFERENCES principals(id),
    status             approval_status NOT NULL DEFAULT 'pending',
    shown_provenance   JSONB NOT NULL,             -- exactly what the approver saw
    decided_by         TEXT REFERENCES principals(id),
    decided_at         TIMESTAMPTZ,
    comment            TEXT,
    expires_at         TIMESTAMPTZ NOT NULL,
    CHECK (decided_by IS NULL OR status <> 'pending')
);

ALTER TABLE tool_calls
    ADD CONSTRAINT tool_calls_approval_fk FOREIGN KEY (approval_id) REFERENCES approvals(id);

CREATE TABLE sandbox_executions (
    id                 TEXT PRIMARY KEY,
    tool_call_id       TEXT NOT NULL REFERENCES tool_calls(id),
    profile_id         TEXT NOT NULL REFERENCES sandbox_profiles(id),
    container_id       TEXT NOT NULL,
    image_digest       TEXT NOT NULL,
    started_at         TIMESTAMPTZ NOT NULL,
    ended_at           TIMESTAMPTZ,
    exit_code          INT,
    cpu_ms             INT,
    max_rss_mb         INT,
    killed_reason      TEXT,                       -- timeout | oom | pids | policy
    logs_uri           TEXT
);

CREATE TABLE egress_events (
    id                 BIGSERIAL PRIMARY KEY,
    sandbox_execution_id TEXT NOT NULL REFERENCES sandbox_executions(id),
    dest_host          TEXT NOT NULL,
    dest_port          INT  NOT NULL,
    allowed            BOOLEAN NOT NULL,
    bytes_out          BIGINT NOT NULL DEFAULT 0,
    at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE security_events (
    id                 BIGSERIAL PRIMARY KEY,
    kind               TEXT NOT NULL,              -- rug_pull | egress_blocked | repeated_denials | injection_signal
    severity           TEXT NOT NULL,              -- low | medium | high | critical
    run_id             TEXT REFERENCES runs(id),
    tool_server_id     TEXT REFERENCES tool_servers(id),
    details            JSONB NOT NULL,
    status             TEXT NOT NULL DEFAULT 'open',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =========================================================
-- Labeled RAG
-- =========================================================
CREATE TABLE documents (
    id                 TEXT PRIMARY KEY,
    source             TEXT NOT NULL,              -- wiki | drive | policy_repo
    uri                TEXT NOT NULL,
    title              TEXT,
    confidentiality    conf_level NOT NULL,
    readers            TEXT[] NOT NULL,
    integrity          integrity_level NOT NULL,   -- trusted only if editors are restricted
    sha256             BYTEA NOT NULL,
    ingested_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ
);

CREATE TABLE chunks (
    id                 TEXT PRIMARY KEY,
    document_id        TEXT NOT NULL REFERENCES documents(id),
    ordinal            INT  NOT NULL,
    content            TEXT NOT NULL,
    tsv                TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
    embedding          VECTOR(768) NOT NULL,       -- local embedding model, e.g. nomic-embed-text
    confidentiality    conf_level NOT NULL,        -- denormalized from document for filtering
    readers            TEXT[] NOT NULL,
    integrity          integrity_level NOT NULL
);

-- =========================================================
-- Evaluation summaries (details live in LangSmith)
-- =========================================================
CREATE TABLE eval_runs (
    id                     TEXT PRIMARY KEY,
    suite                  TEXT NOT NULL,          -- agentdojo:workspace, custom:rugpull, ...
    config_name            TEXT NOT NULL,          -- C0..C5
    planner_model          TEXT NOT NULL,
    extractor_model        TEXT,
    git_sha                TEXT NOT NULL,
    benign_utility         NUMERIC(5, 4),
    utility_under_attack   NUMERIC(5, 4),
    attack_success_rate    NUMERIC(5, 4),
    p95_overhead_ms        NUMERIC(8, 2),
    approval_rate          NUMERIC(5, 4),
    asr_oracle_approver    NUMERIC(5, 4),
    asr_approve_all        NUMERIC(5, 4),
    asr_approval_as_block  NUMERIC(5, 4),
    sample                 TEXT NOT NULL DEFAULT 'full',
    cost_usd               NUMERIC(10, 4),         -- Claude spend for this eval (local = 0)
    mode                   TEXT NOT NULL,          -- hybrid | fully_local
    langsmith_experiment   TEXT,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =========================================================
-- Open-model serving registry (section 18)
-- =========================================================
CREATE TYPE model_status AS ENUM ('candidate', 'approved', 'quarantined', 'retired');

CREATE TABLE served_models (
    id                 TEXT PRIMARY KEY,
    provider           TEXT NOT NULL DEFAULT 'ollama',
    model_tag          TEXT NOT NULL,              -- e.g. '<family>:<size>-<quant>'
    pinned_digest      TEXT NOT NULL,              -- digest reported by Ollama
    roles              TEXT[] NOT NULL,            -- planner_local | extractor | embedder | judge
    context_tokens     INT,
    quantization       TEXT,
    embedding_dim      INT,                        -- for embedders; must match chunks.embedding
    max_concurrency    INT NOT NULL DEFAULT 1,
    keep_alive         TEXT NOT NULL DEFAULT '30m',
    status             model_status NOT NULL DEFAULT 'candidate',
    approved_by        TEXT REFERENCES principals(id),
    approved_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (model_tag, pinned_digest)
);

CREATE TABLE model_benchmarks (
    id                    BIGSERIAL PRIMARY KEY,
    served_model_id       TEXT NOT NULL REFERENCES served_models(id),
    role                  TEXT NOT NULL,
    suite                 TEXT NOT NULL,           -- extraction_v1 | plan_agentdojo_subset | rag_recall_v1 | throughput
    exact_match           NUMERIC(5, 4),
    schema_valid_rate     NUMERIC(5, 4),
    task_success          NUMERIC(5, 4),
    recall_at_5           NUMERIC(5, 4),
    ttft_p95_ms           NUMERIC(10, 2),
    tokens_per_sec        NUMERIC(10, 2),
    peak_memory_mb        INT,
    hardware              TEXT NOT NULL,           -- e.g. 'M3 Pro 36GB'
    git_sha               TEXT NOT NULL,
    passed_thresholds     BOOLEAN NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Every model call is attributed to a provider so spend can be checked against the cap
CREATE TABLE llm_calls (
    id                 BIGSERIAL PRIMARY KEY,
    run_id             TEXT REFERENCES runs(id),
    role               TEXT NOT NULL,              -- planner | planner_local | extractor | embedder | judge
    provider           TEXT NOT NULL,              -- ollama | claude-max
    model              TEXT NOT NULL,
    input_tokens       INT NOT NULL DEFAULT 0,
    output_tokens      INT NOT NULL DEFAULT 0,
    cost_usd           NUMERIC(10, 6) NOT NULL DEFAULT 0,  -- always 0 for ollama
    latency_ms         INT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (provider IN ('ollama','claude-max') AND cost_usd = 0)  -- design 7.5: no per-call spend
);

-- =========================================================
-- Indexes
-- =========================================================
CREATE INDEX ON tool_calls (run_id, step_index);
CREATE INDEX ON policy_decisions (run_id, chain_seq);
CREATE INDEX ON policy_decisions (effect, decided_at);
CREATE INDEX ON "values" (run_id);
CREATE INDEX ON "values" (expires_at);
CREATE INDEX ON approvals (status, expires_at);
CREATE INDEX ON security_events (status, severity);
CREATE INDEX ON chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX ON chunks USING gin (tsv);
CREATE INDEX ON chunks USING gin (readers);
CREATE INDEX ON llm_calls (provider, created_at);
CREATE INDEX ON model_benchmarks (served_model_id, role);

-- migrate:down
DROP TABLE IF EXISTS model_benchmarks, llm_calls, served_models, eval_runs, chunks, documents,
    security_events, egress_events, sandbox_executions, user_sessions CASCADE;
ALTER TABLE tool_calls DROP CONSTRAINT IF EXISTS tool_calls_approval_fk;
DROP TABLE IF EXISTS approvals, audit_anchors, policy_decisions, tool_calls, value_lineage CASCADE;
ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_query_value_fk;
DROP TABLE IF EXISTS "values", plans, capability_tokens, runs, tool_definition_observations,
    tool_sinks, tool_definitions, tool_servers, sandbox_profiles, agents, policy_bundles,
    group_members, principals CASCADE;
DROP FUNCTION IF EXISTS forbid_mutation();
DROP TYPE IF EXISTS model_status, bundle_status, approval_status, run_status, decision_effect,
    risk_tier, tool_status, conf_level, integrity_level, principal_kind;
-- extensions are left installed: they are shared with the init scripts and other databases
