# Message broker (run steps)

Every step of a run is a message in a Redis stream (`warden:s:control|plan|tool|extract|notice`,
group `workers`). A message holds a run id and a step number, nothing else. Postgres (`run_steps`) is
the truth: it says who owns a step (lease 30 s, 3 tries). Lost, doubled or late messages are
harmless; the reconciler (every 5 s) publishes `ready` steps again.

A run's steps and LangGraph checkpoints (which hold the question in plain text) are needed only while
it works or waits for an approval. They are deleted when its end is recorded; once a minute the
reconciler deletes what that missed (runs ended over 5 minutes ago, over 1 hour for eval runs).

Several api copies share two limits through Redis. Each copy registers its run capacity in
`warden:api:copies` (15 s expiry, renewed every 5 s, removed on a clean stop); admission allows the
sum of the live copies, or one copy's own share when Redis cannot be read. Plan and extract take a
slot in `warden:model:slots` (`WARDEN_LIMIT_MODEL` holders over all copies, 30 s lease); without
Redis no model step starts. The halving after a busy model server stays per copy.

## First start after this change
1. Redis now runs with `--appendonly yes --appendfsync everysec`. A start with the flag and no
   append-only file begins with an EMPTY dataset (sessions, throttles). So first, on the running
   redis: `docker compose exec redis redis-cli CONFIG SET appendonly yes`, wait until
   `INFO persistence` shows `aof_rewrite_in_progress:0`, then `make up`.
2. `make migrate`: adds `run_steps` and `run_events.step` (only additions, with down parts).
3. At the first start the api deletes the old queue keys by exact name (`warden:q:owner`,
   `warden:q:users`, `warden:q:wake`, `warden:q:u:<user>`). Runs that waited in the old queue are
   still `queued` rows in Postgres and are admitted from there.

## Crash cases
- Api dies during a step: the lease ends, another start of the same step is claimed (`attempts` + 1).
  A tool that only reads is repeated under a new step number; a tool that changes something is
  never sent again: the firewall's record says `done`, `failed` (run ends with its code), or unknown
  (run ends `TOOL_OUTCOME_UNKNOWN`).
- Redis is emptied or down: nothing is lost; the reconciler publishes the steps again when it is back.
- A stop between the firewall's end and the stored status: the repeated step ends the run (`completed` when the answer was
  already shown, otherwise `RUN_INTERRUPTED`). A late step never opens an ended run again.
- `make db-restore` ends every open run and its live steps: a restored run could repeat a call that was already sent.
- Three failed tries: the step is `dead` and its run ends `STEP_FAILED`.
- A run holds 300 s of working time at most (`RUN_TIMEOUT`); approval waits do not count.

## Several copies of the api
- A run's capability token is kept sealed in the main Redis (`warden:cap:<run>`, 10 min), shared by all copies.
- A copy executing a run in process (no broker step) holds `warden:runlive:<run>` (30 s, renewed every 10 s).
- Every copy looks every 15 s: it watches paused runs' approvals, and ends an open run with no live step, no
  lease and no pause that looked so twice, 30 s apart (about 75 s after a crash). Redis unreadable: nothing ends.
- `docker compose --scale api=2` does not work: the api has a fixed core address, so that :8001 is bound
  there only and toolnet cannot reach it. A second copy is a second service with its own address in
  `networks.core.ipv4_address` and `WARDEN_WEB_BIND_HOST`; nginx sends browsers to `api` only.

## Notices and time limits
- Slack approval notices are entries of the stream `warden:notices` (group `notifier`). The notifier
  acknowledges after the post worked, takes over stale entries (15 s) and moves an entry to
  `warden:notices:dead` after 3 deliveries. A notice may repeat, never gets lost. At the first start
  the notifier moves items of the old list `warden:notify` over and deletes that key.
- A run ends `RUN_TIMEOUT` after 1 h of age (approval waits left out) or 300 s of working time
  (every try counts, also failed ones); the reconciler ends it even if its step is never picked up.
- A busy model server (429, 503, timeout) on a plan or extract sends the step back and halves the stage limit.
- The topic check runs as a `plan` step, so it waits for the model slot like a plan. The firewall's label check takes no
  slot: model-serving lets it go ahead of waiting calls (`WARDEN_LITERAL_CLASSIFIER_TIMEOUT`, 20 s).

## Looking
Admin, Platform page: per stage the waiting and working steps, the limit, how busy it is, the oldest
wait, retries and failed steps. `XINFO GROUPS warden:s:plan` shows the group's pending count.

## Capacity: measure, then set the limits
Settings (one place): `WARDEN_LIMIT_CONTROL|PLAN|EXTRACT|TOOL|MODEL` in `env.example` (override in `.env`). The Platform
page shows per stage the limit now, the configured limit, working, waiting and utilisation.

**Measure** (`make capacity`, `make capacity ARGS="--stage plan"`, `ARGS=--dry-run` shows the plan). Needs the stack up,
the gateway keys planner-local, extractor, classifier, embedder and the api service secret (read from the api container,
never from `.env`), the agent `agent:ops-assistant` and user `priya`. The tool and control stages create one test run
(`run_cap...`), start it at the firewall and end it after; its append-only audit rows stay. Synthetic, varied input; the
gateway and firewall are used as normal; Claude is never called. Per stage at 1, 2, 3, 4, 6, 8, 12, 16 ... parallel requests
(at least 8 each, 3 minutes at most) until throughput grows less than 10 %, p95 passes the limit (plan 60 s, extract 30 s,
tool 10 s, control 1 s) or an error appears. Knee = last good level, limit = floor(knee x 0.875), at least 1. Control is
measured by a firewall state read (nearest call without a tool or model); treat its figure as an upper bound.
Tool is measured with one call per run: the first call of a run starts its sandbox (about 2.5 s), later ones take milliseconds.
**Measured 2026-12-19 (M4 Pro, 48 GB):** tool 8 -> limit 7; planner and extractor together 1 -> model budget 1 (the local model
server works on one request at a time: at 2 parallel the throughput is the same and each answer takes twice as long);
control best at 6 -> 5 (short waits on the firewall, so the highest measured throughput counts, not the first knee).
Result: a table, and `docs/capacity/<date>-<machine>.json` (no content, no names).

**Above the model-serving cap.** `served_models.max_concurrency` (and its queue, `MODEL_SERVING_QUEUE_MAX` 16, wait
`MODEL_SERVING_QUEUE_TIMEOUT_S` 30) holds model requests back, so levels above it only queue. For the measurement only,
set `MODEL_SERVING_MEASURE_CONCURRENCY=16` (default off, raises every model's cap) and recreate model-serving, e.g.
`MODEL_SERVING_MEASURE_CONCURRENCY=16 MODEL_SERVING_QUEUE_MAX=64 docker compose up -d model-serving`; afterwards recreate it
without them. Ollama's own parallelism is judged by behaviour (latency climbing), not read.

**Repeat** after a change of model, quantisation, Ollama or machine, a macOS update, or when the Platform page shows
utilisation always near 100 % or the limit halved often.

**Apply** by hand: the script prints `WARDEN_LIMIT_*=n` lines; put them in `.env`, recreate the api. Raise
`max_concurrency` of a served model only through the normal re-approval. Nothing is applied automatically.
