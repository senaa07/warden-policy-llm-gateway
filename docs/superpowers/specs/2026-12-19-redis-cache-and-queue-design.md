# Redis answer cache and run queue: design

Date: 2026-12-19. Branch: `feature/redis-cache-queue` (from `dev`). The user asked for design and
implementation in one go, with a final check by them before any merge or push.

> **Update, 2026-12-22:** the run queue part of this spec (Redis queue, place in line, four whole-run
> workers) is replaced by `2026-12-19-message-broker-design.md`: waiting runs are rows in Postgres,
> every step is a message in a Redis stream, and users see no place in line. The cache part stands.

## 1. Why

Repeat questions should be fast, many people at once must not overload the firewall and the local
models, and cached data must follow the database.

Measured over 53 local-planner runs (2 days to 2026-12-19, no approvals): mean 13.5 s per run; planner 76 %,
extractor 9 %, tools 1 %. Admin list queries take under 1 ms, so they are not cached.

### Goals
- A repeated company-document question is answered without planner, extractor or tool calls.
- Sharing is by group membership, never by name.
- A database change makes affected entries unusable, normally in under a second.
- At most N runs execute; the rest wait in a fair, bounded queue that survives an api restart.

### Non-goals
- Semantic ("similar question") matching: key collisions are attackable (arXiv 2601.23088).
- Caching inbox, bank, calendar, weather, HR or any tool with effects: Warden cannot see their
  source change.
- Caching literal-classifier results in Redis. The firewall already has an in-process LRU; a
  writable shared store could downgrade a label.
- The service-token API on :8000 and the eval paths: unchanged, no cache, no queue.

### Anti-goals
- A user sees an answer they may not read. A revoked user keeps access because of a cache.
- A run with side effects executes twice.

## 2. Approaches for invalidation
- A. Delete from code after commit: misses scripts and crashes between commit and delete.
- B. Version numbers read from Postgres on each lookup: never stale, one read per question.
- **C. Change queue (chosen by the user):** triggers write an outbox row in the same transaction, a
  worker applies it to Redis. Short delay. Section 4 bounds that delay.

## 3. Two Redis servers

| | `redis` (exists) | `cache-redis` (new) |
|---|---|---|
| Holds | revocations, counters, limits, pub/sub, notices, **run queue** | answers, sessions, groups |
| Eviction | none | `volatile-lru`, `maxmemory 128mb` |
| Persistence | RDB as today | none (`--save "" --appendonly no`) |
| Auth | none (known limitation) | `--requirepass ${CACHE_REDIS_PASSWORD}` |
| Clients | firewall, gateway, api, notifier | api only |

`cache-redis` is on `core`, publishes no host port, and has a healthcheck that does not print the password.
Dev default for the password in `env.example` (project convention). api settings:
`CACHE_REDIS_URL` (empty: caching off). The api never fails because the cache is down: every
cache error is a miss.

## 4. Change queue

Migration: `cache_outbox(id bigserial primary key, topic text not null, created_at timestamptz
default now())`, filled by statement-level AFTER triggers, plus `pg_notify('warden_cache', '')`.

| Topic | Tables |
|---|---|
| `org` | `principals`, `group_members` |
| `documents` | `documents`, `chunks` |
| `policy` | `policy_bundles`, `agents` |
| `tools` | `tool_definitions`, `tool_servers`, `tool_sinks` |
| `models` | `served_models`, `settings` |
| `sessions` | `user_sessions`, only when `revoked_at` changes (never for `last_seen_at`) |

Worker (one asyncio task in the api; a Postgres advisory lock keeps it single across processes):
wakes on NOTIFY or every 1 s; in one transaction reads rows `FOR UPDATE`, `INCR`s `gen:<topic>` for each
distinct topic, deletes the rows, commits. Redis first, then commit: a crash repeats an INCR, which
is harmless. A failed INCR rolls back, so the rows are retried.

**Generations.** Each entry stores the generation of every topic it depends on. `get` reads the
entry, the generations and the heartbeat in one `MGET`, and is a hit only if all generations match.
`INCR` on a topic therefore invalidates every dependent entry at once; old entries expire by TTL.
Generation keys have no TTL, so `volatile-lru` never evicts them. Missing generation: miss. After
a flush the worker seeds each with a random 48-bit number, so an old value never comes back.

**No stale save.** A run captures the generations before it reads any data, and the save is a Lua
script that writes only if they are unchanged and the heartbeat exists.

**Heartbeat.** `cache:live` has a 15 s TTL and is renewed every 5 s, only after a drain that left the
outbox empty or no row older than 5 s. Worker dead or behind: the key expires, every lookup is a
miss and Postgres is used. So the staleness bound is about 15 s, normally under 1 s.

**Direct bump.** Admin user changes, policy activation, tool approval and logout also bump their
topic right after commit (best effort). The outbox row remains the guarantee.

## 5. Saved answers (5 h)

**Key:** `ans:` + HMAC-SHA256 over: normalised query (NFKC, whitespace collapsed, case kept), scope,
planner setting, digest of the skill files, the planner and extractor code and `RAG_MAX_DISTANCE`, schema version. The HMAC key and the AES key come from the api's
service secret by HKDF with distinct labels. No readable question in Redis.

**Scope:** sorted enabled group ids plus `public`. Always groups, never a person (user decision
2026-12-19).

**Value:** AES-256-GCM (key name as associated data) of `{origin_run, created_at, parts}`. A part is
a value id, or the planner's literal text. No document text.

**Topics:** `org`, `documents`, `policy`, `tools`, `models`.

**Saved only if all hold:** web run; `completed`; non-empty answer; no approval; at least one
`rag.search` ran and no other tool did, each found at least one document, and the plan that ran has no
`if_enum` or `for_each`; no referenced value is readable by the asker alone. Anything
unclear: not saved. "My access" answers are personal and need no model (about 20 ms), so they are
never saved.

**The scope finds, the firewall authorises** (amended 2026-12-19). The firewall expands groups to
user ids when an answer joins chunks with different readers, so effective readers may name no group. The
key scope therefore only locates an entry. On each hit the live effective readers of every
referenced value must contain the viewer (by id, current group or public); if one does not, the lookup is a
miss and a normal run follows. No label or firewall rule changes.

**Hit:** still a recorded run. New `runs` row with `cached_from = <origin run>`; `firewall.start_run`
(checks agent, bundle, stores the question); each referenced value's live effective readers must contain
the user, judged with their *current* Postgres groups; literals are stored again with `derive` from this run's question (so this
user may read them); `answer` and `run_ended` events; `end_run`. No skills, planner, extractor or
tool. Any failure before the answer event (or a timeout of the lookup and hit, 30 s) continues the same
run as a normal run: the `RunStart` already obtained is given to the graph, `cached_from` is cleared (also
when the timeout fires inside the firewall's start), nothing of the saved answer was shown. The 30 s timeout
is switched off just before the answer event, which has its own bound (10 s): a run is never run again after
its answer event may be stored, so there is no second answer event. If the firewall start itself succeeded but its reply was lost, that run cannot
be recovered (a start is single-use) and ends failed. Failure after the answer event ends the run failed. Opening an answer still goes through the firewall's reader check.

**Reworded questions** (task 9). On an exact miss, `sim:<mac>` (the key's parts except the question, HMACed
with its own purpose) lists the last 200 saved questions of the bucket as sealed elements (answer key, question,
float32 vector). The candidates must pass the fixed rules (`web/question_match.py`: all non-filler words, digits
and symbols equal, in order) and have cosine >= `WARDEN_ANSWER_MIN_SIMILARITY` (0.75; above 1 turns it off).
The best three are tried through `AnswerCache.get`, `refs_allowed` and `_serve`: the index authorises nothing.
The vector is the gateway embedder's (2 s, once per run, only when a stored question passes the rules; the save
embeds after the answer event). Embedder or index errors mean exact matching only.

**Ask again:** `POST /api/v1/runs {query, fresh: true}` skips the lookup, deletes the old entry when the run
starts and saves the new answer if it qualifies.

## 6. Run queue

**States.** New `run_status` value `queued`. Postgres is the truth; Redis (main) holds ids and order.
`runs.queued_query bytea` holds the question, AES-GCM sealed with the run id as associated data,
and is set to NULL on claim and on any end. `runs.queued_at timestamptz`.

**Order.** Redis: a list of users with waiting runs and one list of run ids per user. Lua `enqueue`
checks the total and pushes; Lua `dequeue` takes the next user, pops one id and puts the user at the
back if more remain. 100 waiting by default (`WARDEN_QUEUE_MAX`); above it 503 `QUEUE_FULL`, and no
run row is left open. One user may have 10 waiting (`WARDEN_QUEUE_MAX_PER_USER`, parked runs count),
decided in the same Lua script; above it 429 `QUEUE_USER_LIMIT`. Reconcile and a parked run rejoining are
never refused by it (a lowered limit loses no run). Redis down: 503 `QUEUE_UNAVAILABLE`.

**Claim.** `UPDATE runs SET status='running' ... WHERE id=$1 AND status='queued' RETURNING` is the
only way to start, so a duplicate id in Redis is harmless and a run starts at most once. The claim
re-reads the user (enabled?), the active bundle and the capability tools: access is judged when the
run starts. Workers: `WARDEN_RUN_WORKERS` (4). A run that waited longer than `WARDEN_QUEUE_MAX_WAIT_S`
(3600, database clock against `queued_at`, judged in the same statement) is not started: it ends failed
`RUN_EXPIRED`, the question is wiped and `run_ended` is emitted. A parked run follows the same rule.

**Restart.** Queued rows missing from Redis are pushed back in `queued_at` order at startup and every 10 s.
Runs that were `running` still end `RUN_INTERRUPTED`: never repeated. Paused runs are unchanged.

**Same question at the same time.** The first run takes `lead:<answer key>` (SET NX, 330 s, value = run id).
Others with the same key are parked only while the run named in the lead is `running` in Postgres (a lead
of a dead process is released, not obeyed): still `queued`, holding no worker, counted in the limit. When the
leader ends, or its plan contains a tool other than `rag.search`, the lead is released (compare and
delete): parked runs look in the cache, and are served or join the queue. A `fresh` run never parks.
Two identical questions at the same instant: the key is taken in process, without an await between check and
set, by the first run to reach it; it holds it only until its decision (served, took the lead, or runs without
one), and the other run parks meanwhile. A restart turns parked runs into ordinary queued runs.

**Position.** `GET /api/v1/runs/{id}` returns `queue_position` (1-based, following the turn order)
while queued and only to those who may see the run.

A waiting user may cancel: `POST /api/v1/runs/{id}/cancel`, owner only, `queued` only, ends it
`RUN_CANCELLED`. The same end (question wiped, off the queue and the parked set) comes, in the same
transaction, to every waiting run of a user whose password is reset by an admin or changed by the user
(both revoke the sessions) and of a user who is disabled. The text for the code is neutral.

**Restore.** `make db-restore` ends every `queued` run of the restored database (failed `RUN_INTERRUPTED`,
question wiped) when the dump has the column; a failure there exits non-zero and says not to run `make up`.

## 7. Sessions and groups (60 s)
- `sess:<session hash>` -> principal, roles, absolute expiry. Topics `sessions`, `org`. TTL is the smaller
  of 60 s and the time left. Used only for safe methods outside admin and approver routes; every
  other request runs `touch_session` as today. `last_seen_at` is then at most 60 s behind.
- `prin:<user id>` -> enabled groups. Topic `org`. Used for the answer key and display only. The
  firewall, `rag.search` and the hit check of section 5 read Postgres.
- Writes go to Postgres first, then Redis. Writing a role change to Redis first could lose it in a
  crash, or leave revoked access in place.
- The streams' `session_alive` check stays on Postgres.
- Decided in Task 4: `prin:<user id>` is read only for display (`GET /session` returns `groups`). The answer key
  (`build_ctx`) keeps reading Postgres: it takes its snapshot first and the groups after, and a cached
  group list older than the snapshot would key the run on a scope the snapshot never covered.
- Only routes that use `cached_user` (opt-in, `web/deps.py`) may be answered from `sess:`; today that is
  `GET /session`. `current_user`, `csrf_checked` and `require_role` always touch Postgres, so a new
  route, any write and any route that reads `user.roles` is strict by default.

## 8. API and UI
- `POST /runs` accepts `fresh`; errors `QUEUE_FULL`, `QUEUE_USER_LIMIT` (429), `QUEUE_UNAVAILABLE`.
  Policy activation answers 422 `POLICY_UNKNOWN_GROUP` for a bundle naming a group that does not exist.
- `GET /runs/{id}`: adds `queue_position`, `cached` (bool) and `cached_at`. The origin run id is never
  returned: it belongs to another user. The list adds `cached`.
- `GET /admin/cache`: enabled, worker healthy, outbox rows, entries, memory, hits and misses,
  running, waiting, parked, limits. `POST /admin/cache/clear` (admin, CSRF, audited) bumps all topics.
- UI: "You are number N in the queue" with Cancel; a "Saved answer, 12 minutes ago" badge with "Ask
  again"; a fixed busy message; `queued` in My Runs; a cache and queue card on the admin Platform page.

Main Redis clients have a 3 s connect and 10 s read timeout (`main_redis`): the queue's BLPOP (2 s) and the
event stream's `get_message(timeout=...)` wait on purpose and are shorter or give their own timeout.

## 9. Security rules
- No question, answer, argument or password in logs, traces, Redis key names or admin output.
- Redis values are decrypted and schema-checked; anything invalid is a miss and is deleted.
- Cached roles never authorise an admin or approver action, or any write.
- Trace: tag `cached` on hits; `origin_run` is not exposed to users.

## 10. Testing (few, consolidated)
Extend existing files where they fit. Must be proven: two users with the same groups share, different
groups do not; a document or group change invalidates; a change during a run prevents the save; worker stopped
means misses; a poisoned entry is a miss; email runs are never saved; 12 parallel claims start a run
once; turn order; queue full; restart keeps waiting runs; revoked session is refused at once.
Live: repeat a document question as two finance users and as one outsider, and time it.

## 11. Known limits
- A hit can be up to about 15 s stale if the worker dies, normally under 1 s.
- One api process runs the workers. The claim is safe for several; parking is per process.
- The queue prevents overload; it does not make a run faster.
