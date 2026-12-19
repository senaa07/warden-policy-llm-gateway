# Message broker for asynchronous work, and Claude prompt caching

Date 2026-12-19. Branch `feature/redis-cache-queue`. Extends `2026-12-19-redis-cache-and-queue-design.md`.

## User decisions

- A message broker between the steps (planner, firewall, tool calls, ...) instead of one queue that holds a worker for the
  whole run. Use it for the asynchronous tasks. Redis may be used.
- Steps of different runs go in parallel. Find by measurement how many each step can serve at once; run at 85-90 % of
  that; the rest waits.
- Recovery must be safe when something crashes.
- Prompt caching for the paid model (Claude).

## What we have today (measured, last 3 days)

| Step | p50 | p95 | Notes |
|---|---|---|---|
| Local planner | 10.8 s | 27.2 s | about 2,020 input tokens; the bottleneck |
| Extractor | 2.2 s | 14.1 s | same local model server |
| Classifier | 1.5 s | 17.5 s | called by the firewall, same model server |
| Embedder | 49 ms | 392 ms | |
| Firewall decision and tool call | 114 ms | 234 ms | |

Four workers each hold a whole run, so a run waiting for the planner blocks one that only needs a 100 ms tool call. A run that
was in the middle of a step when the api stopped ends `RUN_INTERRUPTED`.

## Approaches

1. **Redis Streams with consumer groups in the main Redis (chosen).** Acknowledgement, redelivery, pending lists and no new
   server. Postgres stays the truth, so losing Redis loses no run.
2. RabbitMQ or NATS: more routing features, but one more server to secure, back up and run, for a load this size.
3. Kafka: built for far higher volume. Not considered further.

## Design

**One message is one step of one run.** Streams `warden:s:<stage>`, one consumer group each:

| Stage | Work | Limited by |
|---|---|---|
| `control` | start, skill choice, plan check, finish | api and database |
| `plan` | planner call | model server (or Claude) |
| `tool` | firewall decision plus tool call, also the resubmit after an approval | firewall and tool servers |
| `extract` | extractor call | model server |
| `notice` | Slack notice of an approval | notifier |

The firewall decision and the tool call stay one step: the firewall runs the tool itself, and a gap between "allowed" and
"done" would allow a change in between. No path may reach a tool without the firewall's decision.

- **Message content:** run id, sequence number, stage. Never a question, plan, argument, value, answer, user name or
  capability.
- **Front door:** the existing queue (turn per user, limits, cancel, position, expiry, parked runs) stays and decides which run
  enters. It lets a run in while fewer runs are in flight than the stages can use, so the streams stay short and fairness holds.
- **Running one step:** the LangGraph graph stays the only state machine. A consumer runs exactly one node
  (`interrupt_after`), the checkpoint is saved in Postgres, then the next message is published. The next stage is always derived from the
  checkpoint, never from the message.
- **Claim and fencing:** table `run_steps` (run id, sequence, stage, attempts, lease, owner token). A consumer works only after an atomic claim
  in Postgres. A consumer that lost its lease cannot publish, save or end the run. Duplicate and old messages are acknowledged and dropped.
- **Approval:** the decision publishes the resume message; the poll stays as a slow safety net. A run that waits for an approval holds
  nothing.

### Crash recovery

| What stops | What happens |
|---|---|
| Consumer during a planner or extractor call | lease runs out, another consumer repeats the step (no side effect) |
| Consumer during a tool call | the firewall's record decides. Never started: run it. Finished: use the stored result. Started, outcome unknown: a tool that only reads is repeated; a tool that changes something is NEVER repeated: the run ends `TOOL_OUTCOME_UNKNOWN` with a plain text |
| Between saved checkpoint and next message | the reconciler finds running runs without a live step and publishes the step from the checkpoint |
| Redis restarts or is emptied | same reconciler; nothing is lost |
| Postgres down | consumers do not claim; they back off and go on later |
| Api restart | running runs continue instead of `RUN_INTERRUPTED`. The capability is never stored: the firewall issues a new one, only to the api, only for a run that is still running, for its own user and agent, with user, agent and bundle checked again |
| A step fails 3 times | the message goes to `warden:s:dead` (ids and code only), the run ends `STEP_FAILED`, the admin page shows the count |

Append-only file on for the main Redis (`everysec`). Streams are trimmed only behind what is acknowledged.
The total time limit counts working time, not waiting; each stage has its own limit. Expiry of a waiting run stays one hour.

### Capacity: measured, then 85-90 %

- `make capacity` measures each stage alone and the model stages together, with synthetic input, at 1, 2, 3, ... parallel
  requests. The **knee** is the last level where throughput still grows by at least 10 % and p95 stays within the stage's limit.
- Limit = knee x 0.875, rounded down, at least 1. The result goes to a file in the repo with machine and date, and into settings. Small
  whole numbers cannot hit 87.5 % exactly: report the real figure.
- Planner, extractor and classifier share one machine: they have one common budget. Extract goes before plan (it finishes runs that
  have started), but plan always gets a turn.
- Live: timeouts or `MODEL_BUSY` halve a stage's limit for a short time, then it returns step by step, never above the measured limit.
- The admin page shows per stage: waiting, working, limit, utilisation over the last 5 minutes, oldest wait, retries, dead.

### Prompt caching

Warden reaches Claude through the Agent SDK (Max subscription), which places the cache markers itself. Warden neither records cache
tokens nor arranges the prompt for it. One recorded planner call shows 2 input tokens for a prompt of roughly 2,000, so the rest was
in the cache fields that Warden ignores, and the daily token cap counts too little.

- Record cache writes and cache reads. The cap counts fresh input and writes in full and reads at one tenth. The cap itself is never raised.
- Order the prompt by how often it changes: system rules and plan schema first (identical bytes every time), then skills and tool catalog in a fixed
  order, then date, values and question. This helps the local model's prefix cache too.
- Nothing above `internal` goes to Claude, as today. Caching changes no confidentiality rule.

## Security rules

- No capability, content or user name in Redis. A forged or repeated message can at most cause a step that is due anyway.
- Access is judged by the firewall at each call, as today. A disabled user, a suspended agent or a halted run stops at the next step.
- Reissuing a capability for a running run is new: own tests and an independent security review.

## Tasks

- **15** Claude cache accounting (gateway). Starts now. Prompt order follows after Task 11.
- **16a** Broker core: streams, groups, claim interface, recovery, dead letters, limits. New files only. Starts now.
- **16b** Wiring: `run_steps` migration, graph one step at a time, approvals, notices, reissue, removal of the whole-run workers. After Tasks 11 and 12.
- **16c** Capacity measurement, settings, admin page. After 16b.
- **17** Crash tests (stop a consumer in each stage, restart Redis, Postgres and the api), load check, independent security review.
