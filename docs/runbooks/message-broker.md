# Message broker (run steps)

Every step of a run is a message in a Redis stream (`warden:s:control|plan|tool|extract|notice`,
group `workers`). A message holds a run id and a step number, nothing else. Postgres (`run_steps`) is
the truth: it says who owns a step (lease 30 s, 3 tries). Lost, doubled or late messages are
harmless; the reconciler (every 5 s) publishes `ready` steps again.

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
- Three failed tries: the step is `dead` and its run ends `STEP_FAILED`.
- A run holds 300 s of working time at most (`RUN_TIMEOUT`); approval waits do not count.

## Looking
Admin, Platform page: per stage the waiting and working steps, the limit, how busy it is, the oldest
wait, retries and failed steps. `XINFO GROUPS warden:s:plan` shows the group's pending count.
