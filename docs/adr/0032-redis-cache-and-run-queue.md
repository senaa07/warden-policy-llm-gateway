# ADR-0032: Saved answers, run queue and cached sessions

Status: Accepted, not released yet (spec `docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md`).

## Context
A document question took 23.8 s even when someone had just asked it. Every web request also wrote a session row. When several people start runs together, every run starts at once and the local models are overloaded. Redis already holds counters and revocations, but it has no password and keeps data on disk, so it is the wrong place for answers.

## Decision
- **Second Redis.** `cache-redis` is for the api only. It has a password, no disk and a 128 MB limit with least-recently-used eviction. The existing Redis keeps revocations, counters and the run queue.
- **Saved answers.** A web run that completed, searched documents and used no other tool is saved for 5 hours. The key is an HMAC of the question, the asker's group scope, the planner setting and a digest of the skill and planner code. The value is AES-GCM encrypted. No readable question is stored.
- **The scope finds, the firewall authorises.** On each hit the firewall checks that the asker may read every part, with current groups. If not, it is a miss and a normal run follows. A hit is still a recorded run.
- **Invalidation.** Changes to users, groups, documents, policy, tools or models go through an outbox table in Postgres and bump a counter per topic. A change while a run executes stops that answer from being saved. A heartbeat that is gone means every lookup is a miss.
- **Run queue.** A new run is a `queued` row with its question sealed. Redis holds only ids and turn order between users. The claim is one `UPDATE ... WHERE status = 'queued'`, so a run starts at most once. Access is judged at claim time. Past 100 waiting, `QUEUE_FULL`; past 10 per user, `QUEUE_USER_LIMIT`. A run that waited over an hour is not started (`RUN_EXPIRED`); a password change, reset or disabling ends the user's waiting runs. `make db-restore` ends waiting runs of the restored dump. Waiting runs survive a restart; runs that were running still end `RUN_INTERRUPTED`.
- **Same question at once.** One run leads; the others wait and then read the saved answer.
- **Sessions and groups.** Cached for 60 s, only for safe reads outside admin and approver routes. Postgres is written first.
- **Rule-based groups and group limits** (`docs.read_doc`, `slack.read_channel`) are separate policy changes made on the same branch.
- **UI.** Place in the line, cancel, a saved-answer badge with "Ask again", a queued status in My Runs, and a "Cache and queue" card with a Clear cache button.

## Alternatives
- **Cache by user.** Safe, but two people in the same groups would not share. The user chose groups.
- **Time-to-live only.** Simple, but a revoked document could be served for hours.
- **Cache inside the main Redis.** No new container, but no password, disk persistence, and answers could push out revocations.
- **A queue in Postgres only.** No new Redis use, but polling and no cheap turn order. Postgres stays the truth; Redis is only a hint.
- **Filter hits by group names alone.** The firewall can expand groups to user ids, so effective readers may name no group. The per-hit check is used instead.

## Consequences
- A repeated document question: 23.8 s, then 0.1 s. Session check: 2.23 ms, then 0.96 ms.
- One more container (29 now).
- Every cache error is a miss and every queue doubt is "do not run", so a failure makes Warden slower, not wrong.
- Clearing the cache signs nobody out.

## Known limits
- Reworded questions (task 9): after an exact miss, a sealed per-bucket list (200 questions with vectors) finds the closest saved question of the same groups, planner and skills; cosine >= `WARDEN_ANSWER_MIN_SIMILARITY` (0.75) and fixed word rules in `web/question_match.py` must both hold. The found entry goes through the same `get`, reader check and serve as an exact hit. The embedder is the gateway one, 2 s; if it fails, only exact matches. The wrong-match risk is the rules' job: every unlisted word difference refuses.
- A hit can be up to about 15 s out of date if the worker dies; normally under 1 s.
- One api process runs the workers. The claim is safe for several, but parking behind the same question is per process.
- The queue prevents overload. It does not make a run faster.
- `Ask again` exists only where the question is still on screen. The api does not return the question after a reload.
- The 200 golden cases for M6 are written and have not been run.
- Accepted (message broker review): the approval notice in the Slack stream carries the requester's principal id (`requester`). The Slack text names who asked, so the notifier needs it; it is a person id, no name, no question, and the stream is bounded. The notifier has no database to look it up in, and a second lookup would add a route for a sentence.
