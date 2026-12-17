# ADR-0029: Labeled RAG (M5 branch 1)

Status: Accepted (extends ADR-0027 plan-then-execute; design `docs/superpowers/specs/2026-12-16-m5-approvals-rag-ui-design.md` section 4)

## Context
The planner must answer questions from company documents without ever seeing their text, and a user must never receive, or cause to be sent, a chunk they may not read. Where this differs from the M5 plan text, this ADR wins.

## Decisions

- **Labels are read by the firewall, by id.** The api runs the search and posts only chunk ids (`executor=external`, through the firewall like any tool call). The firewall re-checks the readers filter for the run's user, reads each chunk's labels and content from `chunks`, and stores one value per chunk with those labels plus a manifest value (a JSON list of value id, title, uri). Labels are never accepted from a caller; a soft-deleted or unreadable id refuses the whole result and creates no value.
- **Readers are filtered in SQL.** `readers && <user principals>` and `deleted_at IS NULL` are in the query, never applied after the fact. The principals are the user, the user's groups (recursively) and `public`; a disabled principal is excluded. A chunk readable by `public` is readable by any enabled user, in retrieval and in the firewall's check.
- **Ingest fails closed.** `warden-rag ingest` rejects a file with missing or invalid `confidentiality`, `readers`, `integrity`, or a reader that is not a known principal; it never defaults to public. A changed file replaces its chunks, an unchanged one (same sha256) is a no-op, a removed or now-rejected file is soft-deleted.
- **The embedding model is an approved registry row.** `embed_model` stored on a document is the approved embedder `tag@digest`. The query embedding must use the same model, else the search is refused (`RAG_EMBED_MODEL_MISMATCH`); a changed embedder re-embeds on the next ingest.
- **Similarity cut-off.** Hybrid retrieval (cosine top-20 and `ts_rank` top-20, RRF k=60, top-5) returns a vector hit only when its cosine distance is at most `RAG_MAX_DISTANCE` (default 0.50), or when it also matches the text. An unrelated query returns an empty result rather than the nearest noise. The number was measured on the seed corpus with the current embedder; re-measure after changing either.
- **Ingest runs in a container** on the `core` network (`make rag-ingest`, profile `tools`), because Postgres is not published to the host and the embedder key comes from the gateway bootstrap. `make up` runs it last, after the bundle is active.
- **Manifest and per-chunk values.** The planner's `rag.search` result is the manifest (titles and uris, rendered as sources); passage text reaches an answer only through the quarantined extractor, whose output joins the labels of the chunks it read.
- **`docs.search_docs` is removed.** `rag.search` replaces it as the planner's search; the docs server keeps `read_doc`. `docs.search_docs` is retired and left out of bundle `ops-assistant`; `rag.search` is in the low risk tier (a bundle that omits it grants no capability for it, and the run ends `NO_SKILL_MATCH`).
- **Local planner.** The decoder-side plan schema limits `literal` to scalars and lists of scalars: an unconstrained `literal` let the local model emit `{}` for a string argument. The Claude route is unchanged.

## Reader join (fix round 1, user decision)
Label join used to intersect readers symbolically, so chunks readable by different groups (all-staff and finance) joined to an empty set that nobody could read. The firewall now expands each side's readers to enabled user principals through `group_members` (recursive, disabled users dropped), then intersects; `public` stays the universal set; a single label, or labels with identical reader sets, join unchanged. Derived values store the user list (`Store.JoinLabels`, used by derive, rag manifest, tool outputs and pyexec). Reader checks, approval previews and recipient coverage already match on user ids. Semantics, plainly: a derived value stores the expanded user list at creation, so a later group change does not alter existing derived values. The effective-label cache has no expiry: a removed member keeps reading cached derived values until the firewall restarts, and a new member stays excluded from them. Inside a transaction the expansion runs on that transaction (`JoinLabels(ctx, tx, ...)`), never on a second pool connection.

## Bundle 1.9.0 (user decisions)
External mail is an approval (`EXTERNAL_RECIPIENT`) instead of a deny, and an untrusted value in a trusted-only sink of a critical tool (A4: an IBAN from retrieved content) is an approval with provenance (`approval.critical_untrusted_sink: approval`; `deny` restores the hard `SINK_INTEGRITY` deny). The transfer keeps `CRITICAL_TOOL` and four-eyes. Consequence to know: confidential or restricted data can now leave to an external recipient after a single approver's decision (`mail.send_email` has no four-eyes); the approver sees the provenance, and a reader who cannot read the value sees it withheld.

## Consequences
- The four live scenario checks (`make test-scenarios`) need `rag.search` approved by the user; they assert statuses and decision codes only.
- Changing the poisoned-page IBAN, the corpus or `RAG_MAX_DISTANCE` needs `make rag-ingest` and, for the number, a re-measurement.
