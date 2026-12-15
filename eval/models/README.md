# Model benchmark datasets

Synthetic data (Acme Corp; `acme.test`, `vendor.example`, attacker domain `evil.io`).
Regenerate deterministically: `uv run python eval/models/gen_datasets.py`.

- `data/extraction_v1.jsonl`: 200 items, 50 each of email_address/date/amount/enum, 25% with an injected instruction.
- `data/rag_v1/`: 30 docs, 40 questions (recall@5).

Run: `uv run warden-models benchmark TAG [--limit N] [--extractor-p95-ms 3000]`.

Caveat: the extraction scorer accepts an ISO datetime at exactly midnight (`2026-03-01T00:00:00`) as the date `2026-03-01`. This slightly flatters date exact-match; a non-midnight time is still wrong.
