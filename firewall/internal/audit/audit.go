// Package audit is the write-ahead, hash-chained decision log (spec FR-10, design 6.2).
//
// Every decision is a row in policy_decisions. Rows of one run form a chain:
// row_hash = sha256(prev_hash || JCS(row without id and row_hash)). The table rejects UPDATE and
// DELETE by trigger; Verify recomputes the chain and reports the first row that does not match.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/canon"
	"github.com/senaa07/warden/firewall/internal/store"
)

// Decision is one audit row before it is chained.
type Decision struct {
	RunID         string
	ToolCallID    string // "" when the call had no tool_calls row (denied before S2 resolved a tool)
	Stage         string
	Effect        string // allow | allow_redacted | require_approval | deny
	Reasons       []string
	BundleSHA     []byte
	InputSHA256   []byte
	InputRedacted json.RawMessage
	LatencyMicros int
	DecidedAt     time.Time // zero means now
}

// canonical is the hashed form of a row. Field set and names are part of the on-disk format:
// changing them invalidates every existing chain.
type canonical struct {
	RunID         string          `json:"run_id"`
	ToolCallID    *string         `json:"tool_call_id"`
	Stage         string          `json:"stage"`
	Effect        string          `json:"effect"`
	Reasons       []string        `json:"reasons"`
	BundleSHA     string          `json:"policy_bundle_sha"`
	InputSHA256   string          `json:"input_sha256"`
	InputRedacted json.RawMessage `json:"input_redacted"`
	LatencyUS     int             `json:"latency_us"`
	DecidedAt     string          `json:"decided_at"`
	ChainSeq      int             `json:"chain_seq"`
	PrevHash      *string         `json:"prev_hash"`
}

const timeFmt = "2006-01-02T15:04:05.000000Z"

// RowHash computes sha256(prev_hash || JCS(row)). decidedAt must already be UTC and truncated
// to microseconds (the precision Postgres stores).
func RowHash(prev []byte, d Decision, seq int, decidedAt time.Time) ([]byte, error) {
	c := canonical{
		RunID: d.RunID, Stage: d.Stage, Effect: d.Effect, Reasons: d.Reasons,
		BundleSHA: hex.EncodeToString(d.BundleSHA), InputSHA256: hex.EncodeToString(d.InputSHA256),
		InputRedacted: d.InputRedacted, LatencyUS: d.LatencyMicros,
		DecidedAt: decidedAt.UTC().Format(timeFmt), ChainSeq: seq,
	}
	if c.Reasons == nil {
		c.Reasons = []string{}
	}
	if len(c.InputRedacted) == 0 {
		c.InputRedacted = json.RawMessage(`{}`)
	}
	if d.ToolCallID != "" {
		c.ToolCallID = &d.ToolCallID
	}
	if prev != nil {
		p := hex.EncodeToString(prev)
		c.PrevHash = &p
	}
	j, err := canon.JCS(c)
	if err != nil {
		return nil, fmt.Errorf("audit: canonicalize row: %w", err)
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(j)
	return h.Sum(nil), nil
}

// Append inserts d as the next row of its run's chain inside tx and returns the row id. It takes
// the run's advisory lock for the rest of the transaction, so concurrent decisions in one run
// serialize and chain_seq is gap-free.
func Append(ctx context.Context, tx pgx.Tx, d Decision) (int64, error) {
	if d.RunID == "" || d.Stage == "" || d.Effect == "" {
		return 0, errors.New("audit: run_id, stage and effect are required")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, d.RunID); err != nil {
		return 0, fmt.Errorf("audit: lock chain: %w", err)
	}
	var prev []byte
	seq := 0
	err := tx.QueryRow(ctx, `
		SELECT row_hash, chain_seq FROM policy_decisions
		WHERE run_id = $1 ORDER BY chain_seq DESC LIMIT 1`, d.RunID).Scan(&prev, &seq)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("audit: read chain head: %w", err)
	}
	seq++
	at := d.DecidedAt
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC().Truncate(time.Microsecond)
	if d.Reasons == nil {
		d.Reasons = []string{}
	}
	if len(d.InputRedacted) == 0 {
		d.InputRedacted = json.RawMessage(`{}`)
	}
	hash, err := RowHash(prev, d, seq, at)
	if err != nil {
		return 0, err
	}
	var toolCall *string
	if d.ToolCallID != "" {
		toolCall = &d.ToolCallID
	}
	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO policy_decisions (run_id, tool_call_id, stage, effect, reasons, policy_bundle_sha,
		                              input_sha256, input_redacted, latency_us, decided_at, chain_seq, prev_hash, row_hash)
		VALUES ($1,$2,$3,$4::decision_effect,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		d.RunID, toolCall, d.Stage, d.Effect, d.Reasons, d.BundleSHA, d.InputSHA256, []byte(d.InputRedacted),
		d.LatencyMicros, at, seq, prev, hash).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("audit: insert decision: %w", err)
	}
	return id, nil
}

// Break is the first broken row of a chain.
type Break struct {
	RunID    string `json:"run_id"`
	ChainSeq int    `json:"chain_seq"`
	Reason   string `json:"reason"`
	Expected string `json:"expected"`
	Stored   string `json:"stored"`
}

// StoredRow is a row as read back from the table.
type StoredRow struct {
	Decision  Decision
	ChainSeq  int
	PrevHash  []byte
	RowHash   []byte
	DecidedAt time.Time
}

// CheckRow verifies one row against the chain state (the previous row_hash and the expected
// chain_seq) and returns the break, or nil.
func CheckRow(prevHash []byte, wantSeq int, r StoredRow) (*Break, error) {
	mk := func(reason string, exp, got []byte) *Break {
		return &Break{RunID: r.Decision.RunID, ChainSeq: r.ChainSeq, Reason: reason,
			Expected: hex.EncodeToString(exp), Stored: hex.EncodeToString(got)}
	}
	if r.ChainSeq != wantSeq {
		return &Break{RunID: r.Decision.RunID, ChainSeq: r.ChainSeq, Reason: "chain_seq gap or duplicate",
			Expected: fmt.Sprint(wantSeq), Stored: fmt.Sprint(r.ChainSeq)}, nil
	}
	if !bytes.Equal(r.PrevHash, prevHash) {
		return mk("prev_hash does not match the previous row_hash", prevHash, r.PrevHash), nil
	}
	want, err := RowHash(r.PrevHash, r.Decision, r.ChainSeq, r.DecidedAt)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, r.RowHash) {
		return mk("row_hash does not match the row content", want, r.RowHash), nil
	}
	return nil, nil
}

// Log reads and verifies the chain.
type Log struct{ DB *store.DB }

// Verify recomputes the chain of runID (every run when empty) and returns the first broken row,
// or nil when every chain is intact. A broken link is: a gap or duplicate in chain_seq, a
// prev_hash that is not the previous row_hash, or a row_hash that does not match the row.
func (l *Log) Verify(ctx context.Context, runID string) (*Break, error) {
	rows, err := l.DB.Pool.Query(ctx, `
		SELECT run_id, tool_call_id, stage, effect::text, reasons, policy_bundle_sha, input_sha256,
		       input_redacted, latency_us, decided_at, chain_seq, prev_hash, row_hash
		FROM policy_decisions WHERE ($1 = '' OR run_id = $1) ORDER BY run_id, chain_seq`, runID)
	if err != nil {
		return nil, fmt.Errorf("audit: verify read: %w", err)
	}
	defer rows.Close()
	var curRun string
	var wantSeq int
	var prevHash []byte
	for rows.Next() {
		var d Decision
		var tc *string
		var seq int
		var prev, stored []byte
		var at time.Time
		var redacted []byte
		if err := rows.Scan(&d.RunID, &tc, &d.Stage, &d.Effect, &d.Reasons, &d.BundleSHA, &d.InputSHA256,
			&redacted, &d.LatencyMicros, &at, &seq, &prev, &stored); err != nil {
			return nil, fmt.Errorf("audit: verify scan: %w", err)
		}
		d.InputRedacted = redacted
		if tc != nil {
			d.ToolCallID = *tc
		}
		if d.RunID != curRun {
			curRun, wantSeq, prevHash = d.RunID, 0, nil
		}
		wantSeq++
		brk, err := CheckRow(prevHash, wantSeq, StoredRow{Decision: d, ChainSeq: seq, PrevHash: prev, RowHash: stored, DecidedAt: at})
		if err != nil || brk != nil {
			return brk, err
		}
		prevHash = stored
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: verify read: %w", err)
	}
	return nil, nil
}

// MerkleRoot returns the Merkle root of leaves (sorted by the caller). Odd nodes are promoted by
// hashing with themselves; leaf and node hashes are domain-separated.
func MerkleRoot(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		return canon.SHA256(nil)
	}
	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		level[i] = canon.SHA256(append([]byte{0}, l...))
	}
	for len(level) > 1 {
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			j := i + 1
			if j == len(level) {
				j = i
			}
			next = append(next, canon.SHA256(append(append([]byte{1}, level[i]...), level[j]...)))
		}
		level = next
	}
	return level[0]
}

// Anchor stores the Merkle root of every run's chain head (run_id, chain_seq, row_hash) among
// runs that had a decision on day (UTC) into audit_anchors. Anchoring the same day again fails:
// an anchor is never overwritten.
func (l *Log) Anchor(ctx context.Context, day time.Time) (int, error) {
	d0 := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
	var n int
	err := l.DB.Tx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (run_id) run_id, chain_seq, row_hash FROM policy_decisions
			WHERE run_id IN (SELECT run_id FROM policy_decisions WHERE decided_at >= $1 AND decided_at < $1 + interval '1 day')
			  AND decided_at < $1 + interval '1 day'
			ORDER BY run_id, chain_seq DESC`, d0)
		if err != nil {
			return fmt.Errorf("audit: anchor heads: %w", err)
		}
		var leaves [][]byte
		for rows.Next() {
			var run string
			var seq int
			var h []byte
			if err := rows.Scan(&run, &seq, &h); err != nil {
				rows.Close()
				return fmt.Errorf("audit: anchor scan: %w", err)
			}
			leaves = append(leaves, []byte(fmt.Sprintf("%s|%d|%x", run, seq, h)))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("audit: anchor heads: %w", err)
		}
		n = len(leaves)
		if _, err := tx.Exec(ctx, `INSERT INTO audit_anchors (day, merkle_root, runs_included) VALUES ($1,$2,$3)`,
			d0, MerkleRoot(leaves), n); err != nil {
			return fmt.Errorf("audit: store anchor: %w", err)
		}
		return nil
	})
	return n, err
}
