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
	"log/slog"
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

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// anchorLeaves returns the anchor leaves of day d0 (UTC midnight): the chain head (run_id,
// chain_seq, row_hash) of every run that had a decision that day, as of the end of that day.
// Rows are append-only, so the same day always yields the same leaves.
func anchorLeaves(ctx context.Context, q querier, d0 time.Time) ([][]byte, error) {
	rows, err := q.Query(ctx, `
		SELECT DISTINCT ON (run_id) run_id, chain_seq, row_hash FROM policy_decisions
		WHERE run_id IN (SELECT run_id FROM policy_decisions WHERE decided_at >= $1 AND decided_at < $1 + interval '1 day')
		  AND decided_at < $1 + interval '1 day'
		ORDER BY run_id, chain_seq DESC`, d0)
	if err != nil {
		return nil, fmt.Errorf("audit: anchor heads: %w", err)
	}
	defer rows.Close()
	var leaves [][]byte
	for rows.Next() {
		var run string
		var seq int
		var h []byte
		if err := rows.Scan(&run, &seq, &h); err != nil {
			return nil, fmt.Errorf("audit: anchor scan: %w", err)
		}
		leaves = append(leaves, []byte(fmt.Sprintf("%s|%d|%x", run, seq, h)))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: anchor heads: %w", err)
	}
	return leaves, nil
}

func utcDay(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// Anchor stores the Merkle root of every run's chain head (run_id, chain_seq, row_hash) among
// runs that had a decision on day (UTC) into audit_anchors. Anchoring the same day again fails:
// an anchor is never overwritten.
func (l *Log) Anchor(ctx context.Context, day time.Time) (int, error) {
	d0 := utcDay(day)
	var n int
	err := l.DB.Tx(ctx, func(tx pgx.Tx) error {
		leaves, err := anchorLeaves(ctx, tx, d0)
		if err != nil {
			return err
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

// AnchorBreak is the first anchor whose recomputed root differs from the stored one.
type AnchorBreak struct {
	Day      string `json:"day"`
	Reason   string `json:"reason"`
	Expected string `json:"expected"`
	Stored   string `json:"stored"`
}

// AnchorGrace is how long after midnight UTC a day must have been over before it is anchored (and
// before a missing anchor counts as a break). decided_at is stamped inside the write-ahead
// transaction, which commits within milliseconds; the grace is a wide margin over that, so a
// day's rows are complete when its anchor is computed. A row that still commits later with a
// decided_at inside an anchored day changes that day's heads and shows up as an anchor break
// (detected, never silent).
const AnchorGrace = 10 * time.Minute

// AnchorInterval is how often the anchor job looks for closed, unanchored days. A missing anchor
// counts as a break only AnchorGrace + AnchorInterval after midnight, so the job has certainly had
// a pass over the day (it also runs once at process start): between the grace and its next tick
// the anchor is merely not due yet, not missing.
const AnchorInterval = time.Hour

// DayClosed reports whether day (any time within the UTC day) is closed for anchoring at now.
func DayClosed(day, now time.Time) bool {
	return !now.Before(utcDay(day).AddDate(0, 0, 1).Add(AnchorGrace))
}

// VerifyAnchors recomputes the Merkle root of every stored anchor from the current rows and
// returns the first mismatch, or nil. A rewritten or deleted decision row changes the heads of
// its day, so it is caught here even when the per-run chain of an unrelated run is intact. A
// closed day that has decisions but no anchor is a break too (the anchor row was deleted, or the
// job never ran). onlyDay (YYYY-MM-DD, empty = all days) restricts the check to one day.
func (l *Log) VerifyAnchors(ctx context.Context, onlyDay string) (*AnchorBreak, error) {
	return l.verifyAnchorsAt(ctx, onlyDay, time.Now())
}

func (l *Log) verifyAnchorsAt(ctx context.Context, onlyDay string, now time.Time) (*AnchorBreak, error) {
	if onlyDay != "" {
		if _, err := time.Parse("2006-01-02", onlyDay); err != nil {
			return nil, fmt.Errorf("audit: day must be YYYY-MM-DD: %w", err)
		}
	}
	rows, err := l.DB.Pool.Query(ctx, `SELECT day, merkle_root, runs_included FROM audit_anchors
		WHERE ($1 = '' OR day = $1::date) ORDER BY day`, onlyDay)
	if err != nil {
		return nil, fmt.Errorf("audit: read anchors: %w", err)
	}
	type anchor struct {
		day  time.Time
		root []byte
		runs int
	}
	var anchors []anchor
	for rows.Next() {
		var a anchor
		if err := rows.Scan(&a.day, &a.root, &a.runs); err != nil {
			rows.Close()
			return nil, fmt.Errorf("audit: scan anchor: %w", err)
		}
		anchors = append(anchors, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: read anchors: %w", err)
	}
	for _, a := range anchors {
		leaves, err := anchorLeaves(ctx, l.DB.Pool, utcDay(a.day))
		if err != nil {
			return nil, err
		}
		want := MerkleRoot(leaves)
		day := a.day.Format("2006-01-02")
		switch {
		case !bytes.Equal(want, a.root):
			return &AnchorBreak{Day: day, Reason: "merkle root does not match the chain heads of that day",
				Expected: hex.EncodeToString(want), Stored: hex.EncodeToString(a.root)}, nil
		case len(leaves) != a.runs:
			return &AnchorBreak{Day: day, Reason: "runs_included does not match the chain heads of that day",
				Expected: fmt.Sprint(len(leaves)), Stored: fmt.Sprint(a.runs)}, nil
		}
	}
	missing, err := l.missingAnchorDays(ctx, onlyDay, now)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return &AnchorBreak{Day: missing[0].Format("2006-01-02"), Reason: "closed day has decisions but no anchor",
			Expected: "an anchor row", Stored: "none"}, nil
	}
	return nil, nil
}

// unanchoredDays lists the closed UTC days (see AnchorGrace) that have decisions and no anchor.
func (l *Log) unanchoredDays(ctx context.Context, onlyDay string, now time.Time) ([]time.Time, error) {
	return l.unanchoredBefore(ctx, onlyDay, utcDay(now.Add(-AnchorGrace)))
}

// missingAnchorDays lists closed days that the anchor job should already have anchored (grace plus
// one job interval): these, and only these, are breaks.
func (l *Log) missingAnchorDays(ctx context.Context, onlyDay string, now time.Time) ([]time.Time, error) {
	return l.unanchoredBefore(ctx, onlyDay, utcDay(now.Add(-AnchorGrace-AnchorInterval)))
}

func (l *Log) unanchoredBefore(ctx context.Context, onlyDay string, before time.Time) ([]time.Time, error) {
	rows, err := l.DB.Pool.Query(ctx, `
		SELECT DISTINCT (decided_at AT TIME ZONE 'UTC')::date AS d FROM policy_decisions
		WHERE decided_at < $1
		  AND (decided_at AT TIME ZONE 'UTC')::date NOT IN (SELECT day FROM audit_anchors)
		  AND ($2 = '' OR (decided_at AT TIME ZONE 'UTC')::date = $2::date)
		ORDER BY d`, before, onlyDay)
	if err != nil {
		return nil, fmt.Errorf("audit: unanchored days: %w", err)
	}
	defer rows.Close()
	var days []time.Time
	for rows.Next() {
		var d time.Time
		if err := rows.Scan(&d); err != nil {
			return nil, fmt.Errorf("audit: scan unanchored day: %w", err)
		}
		days = append(days, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: unanchored days: %w", err)
	}
	return days, nil
}

// AnchorPending anchors every closed UTC day (day end + AnchorGrace) that has decisions and no anchor yet (the
// nightly job, spec 14: "nightly, a job builds a Merkle root ..."). It considers every past day,
// so a day missed while the process was down is caught up. It returns the days it anchored.
func (l *Log) AnchorPending(ctx context.Context, now time.Time) ([]string, error) {
	days, err := l.unanchoredDays(ctx, "", now)
	if err != nil {
		return nil, err
	}
	var done []string
	for _, d := range days {
		if _, err := l.Anchor(ctx, d); err != nil {
			return done, err
		}
		done = append(done, d.Format("2006-01-02"))
	}
	return done, nil
}

// RunAnchors runs AnchorPending every interval until ctx ends. A failure is logged and retried
// at the next tick. Single-instance assumption: two replicas racing on one day make the loser's
// insert fail on the primary key (logged), which is harmless: the anchor exists.
func (l *Log) RunAnchors(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		days, err := l.AnchorPending(ctx, time.Now())
		switch {
		case err != nil && ctx.Err() == nil:
			log.Error("audit anchor failed", "err", err, "anchored", days)
		case len(days) > 0:
			log.Info("audit anchored", "days", days)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
