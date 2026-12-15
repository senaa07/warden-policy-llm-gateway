//go:build integration

package audit

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/testenv"
)

func TestConcurrentAppendGapFreeAndTamper(t *testing.T) {
	ctx := context.Background()
	db := testenv.DB(t)
	run := testenv.Run(t, db)
	testenv.PurgeRunAudit(t, db, run)

	const n = 50
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- db.Tx(ctx, func(tx pgx.Tx) error {
				_, err := Append(ctx, tx, Decision{RunID: run, Stage: "S6", Effect: "allow", Reasons: []string{},
					BundleSHA: []byte{1}, InputSHA256: []byte{2}, LatencyMicros: i})
				return err
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var min, max, cnt int
	if err := db.Pool.QueryRow(ctx, `SELECT min(chain_seq), max(chain_seq), count(*) FROM policy_decisions WHERE run_id=$1`, run).Scan(&min, &max, &cnt); err != nil {
		t.Fatal(err)
	}
	if min != 1 || max != n || cnt != n {
		t.Fatalf("chain_seq not gap-free: min=%d max=%d count=%d", min, max, cnt)
	}
	log := &Log{DB: db}
	if brk, err := log.Verify(ctx, run); err != nil || brk != nil {
		t.Fatalf("intact chain: %+v %v", brk, err)
	}

	// UPDATE is rejected by the trigger.
	if _, err := db.Pool.Exec(ctx, `UPDATE policy_decisions SET reasons = ARRAY['X'] WHERE run_id=$1 AND chain_seq=7`, run); err == nil {
		t.Fatal("append-only trigger did not reject UPDATE")
	}
	// A superuser bypassing the trigger changes one byte of reasons: Verify names that row.
	err := db.Tx(ctx, func(tx pgx.Tx) error {
		for _, q := range []string{
			`ALTER TABLE policy_decisions DISABLE TRIGGER policy_decisions_append_only`,
			fmt.Sprintf(`UPDATE policy_decisions SET reasons = ARRAY['SINK_INTEGRITY:to'] WHERE run_id='%s' AND chain_seq=23`, run),
			`ALTER TABLE policy_decisions ENABLE TRIGGER policy_decisions_append_only`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	brk, err := log.Verify(ctx, run)
	if err != nil || brk == nil || brk.ChainSeq != 23 || brk.RunID != run {
		t.Fatalf("tamper not reported at 23: %+v %v", brk, err)
	}
}

func TestAnchor(t *testing.T) {
	ctx := context.Background()
	db := testenv.DB(t)
	run := testenv.Run(t, db)
	testenv.PurgeRunAudit(t, db, run)
	if err := db.Tx(ctx, func(tx pgx.Tx) error {
		_, err := Append(ctx, tx, Decision{RunID: run, Stage: "S6", Effect: "allow", BundleSHA: []byte{1}, InputSHA256: []byte{2},
			DecidedAt: time.Now().UTC().AddDate(0, 0, -700)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// An anchor for a day far in the future covers no runs but is still a valid, unique row.
	day := time.Now().UTC().AddDate(5, 0, 0)
	t.Cleanup(func() { _, _ = db.Pool.Exec(ctx, `DELETE FROM audit_anchors WHERE day=$1`, day.Format("2006-01-02")) })
	log := &Log{DB: db}
	if n, err := log.Anchor(ctx, day); err != nil || n != 0 {
		t.Fatalf("anchor: %d %v", n, err)
	}
	if _, err := log.Anchor(ctx, day); err == nil {
		t.Fatal("second anchor for the same day must fail")
	}
	past := time.Now().UTC().AddDate(0, 0, -700)
	t.Cleanup(func() { _, _ = db.Pool.Exec(ctx, `DELETE FROM audit_anchors WHERE day=$1`, past.Format("2006-01-02")) })
	if n, err := log.Anchor(ctx, past); err != nil || n < 1 {
		t.Fatalf("anchor of the day with our decision: %d %v", n, err)
	}
}

func TestVerifyAnchorsAndAnchorPending(t *testing.T) {
	ctx := context.Background()
	db := testenv.DB(t)
	run := testenv.Run(t, db)
	testenv.PurgeRunAudit(t, db, run)
	// A day far in the past that no other test or real run touches.
	day := time.Now().UTC().AddDate(0, 0, -900)
	dayStr := day.Format("2006-01-02")
	t.Cleanup(func() { _, _ = db.Pool.Exec(ctx, `DELETE FROM audit_anchors WHERE day=$1`, dayStr) })
	var seqs int
	for i := 0; i < 3; i++ {
		if err := db.Tx(ctx, func(tx pgx.Tx) error {
			_, err := Append(ctx, tx, Decision{RunID: run, Stage: "S6", Effect: "allow", BundleSHA: []byte{1}, InputSHA256: []byte{2}, DecidedAt: day.Add(time.Duration(i) * time.Minute)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		seqs++
	}
	log := &Log{DB: db}
	// The nightly job anchors the day (and only days before "now").
	days, err := log.AnchorPending(ctx, day.AddDate(0, 0, 1))
	if err != nil || len(days) != 1 || days[0] != dayStr {
		t.Fatalf("AnchorPending: %v %v", days, err)
	}
	if days, err := log.AnchorPending(ctx, day.AddDate(0, 0, 1)); err != nil || len(days) != 0 {
		t.Fatalf("second AnchorPending must find nothing: %v %v", days, err)
	}
	if brk, err := log.VerifyAnchors(ctx); err != nil || brk != nil {
		t.Fatalf("intact anchors: %+v %v", brk, err)
	}
	// Rewriting the head of the anchored chain (trigger bypassed) changes the day's Merkle root.
	err = db.Tx(ctx, func(tx pgx.Tx) error {
		for _, q := range []string{
			`ALTER TABLE policy_decisions DISABLE TRIGGER policy_decisions_append_only`,
			fmt.Sprintf(`UPDATE policy_decisions SET row_hash = '\x00' WHERE run_id='%s' AND chain_seq=%d`, run, seqs),
			`ALTER TABLE policy_decisions ENABLE TRIGGER policy_decisions_append_only`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	brk, err := log.VerifyAnchors(ctx)
	if err != nil || brk == nil || brk.Day != dayStr {
		t.Fatalf("anchor tamper not reported for %s: %+v %v", dayStr, brk, err)
	}
}
