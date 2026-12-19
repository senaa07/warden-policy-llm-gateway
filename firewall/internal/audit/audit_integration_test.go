//go:build integration

package audit

import (
	"bytes"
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

// Daily anchors are unique per day, verify against the chain, and the Merkle root depends on every leaf.
func TestAnchorAndVerify(t *testing.T) {
	t.Run("anchor a day once", func(t *testing.T) {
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
		testenv.PurgeAnchor(t, db, day.Format("2006-01-02"))
		log := &Log{DB: db}
		if n, err := log.Anchor(ctx, day); err != nil || n != 0 {
			t.Fatalf("anchor: %d %v", n, err)
		}
		if _, err := log.Anchor(ctx, day); err == nil {
			t.Fatal("second anchor for the same day must fail")
		}
		past := time.Now().UTC().AddDate(0, 0, -700)
		testenv.PurgeAnchor(t, db, past.Format("2006-01-02"))
		if n, err := log.Anchor(ctx, past); err != nil || n < 1 {
			t.Fatalf("anchor of the day with our decision: %d %v", n, err)
		}
	})

	// Every assertion is scoped to this test's own day (-900 days), so tamper tests elsewhere in the
	// shared database cannot make it flaky.
	t.Run("verify anchors and anchor pending", func(t *testing.T) {
		ctx := context.Background()
		db := testenv.DB(t)
		run := testenv.Run(t, db)
		testenv.PurgeRunAudit(t, db, run)
		day := time.Now().UTC().AddDate(0, 0, -900)
		dayStr := day.Format("2006-01-02")
		testenv.PurgeAnchor(t, db, dayStr)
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
		midnight := utcDay(day).AddDate(0, 0, 1)

		// Inside the grace window the day is not closed: not anchored, and not yet a missing anchor.
		if days, err := log.AnchorPending(ctx, midnight.Add(AnchorGrace-time.Minute)); err != nil || containsDay(days, dayStr) {
			t.Fatalf("anchored a day inside the grace window: %v %v", days, err)
		}
		if brk, err := log.verifyAnchorsAt(ctx, dayStr, midnight.Add(AnchorGrace-time.Minute)); err != nil || brk != nil {
			t.Fatalf("missing anchor inside the grace window: %+v %v", brk, err)
		}
		// After the grace the anchor is due but the job may not have ticked yet: still not a break.
		if brk, err := log.verifyAnchorsAt(ctx, dayStr, midnight.Add(AnchorGrace+AnchorInterval-time.Minute)); err != nil || brk != nil {
			t.Fatalf("due-but-not-yet-overdue anchor reported as missing: %+v %v", brk, err)
		}
		// One full job interval after the grace the job has had its chance: a missing anchor is a break.
		brk, err := log.verifyAnchorsAt(ctx, dayStr, midnight.Add(AnchorGrace+AnchorInterval))
		if err != nil || brk == nil || brk.Day != dayStr || brk.Stored != "none" {
			t.Fatalf("missing anchor not reported: %+v %v", brk, err)
		}
		// The nightly job anchors it.
		if days, err := log.AnchorPending(ctx, midnight.Add(AnchorGrace)); err != nil || !containsDay(days, dayStr) {
			t.Fatalf("AnchorPending: %v %v", days, err)
		}
		if days, err := log.AnchorPending(ctx, midnight.Add(AnchorGrace)); err != nil || containsDay(days, dayStr) {
			t.Fatalf("second AnchorPending re-anchored: %v %v", days, err)
		}
		if brk, err := log.verifyAnchorsAt(ctx, dayStr, midnight.Add(AnchorGrace)); err != nil || brk != nil {
			t.Fatalf("intact anchor: %+v %v", brk, err)
		}
		if _, err := log.Anchor(ctx, day); err == nil {
			t.Fatal("re-anchoring an existing day must be refused")
		}

		// The anchor table is append-only: UPDATE, DELETE and TRUNCATE are rejected.
		for _, q := range []string{
			`UPDATE audit_anchors SET merkle_root = '\x00' WHERE day = '` + dayStr + `'`,
			`DELETE FROM audit_anchors WHERE day = '` + dayStr + `'`,
			`TRUNCATE audit_anchors`,
		} {
			if _, err := db.Pool.Exec(ctx, q); err == nil {
				t.Fatalf("append-only trigger did not reject: %s", q)
			}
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
		brk, err = log.verifyAnchorsAt(ctx, dayStr, midnight.Add(AnchorGrace))
		if err != nil || brk == nil || brk.Day != dayStr || brk.Reason == "closed day has decisions but no anchor" {
			t.Fatalf("anchor tamper not reported for %s: %+v %v", dayStr, brk, err)
		}
	})

	t.Run("merkle root", func(t *testing.T) {
		a := MerkleRoot([][]byte{[]byte("a"), []byte("b"), []byte("c")})
		b := MerkleRoot([][]byte{[]byte("a"), []byte("b"), []byte("d")})
		if bytes.Equal(a, b) || len(a) != 32 {
			t.Fatal("merkle root must depend on every leaf")
		}
		if bytes.Equal(MerkleRoot([][]byte{[]byte("a")}), MerkleRoot([][]byte{[]byte("a"), []byte("a")})) {
			t.Fatal("duplicate-leaf ambiguity")
		}
	})
}

func containsDay(days []string, d string) bool {
	for _, x := range days {
		if x == d {
			return true
		}
	}
	return false
}
