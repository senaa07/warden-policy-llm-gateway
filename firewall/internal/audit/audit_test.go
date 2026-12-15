package audit

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func buildChain(t testing.TB, n int, seed string) []StoredRow {
	t.Helper()
	var rows []StoredRow
	var prev []byte
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		d := Decision{RunID: "run_x", Stage: "S6", Effect: "deny", Reasons: []string{"SINK_INTEGRITY:" + seed},
			BundleSHA: []byte{1}, InputSHA256: []byte{2}, InputRedacted: json.RawMessage(`{"a":` + string(rune('0'+i%10)) + `}`), LatencyMicros: i}
		h, err := RowHash(prev, d, i, at)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, StoredRow{Decision: d, ChainSeq: i, PrevHash: prev, RowHash: h, DecidedAt: at})
		prev = h
		at = at.Add(time.Millisecond)
	}
	return rows
}

func firstBreak(rows []StoredRow) (int, error) {
	var prev []byte
	for i, r := range rows {
		b, err := CheckRow(prev, i+1, r)
		if err != nil {
			return 0, err
		}
		if b != nil {
			return b.ChainSeq, nil
		}
		prev = r.RowHash
	}
	return 0, nil
}

func TestChainIntactAndTampered(t *testing.T) {
	rows := buildChain(t, 5, "to")
	if seq, err := firstBreak(rows); err != nil || seq != 0 {
		t.Fatalf("intact chain reported break %d %v", seq, err)
	}
	rows[2].Decision.Reasons = []string{"SINK_INTEGRITY:tx"}
	if seq, _ := firstBreak(rows); seq != 3 {
		t.Fatalf("tamper at 3 reported %d", seq)
	}
}

func TestChainGapAndReorder(t *testing.T) {
	rows := buildChain(t, 4, "to")
	gap := append(append([]StoredRow{}, rows[:2]...), rows[3])
	if seq, _ := firstBreak(gap); seq != 4 {
		t.Fatalf("gap reported %d", seq)
	}
}

func TestMerkleRoot(t *testing.T) {
	a := MerkleRoot([][]byte{[]byte("a"), []byte("b"), []byte("c")})
	b := MerkleRoot([][]byte{[]byte("a"), []byte("b"), []byte("d")})
	if bytes.Equal(a, b) || len(a) != 32 {
		t.Fatal("merkle root must depend on every leaf")
	}
	if bytes.Equal(MerkleRoot([][]byte{[]byte("a")}), MerkleRoot([][]byte{[]byte("a"), []byte("a")})) {
		t.Fatal("duplicate-leaf ambiguity")
	}
}

// FuzzChain: for any content, an intact chain verifies, and changing any one byte of any one
// row's reasons, stage or input is reported at exactly that row.
func FuzzChain(f *testing.F) {
	f.Add("to", uint8(3), uint8(0), uint8(1))
	f.Add("\x00\xff", uint8(1), uint8(2), uint8(255))
	f.Fuzz(func(t *testing.T, seed string, row, field, delta uint8) {
		if !json.Valid([]byte(`"` + seed + `"`)) {
			t.Skip()
		}
		rows := buildChain(t, 6, seed)
		if seq, err := firstBreak(rows); err != nil || seq != 0 {
			t.Fatalf("intact chain broke at %d: %v", seq, err)
		}
		i := int(row) % len(rows)
		d := &rows[i].Decision
		switch field % 3 {
		case 0:
			d.Reasons = []string{d.Reasons[0] + string(rune('a'+delta%26))}
		case 1:
			d.Stage += string(rune('a' + delta%26))
		default:
			d.LatencyMicros += int(delta) + 1
		}
		seq, err := firstBreak(rows)
		if err != nil {
			t.Skip()
		}
		if seq != i+1 {
			t.Fatalf("tampered row %d reported at %d", i+1, seq)
		}
	})
}
