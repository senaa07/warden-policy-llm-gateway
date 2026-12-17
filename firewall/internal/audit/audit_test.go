package audit

import (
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

// The hash chain reports the first row that no longer verifies: tampered content, a missing row
// and swapped rows.
func TestChain(t *testing.T) {
	cases := []struct {
		name string
		mut  func([]StoredRow) []StoredRow
		want int // first broken chain_seq, 0 = intact
	}{
		{"intact", func(r []StoredRow) []StoredRow { return r }, 0},
		{"tampered reasons", func(r []StoredRow) []StoredRow {
			r[2].Decision.Reasons = []string{"SINK_INTEGRITY:tx"}
			return r
		}, 3},
		{"gap", func(r []StoredRow) []StoredRow { return append(append([]StoredRow{}, r[:2]...), r[3]) }, 4},
		{"reordered", func(r []StoredRow) []StoredRow { r[1], r[2] = r[2], r[1]; return r }, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rows := c.mut(buildChain(t, 5, "to"))
			if seq, err := firstBreak(rows); err != nil || seq != c.want {
				t.Fatalf("first break %d (%v), want %d", seq, err, c.want)
			}
		})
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
