//go:build integration

package values_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

const testKey = "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M="

func newStore(t *testing.T) (*values.Store, *store.DB, string) {
	t.Helper()
	db := testenv.DB(t)
	s, err := values.New(db, testenv.S3Bucket(t, "warden-values"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, db, testenv.Run(t, db)
}

func put(t *testing.T, s *values.Store, db *store.DB, v values.NewValue) string {
	t.Helper()
	var id string
	err := db.Tx(context.Background(), func(tx pgx.Tx) error {
		var err error
		id, err = s.Put(context.Background(), tx, v)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func base(run string) values.NewValue {
	return values.NewValue{RunID: run, ProducerKind: "tool_output", ValueType: "text", Content: []byte("hello secret"),
		Label: values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}}}
}

// Values are encrypted at rest (inline and object store), tampering is detected, and a ciphertext is bound to its row.
func TestValueRoundTripAndAtRest(t *testing.T) {
	t.Run("inline value round trip and retention", func(t *testing.T) {
		s, db, run := newStore(t)
		id := put(t, s, db, base(run))
		if !strings.HasPrefix(id, "v_") || len(id) != 28 {
			t.Fatalf("id %q", id)
		}
		got, err := s.Content(t.Context(), id)
		if err != nil || string(got) != "hello secret" {
			t.Fatalf("content %q %v", got, err)
		}
		meta, err := s.Meta(t.Context(), id)
		if err != nil || meta.ContentLen == nil || *meta.ContentLen != int64(len("hello secret")) {
			t.Fatalf("content_len %v %v", meta.ContentLen, err)
		}
		var raw []byte
		if err := db.Pool.QueryRow(t.Context(), `SELECT inline_content FROM "values" WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("secret")) {
			t.Fatal("plaintext stored in row")
		}
		var days float64
		if err := db.Pool.QueryRow(t.Context(), `SELECT extract(epoch FROM expires_at-created_at)/86400 FROM "values" WHERE id=$1`, id).Scan(&days); err != nil || int(days+0.5) != 30 {
			t.Fatalf("retention days %v %v", days, err)
		}
	})

	t.Run("large value goes to the object store, encrypted", func(t *testing.T) {
		s, db, run := newStore(t)
		v := base(run)
		v.Content = bytes.Repeat([]byte("A"), values.InlineMax+1)
		id := put(t, s, db, v)
		var inline []byte
		var uri *string
		if err := db.Pool.QueryRow(t.Context(), `SELECT inline_content, content_uri FROM "values" WHERE id=$1`, id).Scan(&inline, &uri); err != nil {
			t.Fatal(err)
		}
		if inline != nil || uri == nil || *uri != "values/"+run+"/"+id {
			t.Fatalf("inline=%v uri=%v", inline != nil, uri)
		}
		blob, err := testenv.S3Bucket(t, "warden-values").Get(t.Context(), *uri)
		if err != nil || bytes.Contains(blob, []byte("AAAAAAAA")) {
			t.Fatalf("object not encrypted: %v", err)
		}
		got, err := s.Content(t.Context(), id)
		if err != nil || !bytes.Equal(got, v.Content) {
			t.Fatalf("round trip: %v", err)
		}
		if m, err := s.Meta(t.Context(), id); err != nil || m.ContentLen == nil || *m.ContentLen != int64(len(v.Content)) {
			t.Fatalf("large content_len %v %v", m.ContentLen, err)
		}
		// Tampered object: flip a byte.
		blob[len(blob)-1] ^= 1
		if err := testenv.S3Bucket(t, "warden-values").Put(t.Context(), *uri, blob); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Content(t.Context(), id); !errors.Is(err, values.ErrCorrupt) {
			t.Fatalf("want ErrCorrupt, got %v", err)
		}
	})

	t.Run("tampered inline ciphertext", func(t *testing.T) {
		s, db, run := newStore(t)
		id := put(t, s, db, base(run))
		if _, err := db.Pool.Exec(t.Context(), `UPDATE "values" SET inline_content = set_byte(inline_content, 20, get_byte(inline_content, 20) # 1) WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Content(t.Context(), id); !errors.Is(err, values.ErrCorrupt) || got != nil {
			t.Fatalf("want ErrCorrupt, got %q %v", got, err)
		}
	})

	t.Run("ciphertext bound to row", func(t *testing.T) {
		s, db, run := newStore(t)
		a := put(t, s, db, base(run))
		other := base(run)
		other.Content = []byte("other")
		b := put(t, s, db, other)
		if _, err := db.Pool.Exec(t.Context(), `UPDATE "values" SET inline_content=(SELECT inline_content FROM "values" WHERE id=$1) WHERE id=$2`, a, b); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Content(t.Context(), b); !errors.Is(err, values.ErrCorrupt) {
			t.Fatalf("swapped ciphertext accepted: %v", err)
		}
	})
}

// The effective label follows lineage; callers cannot launder labels through parents or the endorsed column; a label-change signal drops the cache.
func TestEffectiveLabelLineage(t *testing.T) {
	t.Run("closure over parents", func(t *testing.T) {
		s, db, run := newStore(t)
		untrustedConf := base(run)
		untrustedConf.Label = values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{"alice", "bob"}}
		p1 := put(t, s, db, untrustedConf)
		p2 := put(t, s, db, base(run))
		mid := base(run)
		mid.Parents = []string{p1, p2}
		mid.Label = values.Join(untrustedConf.Label, base(run).Label)
		m := put(t, s, db, mid)
		// A "laundered" grandchild stored with a clean own label still inherits via lineage.
		leaf := base(run)
		leaf.Parents = []string{m}
		l := put(t, s, db, leaf)
		got, err := s.Effective(t.Context(), l)
		if err != nil {
			t.Fatal(err)
		}
		if got.Integrity != values.Untrusted || got.Confidentiality != values.ConfConfidential || !slices.Equal(got.Readers, []string{"alice", "bob"}) {
			t.Fatalf("effective %+v", got)
		}
		again, _ := s.Effective(t.Context(), l) // cached
		again.Readers[0] = "mutated"
		if third, _ := s.Effective(t.Context(), l); third.Readers[0] != "alice" {
			t.Fatal("cache aliased")
		}
		if _, err := s.Effective(t.Context(), "v_missing"); !errors.Is(err, values.ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
		meta, err := s.Meta(t.Context(), m)
		if err != nil || !slices.Equal(meta.Parents, []string{p1, p2}) && !slices.Equal(meta.Parents, []string{p2, p1}) {
			t.Fatalf("meta %+v %v", meta, err)
		}
	})

	t.Run("foreign run parent rejected", func(t *testing.T) {
		s, db, run := newStore(t)
		other := testenv.Run(t, db)
		p := put(t, s, db, base(other))
		v := base(run)
		v.Parents = []string{p}
		err := db.Tx(t.Context(), func(tx pgx.Tx) error { _, err := s.Put(t.Context(), tx, v); return err })
		if !errors.Is(err, values.ErrParentNotFound) {
			t.Fatalf("want ErrParentNotFound, got %v", err)
		}
	})

	t.Run("endorsed_by column never endorses", func(t *testing.T) {
		s, db, run := newStore(t)
		id := put(t, s, db, base(run))
		if _, err := db.Pool.Exec(t.Context(), `UPDATE "values" SET endorsed_by='sec' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		child := base(run)
		child.Parents = []string{id}
		c := put(t, s, db, child)
		for _, v := range []string{id, c} {
			l, err := s.Effective(t.Context(), v)
			if err != nil || l.Endorsed {
				t.Fatalf("effective endorsed=%v err=%v", l.Endorsed, err)
			}
		}
		if m, err := s.Meta(t.Context(), id); err != nil || m.Label.Endorsed {
			t.Fatalf("meta endorsed=%v err=%v", m.Label.Endorsed, err)
		}
	})

	t.Run("label change signal drops the cache", func(t *testing.T) {
		s, db, run := newStore(t)
		ctx := t.Context()
		rdb := testenv.Redis(t)
		member := "zz-member-" + strings.ToLower(fmt.Sprint(time.Now().UnixNano()))
		if _, err := db.Pool.Exec(ctx, `INSERT INTO principals (id, kind, name) VALUES ($1, 'user', $1)`, member); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.Pool.Exec(context.Background(), `DELETE FROM group_members WHERE member_id = $1`, member)
			_, _ = db.Pool.Exec(context.Background(), `DELETE FROM principals WHERE id = $1`, member)
		})
		if _, err := db.Pool.Exec(ctx, `INSERT INTO group_members (group_id, member_id) VALUES ('group:finance', $1), ('group:all-staff', $1)`, member); err != nil {
			t.Fatal(err)
		}
		a, b := base(run), base(run)
		a.Label = values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{"group:all-staff"}}
		b.Label = values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{"group:finance"}}
		pa, pb := put(t, s, db, a), put(t, s, db, b)
		child := base(run)
		child.Parents = []string{pa, pb}
		cid := put(t, s, db, child)
		before, err := s.Effective(ctx, cid)
		if err != nil || !slices.Contains(before.Readers, member) {
			t.Fatalf("member should read: %v %v", before.Readers, err)
		}
		if _, err := db.Pool.Exec(ctx, `DELETE FROM group_members WHERE member_id = $1`, member); err != nil {
			t.Fatal(err)
		}
		// the change queue (a trigger on group_members and principals) is noticed without any signal
		if now, _ := s.Effective(ctx, cid); slices.Contains(now.Readers, member) {
			t.Fatal("the removed member still reads: the label cache missed the change")
		}
		lctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go s.ListenLabelChanges(lctx, rdb, slog.New(slog.DiscardHandler))
		deadline := time.Now().Add(5 * time.Second)
		for {
			if err := values.PublishLabelChange(ctx, rdb); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			got, err := s.Effective(ctx, cid)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(got.Readers, member) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("cache not dropped after publish: %v", got.Readers)
			}
		}
	})
}

// Expired and vanished values read as not found; an object store failure leaves no row.
func TestExpiryAndObjectStoreFailure(t *testing.T) {
	t.Run("expired and missing object", func(t *testing.T) {
		s, db, run := newStore(t)
		id := put(t, s, db, base(run))
		if _, err := db.Pool.Exec(t.Context(), `UPDATE "values" SET expires_at = now() - interval '1 second' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Content(t.Context(), id); !errors.Is(err, values.ErrExpired) {
			t.Fatalf("expired: %v", err)
		}
		// Large value whose object disappeared.
		if _, err := db.Pool.Exec(t.Context(), `INSERT INTO "values" (id, run_id, producer_kind, integrity, confidentiality, readers, value_type, content_uri, content_sha256, expires_at, content_len)
			VALUES ($1,$2,'tool_output','trusted','public','{public}','text','values/`+run+`/gone','\x00', now()+interval '1 day', 1)`, "v_gone"+run, run); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Content(t.Context(), "v_gone"+run); !errors.Is(err, values.ErrNotFound) {
			t.Fatalf("missing object: %v", err)
		}
	})

	t.Run("object store failure leaves no row", func(t *testing.T) {
		_, db, run := newStore(t)
		s, err := values.New(db, failingObjects{}, testKey)
		if err != nil {
			t.Fatal(err)
		}
		v := base(run)
		v.Content = bytes.Repeat([]byte("A"), values.InlineMax+1)
		if _, err := s.Create(t.Context(), v); err == nil {
			t.Fatal("want error")
		}
		var n int
		if err := db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM "values" WHERE run_id=$1`, run).Scan(&n); err != nil || n != 0 {
			t.Fatalf("rows=%d err=%v", n, err)
		}
	})
}

type failingObjects struct{}

func (failingObjects) Put(context.Context, string, []byte) error { return errors.New("s3 down") }
func (failingObjects) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("s3 down")
}

var confLabel = values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{"alice"}}

func ids(vs []values.RunValue) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.ID)
	}
	slices.Sort(out)
	return out
}

// The per-run non-public snapshot refreshes on expiry plus insert and tolerates concurrent refreshes.
func TestNonPublicFingerprint(t *testing.T) {
	// The per-run scan snapshot is copy-on-write: readers racing with refreshes (new values) must not
	// touch shared maps (run with -race).
	t.Run("concurrent with new values", func(t *testing.T) {
		s, db, run := newStore(t)
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := s.NonPublic(context.Background(), run); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		for i := 0; i < 20; i++ {
			v := base(run)
			v.Label = confLabel
			v.Content = []byte(fmt.Sprintf("confidential content number %02d", i))
			put(t, s, db, v)
		}
		close(stop)
		wg.Wait()
		got, err := s.NonPublic(context.Background(), run)
		if err != nil || len(got) != 20 {
			t.Fatalf("%d values, err %v", len(got), err)
		}
	})

	// An expiry plus an insert that keeps (count, max id) unchanged must still refresh the snapshot.
	t.Run("expiry plus insert refreshes", func(t *testing.T) {
		s, db, run := newStore(t)
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Millisecond)
		mk := func(at time.Time, content string) string {
			s.Now = func() time.Time { return at }
			v := base(run)
			v.Label, v.Content = confLabel, []byte(content)
			return put(t, s, db, v)
		}
		v1 := mk(t0, "first confidential")
		v2 := mk(t0.Add(time.Hour), "second confidential")
		if got, err := s.NonPublic(ctx, run); err != nil || !slices.Equal(ids(got), []string{v1, v2}) {
			t.Fatalf("%v %v", ids(got), err)
		}
		// v1 expires; a new value is inserted with an id below v2: count and max id are unchanged.
		if _, err := db.Pool.Exec(ctx, `UPDATE "values" SET expires_at = $2 WHERE id = $1`, v1, t0.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		v0 := mk(t0.Add(-time.Hour), "zeroth confidential")
		got, err := s.NonPublic(ctx, run)
		if err != nil || !slices.Equal(ids(got), []string{v0, v2}) {
			t.Fatalf("stale snapshot: got %v want %v (%v)", ids(got), []string{v0, v2}, err)
		}
	})
}

// Reader-set joins expand groups to enabled members, keep identical sets, and stay on the caller transaction.
func TestJoinLabelsReaders(t *testing.T) {
	t.Run("groups expand to enabled members", func(t *testing.T) {
		s, db, _ := newStore(t)
		ctx := t.Context()
		ghost := "zz-disabled-" + strings.ToLower(fmt.Sprint(time.Now().UnixNano()))
		if _, err := db.Pool.Exec(ctx, `INSERT INTO principals (id, kind, name, disabled_at) VALUES ($1, 'user', $1, now())`, ghost); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.Pool.Exec(context.Background(), `DELETE FROM group_members WHERE member_id = $1`, ghost)
			_, _ = db.Pool.Exec(context.Background(), `DELETE FROM principals WHERE id = $1`, ghost)
		})
		for _, g := range []string{"group:finance", "group:all-staff"} {
			if _, err := db.Pool.Exec(ctx, `INSERT INTO group_members (group_id, member_id) VALUES ($1, $2)`, g, ghost); err != nil {
				t.Fatal(err)
			}
		}
		lab := func(readers ...string) values.Label {
			return values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: readers}
		}
		cases := []struct {
			name string
			in   []values.Label
			want []string
		}{
			{"all-staff and finance", []values.Label{lab("group:all-staff"), lab("group:finance")}, []string{"dana", "evan", "priya"}},
			{"public and finance", []values.Label{lab(values.Public), lab("group:finance")}, []string{"dana", "evan", "priya"}},
			{"public and public", []values.Label{lab(values.Public), lab(values.Public)}, []string{values.Public}},
			{"user and group", []values.Label{lab("priya"), lab("group:finance")}, []string{"priya"}},
			{"disjoint groups", []values.Label{lab("group:finance"), lab("group:contractors")}, []string{}},
		}
		for _, c := range cases {
			got, err := s.JoinLabels(ctx, nil, c.in...)
			if err != nil {
				t.Fatal(err)
			}
			// Another package's tests put their run users into finance on this shared database.
			readers := slices.DeleteFunc(got.Readers, func(r string) bool { return strings.HasPrefix(r, "user:t-") })
			if !slices.Equal(readers, c.want) {
				t.Errorf("%s: readers %v, want %v", c.name, got.Readers, c.want)
			}
		}
		one, err := s.JoinLabels(ctx, nil, lab("group:finance"))
		if err != nil || !slices.Equal(one.Readers, []string{"group:finance"}) {
			t.Fatalf("a single label is not expanded: %v %v", one.Readers, err)
		}
	})

	t.Run("identical reader sets kept", func(t *testing.T) {
		s, _, _ := newStore(t)
		l := values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{"group:hr"}}
		got, err := s.JoinLabels(t.Context(), nil, l, l)
		if err != nil || !slices.Equal(got.Readers, []string{"group:hr"}) {
			t.Fatalf("%v %v", got.Readers, err)
		}
	})

	// A join inside a transaction must use that transaction: with a pool of two connections, eight
	// concurrent transactions that each took a second connection for the expansion would deadlock.
	t.Run("in a transaction no second connection", func(t *testing.T) {
		url := os.Getenv("WARDEN_TEST_DATABASE_URL")
		if url == "" {
			url = "postgres://warden:warden-dev-only@127.0.0.1:5432/warden_test?sslmode=disable"
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		db, err := store.Open(ctx, url+"&pool_max_conns=2")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		s, err := values.New(db, testenv.S3Bucket(t, "warden-values"), testKey)
		if err != nil {
			t.Fatal(err)
		}
		lab := func(r string) values.Label {
			return values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{r}}
		}
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- db.Tx(ctx, func(tx pgx.Tx) error {
					got, err := s.JoinLabels(ctx, tx, lab("group:all-staff"), lab("group:finance"))
					if err == nil && !slices.Equal(got.Readers, []string{"dana", "evan", "priya"}) {
						err = fmt.Errorf("readers %v", got.Readers)
					}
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
	})
}
