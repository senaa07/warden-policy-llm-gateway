//go:build integration

package retention

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

const key32 = "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M="

type fixture struct {
	t    *testing.T
	job  *Job
	vals *values.Store
	obj  *objstore.S3
	run  string
}

// newFixture uses the shared values bucket, but the job's orphan pass is limited to this run's
// key prefix (values/<run>/), so it never touches other tests' objects. A bucket per test is not an
// option: every S3 bucket is a SeaweedFS collection that needs volumes, which runs exhaust.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := testenv.DB(t)
	obj := testenv.S3Bucket(t, "warden-values")
	vs, err := values.New(db, obj, key32)
	if err != nil {
		t.Fatal(err)
	}
	run := testenv.Run(t, db)
	f := &fixture{t: t, job: &Job{DB: db, Objects: obj, Prefix: "values/" + run + "/"}, vals: vs, obj: obj, run: run}
	t.Cleanup(func() { // objects of this run (rows are removed by testenv.Run's cleanup)
		objs, err := obj.List(context.Background(), "values/"+f.run+"/")
		if err != nil {
			t.Errorf("cleanup list: %v", err)
			return
		}
		for _, o := range objs {
			_ = obj.Delete(context.Background(), o.Key)
		}
	})
	return f
}

func (f *fixture) create(content []byte, parents ...string) string {
	f.t.Helper()
	id, err := f.vals.Create(context.Background(), values.NewValue{RunID: f.run, ProducerKind: "tool_output", ProducerRef: "mail.read#1",
		ValueType: "text", Content: content, Parents: parents,
		Label: values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: []string{"alice"}}})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) expire(id string) {
	f.t.Helper()
	if _, err := f.job.DB.Pool.Exec(context.Background(), `UPDATE "values" SET expires_at = now() - interval '1 second' WHERE id=$1`, id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) removed(id string) (inline bool, expired bool) {
	f.t.Helper()
	var in []byte
	var at *time.Time
	if err := f.job.DB.Pool.QueryRow(context.Background(), `SELECT inline_content, content_expired_at FROM "values" WHERE id=$1`, id).Scan(&in, &at); err != nil {
		f.t.Fatal(err)
	}
	return in != nil, at != nil
}

// Expired inline values lose content but keep row and lineage; null content_len rows are swept.
func TestSweepInlineValues(t *testing.T) {
	t.Run("expired inline keeps lineage", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		parent := f.create([]byte("parent text"))
		child := f.create([]byte("child text"), parent)
		fresh := f.create([]byte("still live"))
		f.expire(parent)
		f.expire(child)

		res, err := f.job.Sweep(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if res.ContentRemoved < 2 {
			t.Fatalf("result %+v", res)
		}
		for _, id := range []string{parent, child} {
			if inline, expired := f.removed(id); inline || !expired {
				t.Fatalf("%s: content kept=%v expired marker=%v", id, inline, expired)
			}
			if _, err := f.vals.Content(ctx, id); !errors.Is(err, values.ErrExpired) {
				t.Fatalf("%s content: %v", id, err)
			}
			m, err := f.vals.Meta(ctx, id)
			if err != nil || m.Label.Confidentiality != values.ConfInternal {
				t.Fatalf("%s metadata lost: %+v %v", id, m, err)
			}
		}
		m, err := f.vals.Meta(ctx, child)
		if err != nil || !slices.Equal(m.Parents, []string{parent}) {
			t.Fatalf("lineage lost: %+v %v", m, err)
		}
		if got, err := f.vals.Content(ctx, fresh); err != nil || string(got) != "still live" {
			t.Fatalf("live value touched: %q %v", got, err)
		}
		// Idempotent: a second sweep has nothing left of ours to do.
		if _, err := f.job.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	})

	// A value stored before the content_len migration has content_len NULL; the sweep must still
	// remove its content (the content_len check once rejected that UPDATE).
	t.Run("null content_len swept", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		id := f.create([]byte("pre-migration"))
		f.expire(id) // the only later UPDATE of a real legacy row is the sweep itself
		// Recreate a pre-migration row: the check forbids a live row without a length, so lift it for
		// this one UPDATE inside a transaction and put it back (NOT VALID, as the migration does).
		tx, err := f.job.DB.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for _, q := range []string{
			`ALTER TABLE "values" DROP CONSTRAINT values_content_len_set`,
			`UPDATE "values" SET content_len = NULL WHERE id='` + id + `'`,
			`ALTER TABLE "values" ADD CONSTRAINT values_content_len_set CHECK ((content_len IS NOT NULL AND content_len >= 0) OR content_expired_at IS NOT NULL) NOT VALID`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.job.Sweep(ctx); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		if inline, expired := f.removed(id); inline || !expired {
			t.Fatalf("content kept=%v expired marker=%v", inline, expired)
		}
	})
}

// Objects of expired large values and orphans older than an hour are removed.
func TestSweepObjects(t *testing.T) {
	t.Run("expired large value", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		id := f.create(bytes.Repeat([]byte("x"), values.InlineMax+1))
		var uri string
		if err := f.job.DB.Pool.QueryRow(ctx, `SELECT content_uri FROM "values" WHERE id=$1`, id).Scan(&uri); err != nil {
			t.Fatal(err)
		}
		if _, err := f.obj.Get(ctx, uri); err != nil {
			t.Fatalf("object missing before sweep: %v", err)
		}
		f.expire(id)
		if _, err := f.job.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.obj.Get(ctx, uri); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("object after sweep: %v", err)
		}
		if _, expired := f.removed(id); !expired {
			t.Fatal("row not marked")
		}
		if _, err := f.vals.Content(ctx, id); !errors.Is(err, values.ErrExpired) {
			t.Fatalf("content: %v", err)
		}
		if _, err := f.vals.Meta(ctx, id); err != nil {
			t.Fatalf("metadata lost: %v", err)
		}
	})

	t.Run("orphans", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		live := f.create(bytes.Repeat([]byte("y"), values.InlineMax+1)) // referenced object
		var liveKey string
		if err := f.job.DB.Pool.QueryRow(ctx, `SELECT content_uri FROM "values" WHERE id=$1`, live).Scan(&liveKey); err != nil {
			t.Fatal(err)
		}
		orphan := "values/" + f.run + "/v_orphan"
		t.Cleanup(func() { _ = f.obj.Delete(context.Background(), orphan) })
		if err := f.obj.Put(ctx, orphan, []byte("left by a rolled-back save")); err != nil {
			t.Fatal(err)
		}

		// Fresh (< 1 h): kept.
		if _, err := f.job.removeOrphans(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.obj.Get(ctx, orphan); err != nil {
			t.Fatalf("fresh orphan gone: %v", err)
		}

		// Two hours later: the orphan goes, the referenced object stays.
		later := *f.job
		later.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
		if n, err := later.removeOrphans(ctx); err != nil || n < 1 {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if _, err := f.obj.Get(ctx, orphan); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("orphan after sweep: %v", err)
		}
		if _, err := f.obj.Get(ctx, liveKey); err != nil {
			t.Fatalf("referenced object removed: %v", err)
		}
	})
}

// A failing sweep is returned, and a live value without content_len is rejected.
func TestSweepFailures(t *testing.T) {
	t.Run("failure returned", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		id := f.create(bytes.Repeat([]byte("z"), values.InlineMax+1))
		f.expire(id)
		f.job.Objects = failingObjects{}
		if _, err := f.job.Sweep(ctx); err == nil {
			t.Fatal("a failed object delete must fail the sweep")
		}
		// The row is not marked, so the next sweep retries it.
		if _, expired := f.removed(id); expired {
			t.Fatal("row marked although the object was not removed")
		}
	})

	// A new live value without a length is rejected (a NULL must not slip through the check).
	t.Run("live value without content_len rejected", func(t *testing.T) {
		f := newFixture(t)
		id := f.create([]byte("live"))
		if _, err := f.job.DB.Pool.Exec(context.Background(), `UPDATE "values" SET content_len = NULL WHERE id=$1`, id); err == nil {
			t.Fatal("a live value without content_len was accepted")
		}
	})
}

type failingObjects struct{}

func (failingObjects) Delete(context.Context, string) error { return errors.New("s3 down") }
func (failingObjects) List(context.Context, string) ([]objstore.Object, error) {
	return nil, errors.New("s3 down")
}
