// Package retention is the hourly sweep that enforces value retention (spec 15, design 6.4).
//
// An expired value loses its content (inline_content nulled, or its S3 object removed) but keeps
// its row, label and lineage, so the audit trail and the provenance graph stay intact. A second
// pass removes S3 objects under values/ that no row references and that are older than an hour:
// the leftovers of a save whose transaction rolled back.
//
// Single-instance assumption: the sweep takes no lock. Two firewall replicas would each run it;
// every step is idempotent (a delete of a missing object succeeds, the UPDATE is conditional), so
// that is wasteful, not unsafe.
package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/store"
)

const (
	// ValuesPrefix is where the value store puts large (S3-backed) values.
	ValuesPrefix = "values/"
	// OrphanGrace is how old an unreferenced object must be before it is removed: a save puts the
	// object before its row commits, so a younger object may belong to a transaction in flight.
	OrphanGrace = time.Hour
	// DefaultInterval is the sweep period.
	DefaultInterval = time.Hour

	batchSize = 500
)

// Objects is the part of the object store the job needs.
type Objects interface {
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]objstore.Object, error)
}

// Job sweeps expired values and orphaned objects.
type Job struct {
	DB      *store.DB
	Objects Objects
	Log     *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Prefix restricts the orphan pass to keys under it; empty means ValuesPrefix. Tests narrow it
	// to one run's keys so they never touch other tests' objects.
	Prefix string
}

// Result counts what one sweep did.
type Result struct {
	ContentRemoved int // expired values whose content was removed
	OrphansRemoved int // unreferenced objects removed
}

func (j *Job) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Job) logger() *slog.Logger {
	if j.Log != nil {
		return j.Log
	}
	return slog.Default()
}

// Run sweeps once immediately and then every interval until ctx ends. A failed sweep is logged
// (never silent) and retried at the next tick.
func (j *Job) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		res, err := j.Sweep(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			j.logger().Error("retention sweep failed", "err", err, "content_removed", res.ContentRemoved, "orphans_removed", res.OrphansRemoved)
		case res.ContentRemoved+res.OrphansRemoved > 0:
			j.logger().Info("retention sweep", "content_removed", res.ContentRemoved, "orphans_removed", res.OrphansRemoved)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sweep runs both passes. It returns what was done before the first error, and the error.
func (j *Job) Sweep(ctx context.Context) (Result, error) {
	var res Result
	n, err := j.expireContent(ctx)
	res.ContentRemoved = n
	if err != nil {
		return res, err
	}
	n, err = j.removeOrphans(ctx)
	res.OrphansRemoved = n
	return res, err
}

type expiredRow struct {
	id  string
	uri *string
}

// expireContent removes the content of every value whose retention has passed. The object goes
// first: if the row update then fails the value is still expired (reads refuse it) and the next
// sweep finishes it. A row that fails is skipped for the rest of the sweep (so one stuck object
// cannot stall the others) and its error is returned at the end.
func (j *Job) expireContent(ctx context.Context) (int, error) {
	total := 0
	var errs []error
	failed := []string{}
	for {
		now := j.now()
		rows, err := j.DB.Pool.Query(ctx, `
			SELECT id, content_uri FROM "values"
			WHERE expires_at <= $1 AND content_expired_at IS NULL AND id <> ALL($3)
			ORDER BY expires_at LIMIT $2`, now, batchSize, failed)
		if err != nil {
			return total, errors.Join(append(errs, fmt.Errorf("retention: select expired: %w", err))...)
		}
		var batch []expiredRow
		for rows.Next() {
			var r expiredRow
			if err := rows.Scan(&r.id, &r.uri); err != nil {
				rows.Close()
				return total, errors.Join(append(errs, fmt.Errorf("retention: scan expired: %w", err))...)
			}
			batch = append(batch, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, errors.Join(append(errs, fmt.Errorf("retention: select expired: %w", err))...)
		}
		if len(batch) == 0 {
			return total, errors.Join(errs...)
		}
		for _, r := range batch {
			if r.uri != nil {
				if err := j.Objects.Delete(ctx, *r.uri); err != nil {
					errs = append(errs, fmt.Errorf("retention: remove object of %s: %w", r.id, err))
					failed = append(failed, r.id)
					continue
				}
			}
			if _, err := j.DB.Pool.Exec(ctx, `
				UPDATE "values" SET inline_content = NULL, content_expired_at = $2
				WHERE id = $1 AND content_expired_at IS NULL`, r.id, now); err != nil {
				errs = append(errs, fmt.Errorf("retention: expire %s: %w", r.id, err))
				failed = append(failed, r.id)
				continue
			}
			total++
		}
	}
}

// removeOrphans deletes objects under values/ that are older than OrphanGrace and that no values
// row references.
func (j *Job) removeOrphans(ctx context.Context) (int, error) {
	prefix := j.Prefix
	if prefix == "" {
		prefix = ValuesPrefix
	}
	objs, err := j.Objects.List(ctx, prefix)
	if err != nil {
		return 0, fmt.Errorf("retention: list objects: %w", err)
	}
	cutoff := j.now().Add(-OrphanGrace)
	var old []string
	for _, o := range objs {
		if strings.HasPrefix(o.Key, prefix) && o.Modified.Before(cutoff) {
			old = append(old, o.Key)
		}
	}
	removed := 0
	var errs []error
	for start := 0; start < len(old); start += batchSize {
		chunk := old[start:min(start+batchSize, len(old))]
		rows, err := j.DB.Pool.Query(ctx, `SELECT content_uri FROM "values" WHERE content_uri = ANY($1)`, chunk)
		if err != nil {
			return removed, fmt.Errorf("retention: look up object keys: %w", err)
		}
		referenced := make(map[string]bool, len(chunk))
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return removed, fmt.Errorf("retention: scan object keys: %w", err)
			}
			referenced[k] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return removed, fmt.Errorf("retention: look up object keys: %w", err)
		}
		for _, k := range chunk {
			if referenced[k] {
				continue
			}
			if err := j.Objects.Delete(ctx, k); err != nil {
				errs = append(errs, err) // keep going: one stuck object must not block the rest
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}
