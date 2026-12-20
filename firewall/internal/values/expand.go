package values

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Querier is a pgx pool or an open transaction. A caller that already holds a transaction passes
// it so the expansion does not take a second pool connection (a deadlock when the pool is small).
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ExpandReaders turns a reader list (users and groups) into the enabled user principals it covers:
// groups are expanded recursively through group_members, disabled users and disabled groups are dropped. Public is
// not expanded: the caller keeps it as the universal set.
func (s *Store) ExpandReaders(ctx context.Context, q Querier, readers []string) ([]string, error) {
	if q == nil {
		q = s.DB.Pool
	}
	rows, err := q.Query(ctx, `
		WITH RECURSIVE g(id) AS (
			SELECT p0.id FROM principals p0 WHERE p0.id = ANY($1::text[]) AND p0.disabled_at IS NULL
			UNION
			SELECT gm.member_id FROM group_members gm JOIN g ON gm.group_id = g.id
			JOIN principals pm ON pm.id = gm.member_id AND pm.disabled_at IS NULL
		) SELECT DISTINCT p.id FROM g JOIN principals p ON p.id = g.id
		WHERE p.kind = 'user' AND p.disabled_at IS NULL ORDER BY p.id`, readers)
	if err != nil {
		return nil, fmt.Errorf("values: expand readers: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("values: expand readers: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func sameReaders(ls []Label) bool {
	norm := func(r []string) []string { return slices.Compact(slices.Sorted(slices.Values(r))) }
	first := norm(ls[0].Readers)
	for _, l := range ls[1:] {
		if !slices.Equal(first, norm(l.Readers)) {
			return false
		}
	}
	return true
}

// JoinLabels is Join over labels whose readers are first expanded to enabled user principals, so
// that two groups intersect by their members (all-staff and finance join to the finance members who
// are in all-staff). A single label, or labels with identical readers, are not expanded and join exactly as Join does; a label that is
// public stays the universal set. q is the caller's transaction, or nil for the pool.
func (s *Store) JoinLabels(ctx context.Context, q Querier, ls ...Label) (Label, error) {
	if len(ls) < 2 {
		return Join(ls...), nil
	}
	if sameReaders(ls) {
		return Join(ls...), nil // identical reader sets intersect to themselves: keep the groups
	}
	ex := make([]Label, len(ls))
	for i, l := range ls {
		ex[i] = l
		if slices.Contains(l.Readers, Public) {
			continue
		}
		r, err := s.ExpandReaders(ctx, q, l.Readers)
		if err != nil {
			return Label{}, err
		}
		ex[i].Readers = r
	}
	return Join(ex...), nil
}
