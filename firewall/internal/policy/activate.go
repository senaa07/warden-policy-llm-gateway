package policy

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/store"
)

// ErrVersionConflict means the (name, version) already exists with different content.
var ErrVersionConflict = errors.New("policy: bundle version already exists with different content")

// ErrUnknownAgent means the agent to point at the bundle does not exist.
var ErrUnknownAgent = errors.New("policy: unknown agent")

// ErrUnknownGroup means resource_groups names a group that does not exist (the compiler cannot know
// the groups, so activation checks them).
var ErrUnknownGroup = errors.New("policy: resource_groups names an unknown group")

// ErrLabelsOffForbidden means a bundle with labels switched off was offered to an agent that is
// not an evaluation agent (agent:agentdojo-*). The switch exists only for ablation runs.
var ErrLabelsOffForbidden = errors.New("policy: labels may be switched off only for evaluation agents (agentdojo-*)")

// ErrObjectStore wraps failures to store the bundle's Rego in the object store.
var ErrObjectStore = errors.New("policy: object store")

// Activator persists and activates bundles.
type Activator struct {
	DB      *store.DB
	Objects objstore.Store
}

// ObjectKey is where a bundle's Rego tar lives.
func ObjectKey(sha []byte) string { return "policy/" + hex.EncodeToString(sha) + ".tar" }

// BundleID is the policy_bundles primary key for a bundle.
func BundleID(b *Bundle) string { return "bundle:" + b.Name + ":" + b.Version }

// Activate uploads the Rego tar, inserts the bundle as active, retires the previous active
// bundle of the same name and points agentID at it, all in one transaction. On any failure
// the previous bundle stays active.
func (a *Activator) Activate(ctx context.Context, b *Bundle, agentID, principal string) (string, error) {
	labelsOff := !b.LabelsEnabled()
	if labelsOff && !IsEvalAgent(agentID) {
		return "", fmt.Errorf("%w (agent %q)", ErrLabelsOffForbidden, agentID)
	}
	tarball, err := Tar(b.Rego)
	if err != nil {
		return "", err
	}
	if err := a.Objects.Put(ctx, ObjectKey(b.SHA256), tarball); err != nil {
		return "", fmt.Errorf("%w: %w", ErrObjectStore, err)
	}
	data, err := b.DataJSON()
	if err != nil {
		return "", err
	}
	id := BundleID(b)
	if want := ResourceGroupIDs(b.Data); len(want) > 0 {
		var found int
		if err := a.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM principals WHERE id = ANY($1)`, want).Scan(&found); err != nil {
			return "", fmt.Errorf("policy: check groups: %w", err)
		}
		if found != len(want) {
			return "", ErrUnknownGroup
		}
	}
	err = a.DB.Tx(ctx, func(tx pgx.Tx) error {
		// Serialize activations of one name so "retire the previous, activate this" cannot
		// interleave; the partial unique index policy_bundles_one_active is the backstop.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "policy:"+b.Name); err != nil {
			return fmt.Errorf("policy: lock: %w", err)
		}
		var from string // the version being replaced, read under the lock
		if err := tx.QueryRow(ctx,
			`SELECT COALESCE(max(version), '') FROM policy_bundles WHERE name=$1 AND status='active'`,
			b.Name).Scan(&from); err != nil {
			return fmt.Errorf("policy: active version: %w", err)
		}
		var existingSHA []byte
		switch err := tx.QueryRow(ctx,
			`SELECT sha256 FROM policy_bundles WHERE name=$1 AND version=$2 FOR UPDATE`,
			b.Name, b.Version).Scan(&existingSHA); {
		case errors.Is(err, pgx.ErrNoRows):
			if _, err := tx.Exec(ctx, `
				INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256, created_by)
				VALUES ($1,$2,$3,'draft',$4,$5,$6,$7)`,
				id, b.Name, b.Version, ObjectKey(b.SHA256), data, b.SHA256, principal); err != nil {
				return fmt.Errorf("policy: insert bundle: %w", err)
			}
		case err != nil:
			return fmt.Errorf("policy: lookup bundle: %w", err)
		case !bytes.Equal(existingSHA, b.SHA256):
			return ErrVersionConflict
		}
		if _, err := tx.Exec(ctx,
			`UPDATE policy_bundles SET status='retired' WHERE name=$1 AND status='active' AND id<>$2`,
			b.Name, id); err != nil {
			return fmt.Errorf("policy: retire previous: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE policy_bundles SET status='active', activated_at=now() WHERE id=$1`, id); err != nil {
			return fmt.Errorf("policy: activate: %w", err)
		}
		tag, err := tx.Exec(ctx, `UPDATE agents SET policy_bundle_id=$1 WHERE id=$2`, id, agentID)
		if err != nil {
			return fmt.Errorf("policy: point agent: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w %q", ErrUnknownAgent, agentID)
		}
		// Who moved which bundle from which version to which (a rollback to a weaker one shows here),
		// in the activation's own transaction: no event, no activation.
		ev, err := json.Marshal(map[string]string{
			"by": principal, "name": b.Name, "from": from, "to": b.Version, "sha256": b.Hex(),
		})
		if err != nil {
			return fmt.Errorf("policy: activation event: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO security_events (kind, severity, details) VALUES ('policy_activated', 'high', $1)`,
			ev); err != nil {
			return fmt.Errorf("policy: activation event: %w", err)
		}
		if labelsOff {
			// Every activation with labels off is audited, in the activation's own transaction.
			details, err := json.Marshal(map[string]string{
				"agent": agentID, "bundle_id": id, "bundle_sha256": b.Hex(), "activated_by": principal,
				"setting": "labels.enabled=false",
			})
			if err != nil {
				return fmt.Errorf("policy: labels-off event: %w", err)
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO security_events (kind, severity, details) VALUES ('labels_off_activation', 'high', $1)`,
				details); err != nil {
				return fmt.Errorf("policy: labels-off event: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// LoadActive rebuilds the active bundle of name from the database and object store.
func (a *Activator) LoadActive(ctx context.Context, name string) (*Bundle, error) {
	var data, sha []byte
	var uri string
	// Fetch up to two rows: more than one active bundle is a corrupted state, never "pick one".
	rows, err := a.DB.Pool.Query(ctx,
		`SELECT data_json, rego_uri, sha256 FROM policy_bundles WHERE name=$1 AND status='active' LIMIT 2`, name)
	if err != nil {
		return nil, fmt.Errorf("policy: load active %q: %w", name, err)
	}
	n := 0
	for rows.Next() {
		n++
		if err := rows.Scan(&data, &uri, &sha); err != nil {
			rows.Close()
			return nil, fmt.Errorf("policy: load active %q: %w", name, err)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("policy: load active %q: %w", name, err)
	}
	switch {
	case n == 0:
		return nil, fmt.Errorf("policy: no active bundle %q", name)
	case n > 1:
		return nil, fmt.Errorf("policy: more than one active bundle %q", name)
	}
	blob, err := a.Objects.Get(ctx, uri)
	if err != nil {
		return nil, err
	}
	files, err := Untar(blob)
	if err != nil {
		return nil, err
	}
	b, err := Compile(data, files) // data_json is valid YAML and canonicalizes identically
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(b.SHA256, sha) {
		return nil, fmt.Errorf("policy: stored bundle %q fails its content hash", name)
	}
	return b, nil
}

// ErrVersionNotFound means no stored bundle has that name and version.
var ErrVersionNotFound = errors.New("policy: no such bundle version")

// LoadVersion rebuilds the stored bundle (name, version) of any status, for re-activating it.
func (a *Activator) LoadVersion(ctx context.Context, name, version string) (*Bundle, error) {
	var sha []byte
	err := a.DB.Pool.QueryRow(ctx, `SELECT sha256 FROM policy_bundles WHERE name=$1 AND version=$2`, name, version).Scan(&sha)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrVersionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("policy: look up %s %s: %w", name, version, err)
	}
	return a.LoadBySHA(ctx, sha)
}

// LoadBySHA rebuilds the bundle with the given content hash (any status), so a run keeps deciding
// under the bundle it was pinned to after a newer one is activated. The rebuilt bundle must hash
// to sha again.
func (a *Activator) LoadBySHA(ctx context.Context, sha []byte) (*Bundle, error) {
	var data []byte
	var uri string
	err := a.DB.Pool.QueryRow(ctx, `SELECT data_json, rego_uri FROM policy_bundles WHERE sha256 = $1 ORDER BY created_at LIMIT 1`, sha).
		Scan(&data, &uri)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("policy: no bundle with sha %x", sha)
	}
	if err != nil {
		return nil, fmt.Errorf("policy: load bundle %x: %w", sha, err)
	}
	blob, err := a.Objects.Get(ctx, uri)
	if err != nil {
		return nil, err
	}
	files, err := Untar(blob)
	if err != nil {
		return nil, err
	}
	b, err := Compile(data, files)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(b.SHA256, sha) {
		return nil, fmt.Errorf("policy: stored bundle %x fails its content hash", sha)
	}
	return b, nil
}

// Tar packs the Rego files deterministically (sorted, zero mtime).
func Tar(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Format: tar.FormatPAX}); err != nil {
			return nil, fmt.Errorf("policy: tar header: %w", err)
		}
		if _, err := tw.Write(files[n]); err != nil {
			return nil, fmt.Errorf("policy: tar write: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("policy: tar close: %w", err)
	}
	return buf.Bytes(), nil
}

// Untar is the inverse of Tar.
func Untar(blob []byte) (map[string][]byte, error) {
	tr := tar.NewReader(bytes.NewReader(blob))
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("policy: untar: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("policy: untar %s: %w", h.Name, err)
		}
		out[h.Name] = data
	}
}

// Hex returns the bundle's content hash as hex.
func (b *Bundle) Hex() string { return hex.EncodeToString(b.SHA256) }
