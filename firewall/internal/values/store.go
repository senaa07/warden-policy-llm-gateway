package values

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/store"
)

const (
	// InlineMax is the largest plaintext stored inline in Postgres; larger values go to the object store.
	InlineMax = 64 * 1024
	// Retention is how long a value's content lives (spec 15: values 30 days).
	Retention = 30 * 24 * time.Hour

	maxCache = 50_000
)

// Errors callers can match with errors.Is.
var (
	ErrNotFound       = errors.New("values: value not found")
	ErrParentNotFound = errors.New("values: parent not found in this run")
	ErrInvalid        = errors.New("values: invalid value")
	ErrCorrupt        = errors.New("values: stored content failed authentication")
)

// NewValue is the input to Put. Label is trusted input: only server code builds it (annotations,
// the run's query, or Join over parents); HTTP callers can never supply one.
type NewValue struct {
	RunID        string
	ProducerKind string
	ProducerRef  string
	Label        Label
	ValueType    string
	Content      []byte
	Parents      []string
}

// Meta is a value's metadata (never its content).
type Meta struct {
	ID           string    `json:"id"`
	RunID        string    `json:"run_id"`
	ProducerKind string    `json:"producer_kind"`
	ProducerRef  string    `json:"producer_ref,omitempty"`
	Label        Label     `json:"label"`
	ValueType    string    `json:"value_type"`
	Parents      []string  `json:"parents"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Store reads and writes values. Value and lineage rows are immutable (nothing updates a row after
// insert; endorsed_by is deliberately never read), so effective labels are cached per id.
//
// Limit: labels live in plain columns and are not covered by the AEAD, so an attacker with database
// write access could relabel a value undetected. Out of scope for the threat model (spec 12).
type Store struct {
	DB      *store.DB
	Objects objstore.Store // bucket for values > InlineMax
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	aead cipher.AEAD

	mu    sync.Mutex
	cache map[string]Label
}

// New builds a Store. keyB64 is the base64 32-byte AES-256 key (WARDEN_VALUE_KEY).
func New(db *store.DB, objects objstore.Store, keyB64 string) (*Store, error) {
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("values: WARDEN_VALUE_KEY is not base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("values: WARDEN_VALUE_KEY must decode to 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("values: cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("values: gcm: %w", err)
	}
	return &Store{DB: db, Objects: objects, aead: aead, cache: map[string]Label{}}, nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// seal encrypts plaintext; the value id is bound as additional data so a ciphertext cannot be
// moved to another row.
func (s *Store) seal(id string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("values: nonce: %w", err)
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte(id)), nil
}

func (s *Store) open(id string, blob []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(blob) < n+s.aead.Overhead() {
		return nil, ErrCorrupt
	}
	pt, err := s.aead.Open(nil, blob[:n], blob[n:], []byte(id))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return pt, nil
}

// Put stores v inside tx and returns its id (v_<ulid>). Parents must all belong to v.RunID.
func (s *Store) Put(ctx context.Context, tx pgx.Tx, v NewValue) (string, error) {
	if v.RunID == "" || v.ProducerKind == "" || v.ValueType == "" {
		return "", fmt.Errorf("%w: run_id, producer_kind and value_type are required", ErrInvalid)
	}
	if err := v.Label.Valid(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	parents := slices.Compact(slices.Sorted(slices.Values(v.Parents)))
	if len(parents) > 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM "values" WHERE id = ANY($1) AND run_id = $2`,
			parents, v.RunID).Scan(&n); err != nil {
			return "", fmt.Errorf("values: check parents: %w", err)
		}
		if n != len(parents) {
			return "", ErrParentNotFound
		}
	}
	now := s.now()
	ulid, err := newULID(now)
	if err != nil {
		return "", err
	}
	id := "v_" + ulid
	sealed, err := s.seal(id, v.Content)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(v.Content)
	var inline []byte
	var uri *string
	if len(v.Content) <= InlineMax {
		inline = sealed
	} else {
		key := fmt.Sprintf("values/%s/%s", v.RunID, id)
		if err := s.Objects.Put(ctx, key, sealed); err != nil {
			return "", fmt.Errorf("values: store large value: %w", err)
		}
		uri = &key
	}
	readers := v.Label.Readers
	if readers == nil {
		readers = []string{}
	}
	var ref *string
	if v.ProducerRef != "" {
		ref = &v.ProducerRef
	}
	// endorsed_by needs a principal id; endorsement is recorded by the approvals flow (Task 7),
	// so a fresh value is never endorsed.
	if v.Label.Endorsed {
		return "", fmt.Errorf("%w: a new value cannot be created endorsed", ErrInvalid)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO "values" (id, run_id, producer_kind, producer_ref, integrity, confidentiality, readers,
		                      value_type, inline_content, content_uri, content_sha256, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5::integrity_level,$6::conf_level,$7,$8,$9,$10,$11,$12,$13)`,
		id, v.RunID, v.ProducerKind, ref, v.Label.Integrity, v.Label.Confidentiality, readers,
		v.ValueType, inline, uri, sum[:], now, now.Add(Retention)); err != nil {
		return "", fmt.Errorf("values: insert: %w", err)
	}
	for _, p := range parents {
		if _, err := tx.Exec(ctx, `INSERT INTO value_lineage (child_id, parent_id) VALUES ($1,$2)`, id, p); err != nil {
			return "", fmt.Errorf("values: insert lineage: %w", err)
		}
	}
	return id, nil
}

// Create stores v in its own transaction and returns its id.
func (s *Store) Create(ctx context.Context, v NewValue) (string, error) {
	var id string
	err := s.DB.Tx(ctx, func(tx pgx.Tx) (err error) {
		id, err = s.Put(ctx, tx, v)
		return err
	})
	return id, err
}

// Meta returns a value's metadata, or ErrNotFound.
func (s *Store) Meta(ctx context.Context, id string) (Meta, error) {
	m := Meta{ID: id, Parents: []string{}}
	var ref *string
	err := s.DB.Pool.QueryRow(ctx, `
		SELECT run_id, producer_kind, producer_ref, integrity::text, confidentiality::text, readers,
		       value_type, created_at, expires_at
		FROM "values" WHERE id = $1`, id).Scan(&m.RunID, &m.ProducerKind, &ref, &m.Label.Integrity,
		&m.Label.Confidentiality, &m.Label.Readers, &m.ValueType, &m.CreatedAt, &m.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Meta{}, ErrNotFound
	}
	if err != nil {
		return Meta{}, fmt.Errorf("values: meta %s: %w", id, err)
	}
	// Endorsement is per call (an approval endorses arguments for one resubmitted call, Task 7), never
	// a stored property: Label.Endorsed is always false here, whatever values.endorsed_by holds.
	if ref != nil {
		m.ProducerRef = *ref
	}
	rows, err := s.DB.Pool.Query(ctx, `SELECT parent_id FROM value_lineage WHERE child_id = $1 ORDER BY parent_id`, id)
	if err != nil {
		return Meta{}, fmt.Errorf("values: lineage %s: %w", id, err)
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return Meta{}, fmt.Errorf("values: lineage scan: %w", err)
		}
		m.Parents = append(m.Parents, p)
	}
	if err := rows.Err(); err != nil {
		return Meta{}, fmt.Errorf("values: lineage %s: %w", id, err)
	}
	return m, nil
}

// Effective is the join over the value and its full lineage closure. Values and lineage rows are
// immutable, so the result is cached per id.
func (s *Store) Effective(ctx context.Context, id string) (Label, error) {
	s.mu.Lock()
	if l, ok := s.cache[id]; ok {
		s.mu.Unlock()
		return cloneLabel(l), nil
	}
	s.mu.Unlock()

	rows, err := s.DB.Pool.Query(ctx, `
		WITH RECURSIVE anc(id) AS (
			SELECT $1::text
			UNION
			SELECT l.parent_id FROM value_lineage l JOIN anc ON l.child_id = anc.id
		)
		SELECT v.integrity::text, v.confidentiality::text, v.readers, false
		FROM "values" v JOIN anc ON v.id = anc.id`, id)
	if err != nil {
		return Label{}, fmt.Errorf("values: effective %s: %w", id, err)
	}
	defer rows.Close()
	var ls []Label
	for rows.Next() {
		var l Label
		if err := rows.Scan(&l.Integrity, &l.Confidentiality, &l.Readers, &l.Endorsed); err != nil {
			return Label{}, fmt.Errorf("values: effective scan: %w", err)
		}
		ls = append(ls, l)
	}
	if err := rows.Err(); err != nil {
		return Label{}, fmt.Errorf("values: effective %s: %w", id, err)
	}
	if len(ls) == 0 {
		return Label{}, ErrNotFound
	}
	out := Join(ls...)
	s.mu.Lock()
	if len(s.cache) >= maxCache {
		for k := range s.cache { // evict one arbitrary entry
			delete(s.cache, k)
			break
		}
	}
	s.cache[id] = cloneLabel(out)
	s.mu.Unlock()
	return out, nil
}

func cloneLabel(l Label) Label {
	l.Readers = slices.Clone(l.Readers)
	return l
}

// Content decrypts and returns the plaintext. A tampered or truncated ciphertext returns ErrCorrupt;
// a value past retention (content deleted or expired) returns ErrNotFound.
func (s *Store) Content(ctx context.Context, id string) ([]byte, error) {
	var inline []byte
	var uri *string
	var wantSum []byte
	var expires time.Time
	err := s.DB.Pool.QueryRow(ctx, `SELECT inline_content, content_uri, content_sha256, expires_at FROM "values" WHERE id = $1`, id).
		Scan(&inline, &uri, &wantSum, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("values: content %s: %w", id, err)
	}
	if !expires.After(s.now()) {
		return nil, ErrNotFound
	}
	blob := inline
	if uri != nil {
		if blob, err = s.Objects.Get(ctx, *uri); errors.Is(err, objstore.ErrNotFound) {
			return nil, ErrNotFound
		} else if err != nil {
			return nil, fmt.Errorf("values: load large value %s: %w", id, err)
		}
	}
	if blob == nil {
		return nil, ErrNotFound
	}
	pt, err := s.open(id, blob)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(pt); !slices.Equal(got[:], wantSum) {
		return nil, fmt.Errorf("%w: content digest mismatch", ErrCorrupt)
	}
	return pt, nil
}

// RunValue is one stored value of a run with its own (not lineage-joined) label and plaintext.
type RunValue struct {
	ID      string
	Label   Label
	Content []byte
}

// NonPublic returns every value of the run whose own confidentiality is above public, with its
// decrypted content (for the embedded-value scan). Any unreadable value is an error: the scan
// must not silently skip one.
func (s *Store) NonPublic(ctx context.Context, runID string) ([]RunValue, error) {
	rows, err := s.DB.Pool.Query(ctx, `
		SELECT id, integrity::text, confidentiality::text, readers FROM "values"
		WHERE run_id = $1 AND confidentiality <> 'public' AND expires_at > $2 ORDER BY id`, runID, s.now())
	if err != nil {
		return nil, fmt.Errorf("values: list non-public: %w", err)
	}
	var out []RunValue
	for rows.Next() {
		var v RunValue
		if err := rows.Scan(&v.ID, &v.Label.Integrity, &v.Label.Confidentiality, &v.Label.Readers); err != nil {
			rows.Close()
			return nil, fmt.Errorf("values: list non-public: %w", err)
		}
		out = append(out, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("values: list non-public: %w", err)
	}
	for i := range out {
		if out[i].Content, err = s.Content(ctx, out[i].ID); err != nil {
			return nil, fmt.Errorf("values: content %s: %w", out[i].ID, err)
		}
	}
	return out, nil
}
