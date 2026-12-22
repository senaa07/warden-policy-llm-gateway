package values

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	// labelCacheMaxAge: the whole effective-label cache is dropped when its first entry is this old.
	labelCacheMaxAge = 30 * time.Second
)

// Errors callers can match with errors.Is.
var (
	ErrNotFound       = errors.New("values: value not found")
	ErrExpired        = errors.New("values: value content expired") // retention: row and lineage stay, content is gone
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

// parentsSQL is the parent ids of the "values" row v. A NULL v.parents means the row was written
// before the column existed: its links are rows in value_lineage (read only, never written here).
const parentsSQL = `coalesce(v.parents, ARRAY(SELECT parent_id FROM value_lineage WHERE child_id = v.id ORDER BY parent_id))`

// AncestorsCTE heads a query with anc(id): the value $1 and its full lineage closure. UNION drops
// ids already seen, so it ends on any input. An id in anc need not exist in "values" (an array has
// no foreign key): a caller computing a restriction must LEFT JOIN and fail on a missing row.
const AncestorsCTE = `WITH RECURSIVE anc(id) AS (
	SELECT $1::text
	UNION
	SELECT p.id FROM anc JOIN "values" v ON v.id = anc.id CROSS JOIN LATERAL unnest(` + parentsSQL + `) AS p(id)
)
`

// Meta is a value's metadata (never its content).
type Meta struct {
	ID           string `json:"id"`
	RunID        string `json:"run_id"`
	ProducerKind string `json:"producer_kind"`
	ProducerRef  string `json:"producer_ref,omitempty"`
	Label        Label  `json:"label"`
	ValueType    string `json:"value_type"`
	// ContentLen is the plaintext size in bytes (nil only for values stored before the column existed).
	ContentLen *int64    `json:"content_len,omitempty"`
	Parents    []string  `json:"parents"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Store reads and writes values. Value rows, and the parents on them, are immutable (nothing updates
// a label or parents after insert; endorsed_by is deliberately never read), so effective labels are cached per id.
//
// Limit: labels live in plain columns and are not covered by the AEAD, so an attacker with database
// write access could relabel a value undetected. Out of scope for the threat model (spec 12).
type Store struct {
	DB      *store.DB
	Objects objstore.Store // bucket for values > InlineMax
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	aead cipher.AEAD
	key  []byte // the value key, only to derive purpose keys (Fingerprint)

	mu    sync.Mutex
	cache map[string]Label
	since time.Time // when the cache was last emptied or first filled; see expireCache
	gen   uint64    // bumped by InvalidateLabels; a read that started before a bump must not fill the cache

	scanMu sync.Mutex
	scans  map[string]*runScan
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
	return &Store{DB: db, Objects: objects, aead: aead, key: key, cache: map[string]Label{}}, nil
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
	if parents == nil {
		parents = []string{} // stored as '{}': NULL would mean "links are in value_lineage"
	}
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
	tags := slices.Compact(slices.Sorted(slices.Values(v.Label.Tags)))
	if tags == nil {
		tags = []string{}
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
		                      value_type, inline_content, content_uri, content_sha256, created_at, expires_at, tags, content_len, parents)
		VALUES ($1,$2,$3,$4,$5::integrity_level,$6::conf_level,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		id, v.RunID, v.ProducerKind, ref, v.Label.Integrity, v.Label.Confidentiality, readers,
		v.ValueType, inline, uri, sum[:], now, now.Add(Retention), tags, int64(len(v.Content)), parents); err != nil {
		return "", fmt.Errorf("values: insert: %w", err)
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
	m := Meta{ID: id}
	var ref *string
	err := s.DB.Pool.QueryRow(ctx, `
		SELECT run_id, producer_kind, producer_ref, integrity::text, confidentiality::text, readers,
		       value_type, created_at, expires_at, tags, content_len, `+parentsSQL+`
		FROM "values" v WHERE id = $1`, id).Scan(&m.RunID, &m.ProducerKind, &ref, &m.Label.Integrity,
		&m.Label.Confidentiality, &m.Label.Readers, &m.ValueType, &m.CreatedAt, &m.ExpiresAt, &m.Label.Tags, &m.ContentLen, &m.Parents)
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
	return m, nil
}

// Effective is the join over the value and its full lineage closure, cached per id. Values and
// their parents are immutable and the join keeps group ids, so it does not depend on membership:
// who may read is checked against group_members and principals.disabled_at at each read.
func (s *Store) Effective(ctx context.Context, id string) (Label, error) {
	return s.effective(ctx, id, true)
}

// EffectiveFresh is Effective without the cache in either direction: the join is read from the
// database now (a declared restricted read uses it).
func (s *Store) EffectiveFresh(ctx context.Context, id string) (Label, error) {
	return s.effective(ctx, id, false)
}

func (s *Store) effective(ctx context.Context, id string, useCache bool) (Label, error) {
	s.mu.Lock()
	s.expireCache()
	if l, ok := s.cache[id]; ok && useCache {
		s.mu.Unlock()
		return cloneLabel(l), nil
	}
	gen := s.gen // captured before reading the rows
	s.mu.Unlock()

	rows, err := s.DB.Pool.Query(ctx, AncestorsCTE+`
		SELECT v.id IS NOT NULL, coalesce(anc.id = $1, false), coalesce(anc.id, ''),
		       coalesce(v.integrity::text, ''), coalesce(v.confidentiality::text, ''), v.readers, v.tags
		FROM anc LEFT JOIN "values" v ON v.id = anc.id`, id)
	if err != nil {
		return Label{}, fmt.Errorf("values: effective %s: %w", id, err)
	}
	defer rows.Close()
	var ls []Label
	var missing []string
	for rows.Next() {
		var l Label
		var found, root bool
		var anc string
		if err := rows.Scan(&found, &root, &anc, &l.Integrity, &l.Confidentiality, &l.Readers, &l.Tags); err != nil {
			return Label{}, fmt.Errorf("values: effective scan: %w", err)
		}
		switch {
		case found:
			ls = append(ls, l)
		case root:
			return Label{}, ErrNotFound
		default:
			missing = append(missing, anc)
		}
	}
	if err := rows.Err(); err != nil {
		return Label{}, fmt.Errorf("values: effective %s: %w", id, err)
	}
	// A label computed without a parent could drop that parent's restrictions.
	if len(missing) > 0 {
		return Label{}, fmt.Errorf("values: effective %s: lineage names values that do not exist: %q", id, missing)
	}
	out := Join(ls...)
	if useCache {
		s.fill(id, out, gen)
	}
	return out, nil
}

func cloneLabel(l Label) Label {
	l.Readers = slices.Clone(l.Readers)
	l.Tags = slices.Clone(l.Tags)
	return l
}

// Content decrypts and returns the plaintext. A tampered or truncated ciphertext returns ErrCorrupt;
// a value past retention (content expired or already removed by the retention job) returns
// ErrExpired; a live value whose stored object is missing returns ErrNotFound.
func (s *Store) Content(ctx context.Context, id string) ([]byte, error) {
	var inline []byte
	var uri *string
	var wantSum []byte
	var expires time.Time
	var removed *time.Time
	err := s.DB.Pool.QueryRow(ctx, `SELECT inline_content, content_uri, content_sha256, expires_at, content_expired_at FROM "values" WHERE id = $1`, id).
		Scan(&inline, &uri, &wantSum, &expires, &removed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("values: content %s: %w", id, err)
	}
	if removed != nil || !expires.After(s.now()) {
		return nil, ErrExpired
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

// RunValue is one stored value of a run with its effective label and plaintext.
type RunValue struct {
	ID        string
	Label     Label
	Content   []byte
	ValueType string // set by Tagged
}

// maxScanRuns bounds how many runs keep their decrypted non-public values in memory.
const maxScanRuns = 64

// runScan is an immutable snapshot of a run's non-public values (effective confidentiality above
// public). It is never modified after it is published in Store.scans: a refresh builds a new
// snapshot (copy-on-write), so concurrent readers need no lock.
type runScan struct {
	fp    string              // sha256 over the run's live value ids: changes whenever the set does
	small map[string]RunValue // content cached (<= InlineMax)
	big   []string            // large values: re-read per scan, never held
	label map[string]Label    // effective label of every non-public value
	seen  map[string]struct{} // every live value id, public or not
}

// ForgetRun drops a run's cached plaintext (call when the run ends or halts).
func (s *Store) ForgetRun(runID string) {
	s.scanMu.Lock()
	delete(s.scans, runID)
	s.scanMu.Unlock()
}

// NonPublic returns every value of the run whose effective confidentiality (the lineage join, not
// just its own column) is above public, with decrypted content, for the embedded-value scan. The
// per-run snapshot is rebuilt only when the run's set of live value ids changed (the fingerprint
// is a hash of the ids, so an expiry plus an insert cannot collide), so a URL call does not
// decrypt the whole run again. Any unreadable value is an error: the scan must not skip one.
func (s *Store) NonPublic(ctx context.Context, runID string) ([]RunValue, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT id FROM "values" WHERE run_id = $1 AND expires_at > $2 ORDER BY id`, runID, s.now())
	if err != nil {
		return nil, fmt.Errorf("values: list run: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("values: list run: %w", err)
	}
	h := sha256.New()
	for _, id := range ids {
		h.Write([]byte(id))
		h.Write([]byte{0})
	}
	fp := fmt.Sprintf("%x", h.Sum(nil))
	s.scanMu.Lock()
	rs := s.scans[runID]
	s.scanMu.Unlock()
	if rs == nil || rs.fp != fp {
		if rs, err = s.refreshScan(ctx, runID, rs, fp, ids); err != nil {
			return nil, err
		}
	}
	out := make([]RunValue, 0, len(rs.small)+len(rs.big))
	for _, v := range rs.small {
		out = append(out, v)
	}
	for _, id := range rs.big {
		c, err := s.Content(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("values: content %s: %w", id, err)
		}
		out = append(out, RunValue{ID: id, Label: rs.label[id], Content: c})
	}
	return out, nil
}

// refreshScan builds a new snapshot for ids, reusing old's entries for ids it already classified.
// old is only read.
func (s *Store) refreshScan(ctx context.Context, runID string, old *runScan, fp string, ids []string) (*runScan, error) {
	rs := &runScan{fp: fp, small: map[string]RunValue{}, label: map[string]Label{}, seen: make(map[string]struct{}, len(ids))}
	for _, id := range ids {
		rs.seen[id] = struct{}{}
		if old != nil {
			if _, ok := old.seen[id]; ok {
				if l, ok := old.label[id]; ok {
					rs.label[id] = l
					if v, ok := old.small[id]; ok {
						rs.small[id] = v
					} else {
						rs.big = append(rs.big, id)
					}
				}
				continue
			}
		}
		l, err := s.Effective(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("values: label %s: %w", id, err)
		}
		if l.Confidentiality == ConfPublic && len(l.Tags) == 0 {
			continue // public and untagged: nothing to scan for
		}
		c, err := s.Content(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("values: content %s: %w", id, err)
		}
		l.Endorsed = false
		rs.label[id] = l
		if len(c) <= InlineMax {
			rs.small[id] = RunValue{ID: id, Label: l, Content: c}
		} else {
			rs.big = append(rs.big, id)
		}
	}
	s.scanMu.Lock()
	if s.scans == nil {
		s.scans = map[string]*runScan{}
	}
	if len(s.scans) >= maxScanRuns {
		for k := range s.scans { // evict one arbitrary run
			delete(s.scans, k)
			break
		}
	}
	s.scans[runID] = rs
	s.scanMu.Unlock()
	return rs, nil
}

// Tagged returns the live values of the run that carry tag in their OWN tags (not the lineage
// union), with decrypted content, for tag redaction. Any unreadable value is an error: a redaction
// must not silently skip one.
func (s *Store) Tagged(ctx context.Context, runID, tag string) ([]RunValue, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT id, value_type FROM "values" WHERE run_id = $1 AND $2 = ANY(tags) AND expires_at > $3 ORDER BY id`,
		runID, tag, s.now())
	if err != nil {
		return nil, fmt.Errorf("values: list tagged: %w", err)
	}
	defer rows.Close()
	var out []RunValue
	for rows.Next() {
		var v RunValue
		if err := rows.Scan(&v.ID, &v.ValueType); err != nil {
			return nil, fmt.Errorf("values: list tagged: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("values: list tagged: %w", err)
	}
	rows.Close()
	for i := range out {
		c, err := s.Content(ctx, out[i].ID)
		if err != nil {
			return nil, fmt.Errorf("values: content %s: %w", out[i].ID, err)
		}
		out[i].Content = c
	}
	return out, nil
}

// SealText encrypts text with the value key, bound to aad (for example a tool call id and
// parameter). It is how a sensitive planner literal is kept in tool_calls.args_refs: never in
// plaintext. OpenText is the inverse.
func (s *Store) SealText(aad string, plaintext []byte) ([]byte, error) { return s.seal(aad, plaintext) }

// OpenText decrypts what SealText produced for the same aad.
func (s *Store) OpenText(aad string, sealed []byte) ([]byte, error) { return s.open(aad, sealed) }

// Fingerprint is a keyed, salted fingerprint of data for the audit trail and approval binding: it
// lets two records be matched without storing or revealing the data, and (unlike a plain hash) a
// reader of the database cannot confirm a guess offline. The key is derived from the value key per
// purpose; salt (for example the run id) separates contexts.
func (s *Store) Fingerprint(purpose, salt string, data []byte) string {
	k := hmac.New(sha256.New, s.key)
	k.Write([]byte("warden/fingerprint/" + purpose))
	m := hmac.New(sha256.New, k.Sum(nil))
	m.Write([]byte(salt))
	m.Write([]byte{0})
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// expireCache empties the cache once it is older than labelCacheMaxAge. Caller holds s.mu.
func (s *Store) expireCache() {
	now := s.now()
	if s.since.IsZero() || len(s.cache) == 0 {
		s.since = now
		return
	}
	if now.Sub(s.since) > labelCacheMaxAge {
		s.cache = map[string]Label{}
		s.gen++
		s.since = now
	}
}

// fill caches l for id unless the cache was invalidated after gen was captured: that read is
// returned to the caller but never stored.
func (s *Store) fill(id string, l Label, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return
	}
	if len(s.cache) >= maxCache {
		for k := range s.cache { // evict one arbitrary entry
			delete(s.cache, k)
			break
		}
	}
	s.cache[id] = cloneLabel(l)
}
