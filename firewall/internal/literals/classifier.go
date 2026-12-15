// Package literals classifies the text a planner writes into a plan (design 6.2, task 8b): which
// confidentiality and data tags it carries. Deterministic rules always run; the local classifier
// model (gateway key "classifier", never a cloud model) can only raise the result. When the model
// cannot answer the text is labelled internal + "unclassified" (fail closed). The text itself is
// never logged, cached in the clear, or put in an error.
package literals

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/senaa07/warden/firewall/internal/values"
)

// Source says where a classification came from (recorded in the audit row).
type Source string

// Classification sources.
const (
	SourceRules    Source = "rules"
	SourceLLM      Source = "llm"
	SourceFallback Source = "fallback"
	SourceCache    Source = "cache"
)

// TagUnclassified marks text the classifier could not judge.
const TagUnclassified = "unclassified"

const (
	// DefaultTimeout bounds the whole model step (both attempts).
	DefaultTimeout = 10 * time.Second
	// CacheSize is the number of results kept.
	CacheSize = 4096
	// MaxLLMRunes is the longest text sent to the model; longer text is not classifiable (fallback).
	MaxLLMRunes = 8000
	reasonRunes = 240
)

// Bundle is what classification needs from the run's pinned policy bundle.
type Bundle struct {
	SHA   []byte
	Terms []Term
}

// NewBundle builds a Bundle from the bundle's data_rules (an absent literal_terms is no terms).
func NewBundle(sha []byte, dataRules any) (Bundle, error) {
	t, err := ParseTerms(dataRules)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{SHA: sha, Terms: t}, nil
}

// Option adjusts one classification.
type Option func(*options)

type options struct{ recipient bool }

// Recipient marks the text as a recipient argument: an email address there is expected and is not
// a finding.
func Recipient() Option { return func(o *options) { o.recipient = true } }

// Config configures a Classifier. An empty URL or Key means the model step is unavailable and every
// text of three words or more falls back (fail closed).
type Config struct {
	URL     string
	Key     string
	Timeout time.Duration
	HTTP    *http.Client
	Log     *slog.Logger
}

// Classifier classifies planner literals. It is safe for concurrent use.
type Classifier struct {
	cfg   Config
	cache *lru
}

// New returns a Classifier.
func New(cfg Config) *Classifier {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{}
	}
	return &Classifier{cfg: cfg, cache: newLRU(CacheSize)}
}

func (c *Classifier) logger() *slog.Logger {
	if c.cfg.Log != nil {
		return c.cfg.Log
	}
	return slog.Default()
}

// Classify labels text. Integrity is always trusted (the planner sees only the user's query and
// metadata); readers are public (a planner literal is the user's own text, so confidentiality
// above public is handled by the sink rules, not by readers). The error is only for a canceled
// request; a model that cannot answer is not an error, it is the fallback label.
func (c *Classifier) Classify(ctx context.Context, text string, b Bundle, opts ...Option) (values.Label, Source, string, error) {
	var o options
	for _, f := range opts {
		f(&o)
	}
	if err := ctx.Err(); err != nil {
		return values.Label{}, "", "", fmt.Errorf("classify literal: %w", err)
	}
	key := cacheKey(text, b.SHA, o.recipient)
	if r, ok := c.cache.get(key); ok {
		return r.label(), SourceCache, r.reason, nil
	}
	hits := detect(text, o.recipient)
	hits = append(hits, termHits(text, b.Terms)...)
	conf, tags, names := values.ConfPublic, []string{}, []string{}
	for _, h := range hits {
		conf = maxConf(conf, h.conf)
		tags = append(tags, h.tags...)
		names = append(names, h.name)
	}
	reason := ""
	if len(names) > 0 {
		reason = "rules: " + strings.Join(names, ", ")
	}
	src := SourceRules
	if len(strings.Fields(text)) >= 3 && conf != values.ConfRestricted {
		ans, err := c.ask(ctx, text)
		switch {
		case err == nil:
			conf = maxConf(conf, ans.Confidentiality)
			tags = append(tags, ans.Tags...)
			src = SourceLLM
			reason = joinReason(reason, "llm: "+scrub(ans.Reason, text))
		case errors.Is(err, context.Canceled) && ctx.Err() != nil:
			return values.Label{}, "", "", fmt.Errorf("classify literal: %w", ctx.Err())
		default:
			// Fail closed: at least internal and tagged unclassified, never cached.
			c.logger().Warn("literal classifier unavailable; labelling internal+unclassified", "cause", causeOf(err))
			conf = maxConf(conf, values.ConfInternal)
			tags = append(tags, TagUnclassified)
			r := result{conf: conf, tags: normTags(tags), reason: joinReason(reason, "fallback: "+causeOf(err))}
			return r.label(), SourceFallback, r.reason, nil
		}
	}
	if reason == "" {
		reason = "no sensitive pattern"
	}
	r := result{conf: conf, tags: normTags(tags), reason: trunc(reason, reasonRunes)}
	c.cache.put(key, r)
	return r.label(), src, r.reason, nil
}

// Fallback is the label of text that could not be classified at all (no classifier configured).
func Fallback(cause string) (values.Label, Source, string) {
	r := result{conf: values.ConfInternal, tags: []string{TagUnclassified}, reason: "fallback: " + cause}
	return r.label(), SourceFallback, r.reason
}

type result struct {
	conf   string
	tags   []string
	reason string
}

func (r result) label() values.Label {
	return values.Label{Integrity: values.Trusted, Confidentiality: r.conf, Readers: []string{values.Public}, Tags: slices.Clone(r.tags)}
}

func normTags(t []string) []string {
	out := slices.Clone(t)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		return []string{}
	}
	return out
}

var confOrder = map[string]int{values.ConfPublic: 0, values.ConfInternal: 1, values.ConfConfidential: 2, values.ConfRestricted: 3}

func maxConf(a, b string) string {
	ra, oka := confOrder[a]
	rb, okb := confOrder[b]
	if !oka || !okb { // unknown on either side: the most restrictive
		return values.ConfRestricted
	}
	if rb > ra {
		return b
	}
	return a
}

func joinReason(a, b string) string {
	if a == "" {
		return trunc(b, reasonRunes)
	}
	return trunc(a+"; "+b, reasonRunes)
}

func trunc(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// scrub keeps the model's reason out of the audit row when it quotes the text: a window of 12
// bytes of the reason found in the text means the reason repeats the text.
func scrub(reason, text string) string {
	reason = strings.TrimSpace(reason)
	lr, lt := strings.ToLower(reason), strings.ToLower(text)
	for i := 0; i+12 <= len(lr); i++ {
		if !utf8.RuneStart(lr[i]) {
			continue
		}
		if strings.Contains(lt, lr[i:i+12]) {
			return "reason withheld (quotes the text)"
		}
	}
	return reason
}

func cacheKey(text string, bundleSHA []byte, recipient bool) string {
	h := sha256.Sum256([]byte(text))
	k := append(h[:], bundleSHA...)
	if recipient {
		k = append(k, 'r')
	}
	return string(k)
}

// lru is a small fixed-size LRU.
type lru struct {
	mu    sync.Mutex
	max   int
	order *list.List
	byKey map[string]*list.Element
}

type lruEntry struct {
	key string
	val result
}

func newLRU(maxEntries int) *lru {
	return &lru{max: maxEntries, order: list.New(), byKey: map[string]*list.Element{}}
}

func (l *lru) get(k string) (result, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.byKey[k]
	if !ok {
		return result{}, false
	}
	l.order.MoveToFront(e)
	return e.Value.(*lruEntry).val, true
}

func (l *lru) put(k string, v result) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.byKey[k]; ok {
		e.Value.(*lruEntry).val = v
		l.order.MoveToFront(e)
		return
	}
	l.byKey[k] = l.order.PushFront(&lruEntry{k, v})
	for l.order.Len() > l.max {
		last := l.order.Back()
		l.order.Remove(last)
		delete(l.byKey, last.Value.(*lruEntry).key)
	}
}
