package policy

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

// EvalTimeout bounds one evaluation (spec 12.4: slower than this is PDP_UNAVAILABLE).
const EvalTimeout = 50 * time.Millisecond

// Effects a bundle may return.
const (
	EffectAllow           = "allow"
	EffectRequireApproval = "require_approval"
	EffectDeny            = "deny"
)

// ErrUnavailable wraps every failure to obtain a decision; callers map it to PDP_UNAVAILABLE.
var ErrUnavailable = errors.New("policy: decision unavailable")

// Decision is the result of data.warden.toolcall.decision.
type Decision struct {
	Effect  string   `json:"effect"`
	Reasons []string `json:"reasons"`
	// Redactions are "<tag>:<param>" pairs: sink arguments whose tagged data the firewall replaces
	// with <tag/> before the call runs (only meaningful when the call is allowed).
	Redactions []string `json:"redactions"`
	// Confirm says the run's user must confirm this exact call before it runs.
	Confirm bool `json:"confirm"`
}

// Engine evaluates tool calls against one compiled bundle.
type Engine struct {
	bundle *Bundle
}

// NewEngine returns the engine for a compiled bundle (the query was prepared once in Compile).
func NewEngine(b *Bundle) *Engine { return &Engine{bundle: b} }

// Bundle returns the bundle the engine evaluates.
func (e *Engine) Bundle() *Bundle { return e.bundle }

// Decide evaluates input. An undefined result, an evaluation error, a malformed result or a
// timeout is an error wrapping ErrUnavailable: the caller must deny.
func (e *Engine) Decide(ctx context.Context, input map[string]any) (Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, EvalTimeout)
	defer cancel()
	rs, err := e.bundle.prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{}, fmt.Errorf("%w: eval: %w", ErrUnavailable, err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{}, fmt.Errorf("%w: decision undefined", ErrUnavailable)
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{}, fmt.Errorf("%w: decision is not an object", ErrUnavailable)
	}
	effect, ok := m["effect"].(string)
	if !ok || (effect != EffectAllow && effect != EffectRequireApproval && effect != EffectDeny) {
		return Decision{}, fmt.Errorf("%w: bad effect %v", ErrUnavailable, m["effect"])
	}
	raw, ok := m["reasons"].([]any)
	if !ok {
		return Decision{}, fmt.Errorf("%w: reasons is not a list", ErrUnavailable)
	}
	reasons, err := decodeStrings(raw, "reason")
	if err != nil {
		return Decision{}, err
	}
	var redactions []string
	if rr, present := m["redactions"]; present {
		l, ok := rr.([]any)
		if !ok {
			return Decision{}, fmt.Errorf("%w: redactions is not a list", ErrUnavailable)
		}
		if redactions, err = decodeStrings(l, "redaction"); err != nil {
			return Decision{}, err
		}
	}
	var confirm bool
	if v, present := m["confirm"]; present {
		if confirm, ok = v.(bool); !ok {
			return Decision{}, fmt.Errorf("%w: confirm is not a boolean", ErrUnavailable)
		}
	}
	return Decision{Effect: effect, Reasons: reasons, Redactions: redactions, Confirm: confirm}, nil
}

func decodeStrings(raw []any, what string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s, ok := r.(string)
		if !ok {
			return nil, fmt.Errorf("%w: non-string %s", ErrUnavailable, what)
		}
		out = append(out, s)
	}
	return out, nil
}

// Holder is the live engine, swapped atomically on activation. The zero value has no engine.
type Holder struct{ p atomic.Pointer[Engine] }

// Set installs e.
func (h *Holder) Set(e *Engine) { h.p.Store(e) }

// SetIfEmpty installs e only when no engine is loaded yet (so a startup load never overwrites
// a bundle that was activated in the meantime). It reports whether e was installed.
func (h *Holder) SetIfEmpty(e *Engine) bool { return h.p.CompareAndSwap(nil, e) }

// Ready reports whether an engine is loaded.
func (h *Holder) Ready() bool { return h.p.Load() != nil }

// Current returns the active engine or nil.
func (h *Holder) Current() *Engine { return h.p.Load() }

// Decide delegates to the active engine; with none loaded it fails closed.
func (h *Holder) Decide(ctx context.Context, input map[string]any) (Decision, error) {
	e := h.p.Load()
	if e == nil {
		return Decision{}, fmt.Errorf("%w: no active policy bundle", ErrUnavailable)
	}
	return e.Decide(ctx, input)
}
