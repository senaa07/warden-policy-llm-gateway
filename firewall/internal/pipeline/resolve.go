package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/senaa07/warden/firewall/internal/values"
)

// resolver caches compiled schemas per immutable definition id.
func (p *Pipeline) schemaFor(id string, raw json.RawMessage) (*jsonschema.Resolved, error) {
	if v, ok := p.schemas.Load(id); ok {
		return v.(*jsonschema.Resolved), nil
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("pinned input_schema: %w", err)
	}
	r, err := s.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("pinned input_schema: %w", err)
	}
	p.schemas.Store(id, r)
	return r, nil
}

// stageS3 resolves refs and literals and validates the arguments against the pinned schema.
func (p *Pipeline) stageS3(ctx context.Context, c *Call) *Deny {
	// The executor is a property of the registered server; a caller may omit it or repeat it, never
	// choose a different one (that would route a tool around S9).
	registered := c.Executor
	if registered == "pyexec" {
		registered = "sandbox" // callers know it as a sandboxed tool
	}
	if c.Req.Executor != "" && c.Req.Executor != registered {
		return deny(CodeArgsInvalid, errors.New("executor does not match the registered executor of the tool's server"), CodeArgsInvalid+":executor")
	}
	c.Args = make(map[string]*argInfo, len(c.Req.Args))
	instance := make(map[string]any, len(c.Req.Args))
	for name, spec := range c.Req.Args {
		if spec.Malformed != "" {
			return deny(CodeArgsInvalid, errors.New(spec.Malformed), CodeArgsInvalid+":"+name)
		}
		a := &argInfo{}
		if spec.HasLiteral {
			var v any
			dec := json.NewDecoder(strings.NewReader(string(spec.Literal)))
			if err := dec.Decode(&v); err != nil {
				return deny(CodeArgsInvalid, err, CodeArgsInvalid+":"+name)
			}
			a.JSON, a.Literal, a.Provenance = v, true, []string{"planner_literal"}
		} else {
			if !values.ValidID(spec.Ref) {
				return deny(CodeArgsInvalid, errors.New("ref is not a value id"), CodeArgsInvalid+":"+name)
			}
			meta, err := p.Values.Meta(ctx, spec.Ref)
			switch {
			case errors.Is(err, values.ErrNotFound):
				return deny(CodeValueNotFound, err, CodeValueNotFound+":"+name)
			case err != nil:
				return deny(CodeValueUnavailable, err, CodeValueUnavailable+":"+name)
			case meta.RunID != c.Req.RunID:
				// a ref from another run is indistinguishable from a missing one
				return deny(CodeValueNotFound, errors.New("ref belongs to another run"), CodeValueNotFound+":"+name)
			}
			content, err := p.Values.Content(ctx, spec.Ref)
			switch {
			case errors.Is(err, values.ErrExpired):
				return deny(CodeValueExpired, err, CodeValueExpired+":"+name)
			case errors.Is(err, values.ErrNotFound):
				return deny(CodeValueNotFound, err, CodeValueNotFound+":"+name)
			case err != nil:
				return deny(CodeValueUnavailable, err, CodeValueUnavailable+":"+name)
			}
			j, err := jsonOf(meta.ValueType, content)
			if err != nil {
				return deny(CodeArgsInvalid, err, CodeArgsInvalid+":"+name)
			}
			a.ValueID, a.JSON = spec.Ref, j
			a.Provenance = []string{meta.ProducerKind + ":" + meta.ProducerRef}
		}
		if hasNUL(a.JSON) {
			// A NUL cannot be stored in the audit row's JSONB; refuse it here, audited, instead of
			// failing the write-ahead transaction.
			return deny(CodeArgsInvalid, errors.New("argument contains a NUL character"), CodeArgsInvalid+":"+name)
		}
		a.Strings = stringsOf(a.JSON)
		c.Args[name] = a
		instance[name] = a.JSON
	}
	rs, err := p.schemaFor(c.Pin.ID, c.Pin.InputSchema)
	if err != nil {
		return deny(CodeArgsInvalid, err)
	}
	if err := rs.Validate(instance); err != nil {
		return deny(CodeArgsInvalid, err)
	}
	return nil
}

// jsonOf turns stored content into the JSON value the tool receives, by value type.
func jsonOf(valueType string, content []byte) (any, error) {
	switch valueType {
	case "number":
		var n json.Number
		if err := json.Unmarshal(content, &n); err != nil {
			f, ferr := strconv.ParseFloat(strings.TrimSpace(string(content)), 64)
			if ferr != nil {
				return nil, fmt.Errorf("number value: %w", err)
			}
			return f, nil
		}
		f, err := n.Float64()
		if err != nil {
			return nil, err
		}
		return f, nil
	case "json":
		var v any
		if err := json.Unmarshal(content, &v); err != nil {
			return nil, fmt.Errorf("json value: %w", err)
		}
		return v, nil
	default: // text, email_address, date, file
		return string(content), nil
	}
}

// stringsOf collects the string leaves of v (a string, or an array of strings).
func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			out = append(out, stringsOf(e)...)
		}
		return out
	}
	return nil
}

// stageS4 computes the effective label of every argument: literals are trusted and classified
// (rules, then the local classifier model, raise-only; design 6.2, task 8b), refs get the lineage
// join. Callers can never supply a label.
func (p *Pipeline) stageS4(ctx context.Context, c *Call) *Deny {
	if d := p.classifyLiterals(ctx, c); d != nil {
		return d
	}
	for name, a := range c.Args {
		if a.Literal {
			continue
		}
		l, err := p.Values.Effective(ctx, a.ValueID)
		if err != nil {
			return deny(CodeLabelFailed, err, CodeLabelFailed+":"+name)
		}
		a.Label = l
	}
	return nil
}

func hasNUL(v any) bool {
	switch t := v.(type) {
	case string:
		return strings.ContainsRune(t, 0)
	case []any:
		for _, e := range t {
			if hasNUL(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range t {
			if strings.ContainsRune(k, 0) || hasNUL(e) {
				return true
			}
		}
	}
	return false
}
