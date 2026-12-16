// Package policy compiles policy bundles (YAML data + Rego) and evaluates tool calls with an
// embedded OPA prepared query.
package policy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/open-policy-agent/opa/v1/util"
	"go.yaml.in/yaml/v3"

	"github.com/senaa07/warden/firewall/internal/canon"
)

// DecisionQuery is the prepared query every bundle must answer.
const DecisionQuery = "data.warden.toolcall.decision"

// Bundle is a compiled, immutable policy bundle.
type Bundle struct {
	Name    string // yaml "agent"
	Version string
	SHA256  []byte         // sha256(JCS(yaml as JSON) || rego sources sorted by path)
	Data    map[string]any // goes to OPA as data.bundle
	Rego    map[string][]byte

	prepared rego.PreparedEvalQuery
}

// Compile parses the YAML, validates its schema, checks the Rego compiles against a restricted
// builtin set (no network, runtime or randomness builtins) and defines the decision rule, and
// returns the bundle. Nothing is evaluated.
func Compile(yamlBytes []byte, regoFiles map[string][]byte) (*Bundle, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(yamlBytes, &doc); err != nil {
		return nil, fmt.Errorf("policy: yaml: %w", err)
	}
	name, _ := doc["agent"].(string)
	version, _ := doc["version"].(string)
	if name == "" || version == "" {
		return nil, errors.New("policy: bundle yaml needs string fields agent and version")
	}
	if len(regoFiles) == 0 {
		return nil, errors.New("policy: bundle has no rego files")
	}
	canonical, err := canon.JCS(doc)
	if err != nil {
		return nil, fmt.Errorf("policy: canonicalize yaml: %w", err)
	}
	// Re-read through OPA's JSON decoder so numbers have the representation OPA expects.
	var data map[string]any
	if err := util.UnmarshalJSON(canonical, &data); err != nil {
		return nil, fmt.Errorf("policy: data json: %w", err)
	}

	if err := validateData(data); err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(regoFiles))
	for p := range regoFiles {
		if !validPath(p) {
			return nil, fmt.Errorf("policy: invalid rego path %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	// Frame every part (length + bytes) so no two different bundles share a hash input.
	var h bytes.Buffer
	frame(&h, canonical)
	opts := []func(*rego.Rego){
		rego.Query(DecisionQuery),
		rego.Capabilities(restrictedCapabilities()),
		rego.Store(inmem.NewFromObject(map[string]any{"bundle": data})),
		rego.StrictBuiltinErrors(true),
	}
	definesDecision := false
	for _, p := range paths {
		frame(&h, []byte(p))
		frame(&h, regoFiles[p])
		mod, err := ast.ParseModule(p, string(regoFiles[p]))
		if err != nil {
			return nil, fmt.Errorf("policy: rego %s: %w", p, err)
		}
		definesDecision = definesDecision || hasDecisionRule(mod)
		opts = append(opts, rego.Module(p, string(regoFiles[p])))
	}
	if !definesDecision {
		return nil, errors.New("policy: rego does not define data.warden.toolcall.decision")
	}
	prepared, err := rego.New(opts...).PrepareForEval(context.Background())
	if err != nil {
		return nil, fmt.Errorf("policy: rego: %w", err)
	}
	return &Bundle{
		Name: name, Version: version,
		SHA256:   canon.SHA256(h.Bytes()),
		Data:     data,
		Rego:     regoFiles,
		prepared: prepared,
	}, nil
}

func frame(h *bytes.Buffer, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

func validPath(p string) bool {
	return p != "" && !path.IsAbs(p) && path.Clean(p) == p && !strings.HasPrefix(p, "..") &&
		strings.HasSuffix(p, ".rego") && !strings.HasSuffix(p, "_test.rego")
}

// EvalAgentPrefix is the registry id prefix of evaluation agents, the only agents whose bundles
// may switch labels off.
const EvalAgentPrefix = "agent:agentdojo-"

// IsEvalAgent reports whether agentID is an evaluation agent (agent:agentdojo-<suite>).
func IsEvalAgent(agentID string) bool {
	return strings.HasPrefix(agentID, EvalAgentPrefix) && len(agentID) > len(EvalAgentPrefix)
}

// LabelsEnabled reports whether the label rules are on. Only an explicit boolean false in the
// bundle's `labels.enabled` turns them off (the default is on); validateData has already
// rejected every other shape, and the Rego applies the same strict test.
func (b *Bundle) LabelsEnabled() bool {
	m, _ := b.Data["labels"].(map[string]any)
	off, isBool := m["enabled"].(bool)
	return !isBool || off
}

// DataJSON is the bundle data as stored in policy_bundles.data_json.
func (b *Bundle) DataJSON() ([]byte, error) { return canon.JCS(b.Data) }

// hasDecisionRule reports whether mod is package warden.toolcall and defines `decision`.
func hasDecisionRule(mod *ast.Module) bool {
	if mod.Package.Path.String() != "data.warden.toolcall" {
		return false
	}
	for _, r := range mod.Rules {
		if r.Head.Name == "decision" {
			return true
		}
	}
	return false
}

// bannedBuiltinPrefixes are builtins uploaded Rego may not use: network access, runtime
// introspection and nondeterminism (a decision must be a function of input and bundle data).
var bannedBuiltinPrefixes = []string{"http.", "net.lookup", "opa.runtime", "rand.", "uuid.", "trace"}

// restrictedCapabilities is the OPA feature set minus bannedBuiltinPrefixes, with no network.
func restrictedCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	kept := caps.Builtins[:0:0]
	for _, b := range caps.Builtins {
		banned := false
		for _, p := range bannedBuiltinPrefixes {
			if strings.HasPrefix(b.Name, p) {
				banned = true
				break
			}
		}
		if !banned {
			kept = append(kept, b)
		}
	}
	caps.Builtins = kept
	caps.AllowNet = []string{}
	return caps
}
