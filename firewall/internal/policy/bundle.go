// Package policy compiles policy bundles (YAML data + Rego) and evaluates tool calls with an
// embedded OPA prepared query.
package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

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

// Compile parses the YAML, checks the Rego compiles (also catching unsafe builtins at prepare
// time) and returns the bundle. Nothing is evaluated.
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

	paths := make([]string, 0, len(regoFiles))
	for p := range regoFiles {
		if !validPath(p) {
			return nil, fmt.Errorf("policy: invalid rego path %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := bytes.NewBuffer(append([]byte(nil), canonical...))
	opts := []func(*rego.Rego){
		rego.Query(DecisionQuery),
		rego.Store(inmem.NewFromObject(map[string]any{"bundle": data})),
		rego.StrictBuiltinErrors(true),
	}
	for _, p := range paths {
		h.Write(regoFiles[p])
		opts = append(opts, rego.Module(p, string(regoFiles[p])))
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

func validPath(p string) bool {
	return p != "" && !path.IsAbs(p) && path.Clean(p) == p && !strings.HasPrefix(p, "..") &&
		strings.HasSuffix(p, ".rego") && !strings.HasSuffix(p, "_test.rego")
}

// DataJSON is the bundle data as stored in policy_bundles.data_json.
func (b *Bundle) DataJSON() ([]byte, error) { return canon.JCS(b.Data) }
