package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/senaa07/warden/firewall/internal/governance"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/values"
)

// OutputLabel is the label a tool declares for its output (spec 7.2).
type OutputLabel struct {
	Integrity       string   `yaml:"integrity"`
	Confidentiality string   `yaml:"confidentiality"`
	Readers         []string `yaml:"readers"` // "$user" or a principal/group id
	// Tags are data tags of the whole output (pii, financial, ...).
	Tags []string `yaml:"tags"`
	// Fields labels parts of a structured (JSON) output by path, e.g. "salary" or "[*].salary".
	Fields map[string]FieldLabel `yaml:"fields"`
}

// FieldLabel is the label of one output field. Unset attributes inherit the output's default
// label; a field marked Forbidden is removed from the output and replaced by <field_name/>.
type FieldLabel struct {
	Confidentiality string   `yaml:"confidentiality"`
	Integrity       string   `yaml:"integrity"`
	Readers         []string `yaml:"readers"`
	Tags            []string `yaml:"tags"`
	Forbidden       bool     `yaml:"forbidden"`
}

// SinkAnnotation marks one tool parameter as a sink.
type SinkAnnotation struct {
	Param             string `yaml:"param" json:"param"`
	Kind              string `yaml:"kind" json:"kind"` // recipient | data | url | code | amount | path
	RequiresIntegrity string `yaml:"requires_integrity" json:"requires_integrity,omitempty"`
}

// ToolAnnotation is the per-tool annotation.
type ToolAnnotation struct {
	Risk   string           `yaml:"risk"`
	Output OutputLabel      `yaml:"output"`
	Sinks  []SinkAnnotation `yaml:"sinks"`
}

// DefinitionAnnotation is the static tool definition of a server that has no MCP server to list
// (executor pyexec). Sync pins it exactly like a tools/list result, and every call re-checks it
// the same way, so changing it is a definition change (quarantine, rug_pull event).
type DefinitionAnnotation struct {
	Name        string         `yaml:"name"`
	Description string         `yaml:"description"`
	InputSchema map[string]any `yaml:"inputSchema"`
}

// ServerAnnotation is one tools/annotations/<server>.yaml file.
type ServerAnnotation struct {
	Server      string `yaml:"server"`
	URL         string `yaml:"url"`
	DefaultRisk string `yaml:"default_risk"`
	// Executor is who runs the server's tools: "sandbox" (the firewall over MCP, default) or
	// "external" (the caller runs them and posts the result). It is a registry property.
	// A third executor, "pyexec", runs code in a per-call sandbox (no MCP server): it takes its tool
	// definition from Definition.
	Executor   string                `yaml:"executor"`
	Definition *DefinitionAnnotation `yaml:"definition"`
	// Image is the local image the sandbox manager runs (pinned by `make images`); Profile is the
	// sandbox profile (tool-readonly | tool-egress | code-exec); EgressAllowlist holds host:port
	// entries and is set iff Profile is tool-egress. External servers run nothing, so take none.
	Image           string                    `yaml:"image"`
	Profile         string                    `yaml:"profile"`
	EgressAllowlist []string                  `yaml:"egress_allowlist"`
	Tools           map[string]ToolAnnotation `yaml:"tools"`
}

var (
	risks      = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	integrity  = map[string]bool{"untrusted": true, "trusted": true}
	confLevels = map[string]bool{"public": true, "internal": true, "confidential": true, "restricted": true}
	sinkKinds  = map[string]bool{"recipient": true, "data": true, "url": true, "code": true, "amount": true, "path": true}
)

// Reader tokens: "$user" (the run's user), "public" (everyone), or a principal/group id.
const (
	readerUser   = "$user"
	readerPublic = "public"
)

var principalID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]*$`)

func validateReaders(where string, readers []string) error {
	if len(readers) == 0 {
		return fmt.Errorf("annotations %s: readers must not be empty", where)
	}
	for _, r := range readers {
		if r == readerUser || r == readerPublic {
			continue
		}
		if !principalID.MatchString(r) {
			return fmt.Errorf("annotations %s: bad readers token %q (want $user, public or a principal id)", where, r)
		}
	}
	if len(readers) > 1 {
		for _, r := range readers {
			if r == readerPublic {
				return fmt.Errorf("annotations %s: readers token public cannot be combined with others", where)
			}
		}
	}
	return nil
}

// CheckAnnotations verifies that every principal/group id used in readers exists. It fails
// loudly rather than letting a misspelled id become a label nobody can read.
func (r *Registry) CheckAnnotations(ctx context.Context) error {
	seen := map[string]bool{}
	for _, a := range r.anns {
		for tool, t := range a.Tools {
			ids := slices.Clone(t.Output.Readers)
			for _, f := range t.Output.Fields {
				ids = append(ids, f.Readers...)
			}
			for _, id := range ids {
				if id == readerUser || id == readerPublic || seen[id] {
					continue
				}
				var ok bool
				if err := r.db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM principals WHERE id=$1)`, id).Scan(&ok); err != nil {
					return fmt.Errorf("annotations: check readers: %w", err)
				}
				if !ok {
					return fmt.Errorf("annotations %s.%s: readers principal %q does not exist", a.Server, tool, id)
				}
				seen[id] = true
			}
		}
	}
	return nil
}

func (a *ServerAnnotation) validate() error {
	if a.Server == "" || (a.URL == "" && a.Executor != ExecutorPyexec) {
		return fmt.Errorf("annotations: server and url are required")
	}
	if !risks[a.DefaultRisk] {
		return fmt.Errorf("annotations %s: bad default_risk %q", a.Server, a.DefaultRisk)
	}
	if a.Executor != "" && a.Executor != "sandbox" && a.Executor != "external" && a.Executor != ExecutorPyexec {
		return fmt.Errorf("annotations %s: bad executor %q", a.Server, a.Executor)
	}
	if err := a.validateSandbox(); err != nil {
		return err
	}
	if err := a.validateDefinition(); err != nil {
		return err
	}
	for name, t := range a.Tools {
		if !risks[t.Risk] || !integrity[t.Output.Integrity] || !confLevels[t.Output.Confidentiality] {
			return fmt.Errorf("annotations %s.%s: bad risk/output label", a.Server, name)
		}
		if err := validateReaders(a.Server+"."+name, t.Output.Readers); err != nil {
			return err
		}
		if err := validateOutputFields(a.Server+"."+name, t.Output); err != nil {
			return err
		}
		for _, s := range t.Sinks {
			if s.Param == "" || !sinkKinds[s.Kind] || (s.RequiresIntegrity != "" && !integrity[s.RequiresIntegrity]) {
				return fmt.Errorf("annotations %s.%s: bad sink %q", a.Server, name, s.Param)
			}
		}
	}
	return nil
}

// ExecutorPyexec is the executor of the per-call code sandbox.
const ExecutorPyexec = "pyexec"

// ExecutorExternal marks servers whose tools the caller runs (no sandbox, no image).
const ExecutorExternal = "external"

func (a *ServerAnnotation) validateDefinition() error {
	if a.Executor != ExecutorPyexec {
		if a.Definition != nil {
			return fmt.Errorf("annotations %s: definition is only for executor pyexec", a.Server)
		}
		return nil
	}
	d := a.Definition
	if d == nil || d.Name == "" || d.Description == "" || len(d.InputSchema) == 0 {
		return fmt.Errorf("annotations %s: executor pyexec needs a definition with name, description and inputSchema", a.Server)
	}
	if a.Profile != "code-exec" || a.URL != "" {
		return fmt.Errorf("annotations %s: executor pyexec runs profile code-exec and has no url", a.Server)
	}
	if _, ok := a.Tools[d.Name]; !ok || len(a.Tools) != 1 {
		return fmt.Errorf("annotations %s: executor pyexec has exactly one tool, named like its definition (%q)", a.Server, d.Name)
	}
	return nil
}

// StaticLister lists the one tool of a pyexec server from its annotation. It is the pyexec
// counterpart of an MCP session's tools/list.
type StaticLister struct{ A *ServerAnnotation }

// Server implements Lister.
func (l StaticLister) Server() string { return l.A.Server }

// ListTools implements Lister.
func (l StaticLister) ListTools(context.Context) ([]mcpclient.ToolDef, error) {
	d := l.A.Definition
	if d == nil {
		return nil, fmt.Errorf("registry: server %s has no static definition", l.A.Server)
	}
	schema, err := json.Marshal(d.InputSchema)
	if err != nil {
		return nil, fmt.Errorf("registry: definition of %s: %w", l.A.Server, err)
	}
	return []mcpclient.ToolDef{{Name: d.Name, Description: d.Description, InputSchema: schema}}, nil
}

var sandboxProfiles = map[string]bool{"tool-readonly": true, "tool-egress": true, "code-exec": true}

func (a *ServerAnnotation) validateSandbox() error {
	if a.Executor == "external" {
		if a.Image != "" || a.Profile != "" || len(a.EgressAllowlist) > 0 {
			return fmt.Errorf("annotations %s: an external server takes no image, profile or egress_allowlist", a.Server)
		}
		return nil
	}
	if !sandboxProfiles[a.Profile] {
		return fmt.Errorf("annotations %s: bad profile %q (want tool-readonly, tool-egress or code-exec)", a.Server, a.Profile)
	}
	if (a.Profile == "tool-egress") != (len(a.EgressAllowlist) > 0) {
		return fmt.Errorf("annotations %s: egress_allowlist must be set exactly when profile is tool-egress", a.Server)
	}
	for _, e := range a.EgressAllowlist {
		host, port, err := net.SplitHostPort(e)
		if err != nil || host == "" {
			return fmt.Errorf("annotations %s: bad egress_allowlist entry %q (want host:port)", a.Server, e)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("annotations %s: bad port in egress_allowlist entry %q", a.Server, e)
		}
	}
	return nil
}

func validateTags(where string, tags []string) error {
	for _, t := range tags {
		if !values.ValidTag(t) {
			return fmt.Errorf("annotations %s: bad tag %q (lowercase letters, digits, _ and -)", where, t)
		}
	}
	return nil
}

func validateOutputFields(where string, o OutputLabel) error {
	if err := validateTags(where, o.Tags); err != nil {
		return err
	}
	for path, f := range o.Fields {
		w := where + ".output.fields[" + path + "]"
		if _, err := governance.ParsePath(path); err != nil {
			return fmt.Errorf("annotations %s: %w", w, err)
		}
		if f.Confidentiality != "" && !confLevels[f.Confidentiality] {
			return fmt.Errorf("annotations %s: bad confidentiality %q", w, f.Confidentiality)
		}
		if f.Integrity != "" && !integrity[f.Integrity] {
			return fmt.Errorf("annotations %s: bad integrity %q", w, f.Integrity)
		}
		if len(f.Readers) > 0 {
			if err := validateReaders(w, f.Readers); err != nil {
				return err
			}
		}
		if err := validateTags(w, f.Tags); err != nil {
			return err
		}
		if f.Forbidden && (f.Confidentiality != "" || f.Integrity != "" || len(f.Readers) > 0 || len(f.Tags) > 0) {
			return fmt.Errorf("annotations %s: a forbidden field takes no other attributes", w)
		}
	}
	return nil
}

// LoadAnnotations reads every *.yaml file in dir, keyed by server name.
func LoadAnnotations(dir string) (map[string]*ServerAnnotation, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("annotations: no *.yaml files in %s", dir)
	}
	out := map[string]*ServerAnnotation{}
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // G304: operator-configured annotations directory
		if err != nil {
			return nil, err
		}
		var a ServerAnnotation
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true)
		if err := dec.Decode(&a); err != nil {
			return nil, fmt.Errorf("annotations %s: %w", f, err)
		}
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out[a.Server] = &a
	}
	return out, nil
}

// URLs maps server name to MCP endpoint.
func URLs(anns map[string]*ServerAnnotation) map[string]string {
	m := make(map[string]string, len(anns))
	for k, a := range anns {
		m[k] = a.URL
	}
	return m
}
