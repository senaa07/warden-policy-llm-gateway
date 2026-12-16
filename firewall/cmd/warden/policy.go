package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/tester"
	"go.yaml.in/yaml/v3"
)

const maxRegoFile = 1 << 20

func (a *app) policy(cmd string, args []string) error {
	switch cmd {
	case "test":
		return a.policyTest(args)
	case "activate":
		return a.policyActivate(args)
	}
	return usagef("unknown policy command %q (test, activate)", cmd)
}

// policyTest runs the Rego unit tests in-process (the same OPA the firewall embeds).
func (a *app) policyTest(args []string) error {
	dir := "policies"
	switch len(args) {
	case 0:
	case 1:
		dir = args[0]
	default:
		return usagef("usage: warden policy test [DIR]")
	}
	// The repo's policies/ directory also holds bundle YAML (data); several of those cannot be merged
	// into one document, so load only the Rego dirs when the layout is the repo's.
	paths := []string{dir}
	if _, err := os.Stat(filepath.Join(dir, "rego")); err == nil { //nolint:gosec // operator-supplied CLI path
		paths = []string{filepath.Join(dir, "rego"), filepath.Join(dir, "tests")}
	}
	results, err := tester.Run(context.Background(), paths...)
	if err != nil {
		return &failure{fmt.Sprintf("policy test: %v", err)}
	}
	failed := 0
	for _, r := range results {
		switch {
		case r.Error != nil:
			failed++
			a.outf("ERROR %s: %v\n", r.Name, r.Error)
		case r.Fail:
			failed++
			a.outf("FAIL  %s\n", r.Name)
		}
	}
	a.outf("%d tests, %d failed\n", len(results), failed)
	if len(results) == 0 {
		return &failure{fmt.Sprintf("no tests found under %s", dir)}
	}
	if failed > 0 {
		return &failure{}
	}
	return nil
}

// policyActivate uploads a bundle: the YAML file and every .rego file of its rego directory
// (default: ../rego next to the bundles directory).
func (a *app) policyActivate(args []string) error {
	fs := newFlags("policy activate", a.errw)
	regoDir := fs.String("rego-dir", "", "directory with the bundle's .rego files (default: ../rego of the bundle file)")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 {
		return usagef("usage: warden policy activate <bundle.yaml> [--rego-dir DIR]")
	}
	yamlPath := pos[0]
	if *regoDir == "" {
		*regoDir = filepath.Join(filepath.Dir(yamlPath), "..", "rego")
	}
	yamlBytes, err := readLimited(yamlPath)
	if err != nil {
		return &failure{err.Error()}
	}
	var head struct {
		Agent   string `yaml:"agent"`
		Version string `yaml:"version"`
	}
	if err := yaml.Unmarshal(yamlBytes, &head); err != nil || head.Agent == "" {
		return &failure{fmt.Sprintf("%s: not a policy bundle (needs a string field agent): %v", yamlPath, err)}
	}
	entries, err := os.ReadDir(*regoDir)
	if err != nil {
		return &failure{fmt.Sprintf("rego dir: %v", err)}
	}
	rego := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rego") || strings.HasSuffix(e.Name(), "_test.rego") {
			continue
		}
		b, err := readLimited(filepath.Join(*regoDir, e.Name()))
		if err != nil {
			return &failure{err.Error()}
		}
		rego[e.Name()] = string(b)
	}
	if len(rego) == 0 {
		return &failure{fmt.Sprintf("no .rego files in %s", *regoDir)}
	}
	raw, err := a.call("POST", "/admin/policy/"+url.PathEscape(head.Agent)+"/activate", nil,
		map[string]any{"yaml": string(yamlBytes), "rego": rego}, true)
	if err != nil {
		return err
	}
	var resp struct {
		BundleID string `json:"bundle_id"`
		SHA256   string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unreadable activate response: %w", err)
	}
	names := make([]string, 0, len(rego))
	for n := range rego {
		names = append(names, n)
	}
	sort.Strings(names)
	a.outf("activated %s %s (%s)\n  rego: %s\n  sha256: %s\n", head.Agent, head.Version, resp.BundleID, strings.Join(names, ", "), resp.SHA256)
	return nil
}

func readLimited(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the bundle files
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) > maxRegoFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxRegoFile)
	}
	return b, nil
}
