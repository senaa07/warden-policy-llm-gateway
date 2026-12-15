package main

import (
	"bufio"
	"os"
	"strings"
)

// loadEnv layers the process environment over .env over env.example (the same order as the
// Makefile and the Python scripts) and returns a lookup.
func loadEnv(getenv func(string) string) func(string) string {
	files := map[string]string{}
	for _, f := range []string{"env.example", ".env", ".env.local"} {
		for k, v := range readEnvFile(f) {
			files[k] = v
		}
	}
	return func(key string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return files[key]
	}
}

// readEnvFile parses KEY=VALUE lines. A missing or unreadable file contributes nothing: the
// process environment may carry everything.
func readEnvFile(path string) map[string]string {
	f, err := os.Open(path) //nolint:gosec // G304: fixed file names in the working directory
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `'"`)
	}
	return out
}
