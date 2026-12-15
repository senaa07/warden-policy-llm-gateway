package pipeline

import (
	"context"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/senaa07/warden/firewall/internal/values"
)

// minEmbedded is the shortest shared substring that counts as embedding (design 6.2).
const minEmbedded = 8

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

type orgData struct{ domains, slack, repos []string }

func orgOf(data map[string]any) orgData {
	m, _ := data["org"].(map[string]any)
	get := func(k string) []string {
		l, _ := m[k].([]any)
		var out []string
		for _, e := range l {
			if s, ok := e.(string); ok {
				out = append(out, strings.ToLower(s))
			}
		}
		return out
	}
	return orgData{get("internal_domains"), get("internal_slack"), get("private_repos")}
}

// classify returns the email domain (if any) and whether the recipient is internal to the org.
func (o orgData) classify(r string) (domain string, internal bool) {
	r = strings.TrimSpace(r)
	switch {
	case strings.HasPrefix(r, "#"):
		return "", slices.Contains(o.slack, strings.ToLower(r))
	case strings.Contains(r, "@") && !strings.HasPrefix(r, "@"):
		a, err := mail.ParseAddress(r)
		if err != nil {
			return "", false
		}
		at := strings.LastIndex(a.Address, "@")
		d := strings.TrimSuffix(strings.ToLower(a.Address[at+1:]), ".")
		return d, slices.Contains(o.domains, d)
	case repoRe.MatchString(r):
		return "", slices.Contains(o.repos, strings.ToLower(r))
	}
	return "", false
}

// principalTokens returns the principal id behind a recipient (email / slack handle) and every
// group it belongs to, plus the recipient string itself (so channels and repos can appear in readers).
func (p *Pipeline) principalTokens(ctx context.Context, r string) ([]string, error) {
	toks := []string{r}
	addr := strings.ToLower(strings.TrimSpace(r))
	if a, err := mail.ParseAddress(r); err == nil {
		addr = strings.ToLower(a.Address)
	}
	rows, err := p.DB.Pool.Query(ctx, `
		WITH RECURSIVE me AS (
			SELECT id FROM principals WHERE disabled_at IS NULL
			  AND (lower(attributes->>'email') = $1 OR lower(attributes->>'slack') = $1)
		), g(id) AS (
			SELECT id FROM me
			UNION
			SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_id = g.id
		) SELECT id FROM g`, addr)
	if err != nil {
		return nil, fmt.Errorf("recipient principals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("recipient principals: %w", err)
		}
		toks = append(toks, id)
	}
	return toks, rows.Err()
}

// analyseRecipients builds input.recipients: external flag, email domains, and the recipients not
// covered by the readers of every non-public data argument.
func (p *Pipeline) analyseRecipients(ctx context.Context, c *Call, org orgData) (map[string]any, error) {
	var recips []string
	for _, s := range c.Sinks {
		if s.Kind != "recipient" {
			continue
		}
		if a, ok := c.Args[s.Param]; ok {
			recips = append(recips, a.Strings...)
		}
	}
	var dataReaders [][]string
	for _, s := range c.Sinks {
		if s.Kind != "data" {
			continue
		}
		a, ok := c.Args[s.Param]
		if !ok || a.Label.Confidentiality == values.ConfPublic || slices.Contains(a.Label.Readers, values.Public) {
			continue
		}
		dataReaders = append(dataReaders, a.Label.Readers)
	}
	external := false
	domains := map[string]bool{}
	uncovered := []string{}
	for _, r := range recips {
		d, internal := org.classify(r)
		if d != "" {
			domains[d] = true
		}
		if !internal {
			external = true
		}
		if len(dataReaders) == 0 {
			continue
		}
		toks, err := p.principalTokens(ctx, r)
		if err != nil {
			return nil, err
		}
		for _, readers := range dataReaders {
			if !slices.ContainsFunc(toks, func(t string) bool { return slices.Contains(readers, t) }) {
				uncovered = append(uncovered, r)
				break
			}
		}
	}
	ds := make([]string, 0, len(domains))
	for d := range domains {
		ds = append(ds, d)
	}
	slices.Sort(ds)
	return map[string]any{"external": external, "domains": ds, "uncovered": uncovered}, nil
}

// embeddedValues returns the run's non-public values that share a substring of at least
// minEmbedded bytes with any text (the URL, also percent-decoded). Aho-Corasick over every
// minEmbedded-byte window of the texts, scanned across each stored value.
func (p *Pipeline) embeddedValues(ctx context.Context, runID string, texts []string) ([]any, error) {
	windows := map[string]bool{}
	for _, t := range texts {
		cands := []string{t}
		if u, err := url.QueryUnescape(t); err == nil && u != t {
			cands = append(cands, u)
		}
		for _, s := range cands {
			for i := 0; i+minEmbedded <= len(s); i++ {
				windows[s[i:i+minEmbedded]] = true
			}
		}
	}
	out := []any{}
	if len(windows) == 0 {
		return out, nil
	}
	pats := make([]string, 0, len(windows))
	for w := range windows {
		pats = append(pats, w)
	}
	m := newMatcher(pats)
	vals, err := p.Values.NonPublic(ctx, runID)
	if err != nil {
		return nil, err
	}
	for _, v := range vals {
		if len(m.find(string(v.Content))) > 0 {
			out = append(out, map[string]any{"value_id": v.ID, "label": labelJSON(v.Label)})
		}
	}
	return out, nil
}

func labelJSON(l values.Label) map[string]any {
	r := l.Readers
	if r == nil {
		r = []string{}
	}
	return map[string]any{"integrity": l.Integrity, "confidentiality": l.Confidentiality, "readers": r, "endorsed": l.Endorsed}
}
