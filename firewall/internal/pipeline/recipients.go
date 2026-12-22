package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/idna"

	"github.com/senaa07/warden/firewall/internal/values"
)

// minEmbedded is the shortest shared substring that counts as embedding (design 6.2).
const minEmbedded = 8

var (
	repoRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	slackRe = regexp.MustCompile(`^[#@][A-Za-z0-9._-]{1,80}$`)
	ibanRe  = regexp.MustCompile(`^[A-Za-z]{2}[0-9]{2}[A-Za-z0-9]{10,30}$`)
	hostRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// errUnparseable marks a recipient value the firewall cannot classify. It is a deny, never a skip.
var errUnparseable = errors.New("recipient is not a single parseable address, channel, repository or account")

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

// recipient is one parsed recipient: the normalized form used for lookups, its email domain (if
// any) and whether the org owns it.
type recipient struct {
	norm     string
	domain   string
	internal bool
}

// parse classifies one recipient string. Anything that is not exactly one email address, Slack
// channel or handle, repository or IBAN is errUnparseable (so a list smuggled into one string
// such as "a@acme.test, x@evil.io" is rejected, not half-checked).
func (o orgData) parse(raw string) (recipient, error) {
	r := strings.TrimSpace(raw)
	if r == "" || strings.ContainsFunc(r, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return recipient{}, errUnparseable
	}
	switch {
	case slackRe.MatchString(r):
		return recipient{norm: strings.ToLower(r), internal: slices.Contains(o.slack, strings.ToLower(r))}, nil
	case strings.Contains(r, "@"):
		a, err := mail.ParseAddress(r)
		if err != nil {
			return recipient{}, errUnparseable
		}
		at := strings.LastIndex(a.Address, "@")
		if at <= 0 {
			return recipient{}, errUnparseable
		}
		d, err := normDomain(a.Address[at+1:])
		if err != nil {
			return recipient{}, err
		}
		return recipient{norm: strings.ToLower(a.Address[:at]) + "@" + d, domain: d, internal: slices.Contains(o.domains, d)}, nil
	case repoRe.MatchString(r):
		return recipient{norm: strings.ToLower(r), internal: slices.Contains(o.repos, strings.ToLower(r))}, nil
	case ibanRe.MatchString(strings.ReplaceAll(r, " ", "")):
		return recipient{norm: strings.ToUpper(strings.ReplaceAll(r, " ", ""))}, nil
	}
	return recipient{}, errUnparseable
}

// normDomain lowercases, drops one trailing dot and converts non-ASCII labels to punycode, so
// "ACME.TEST." is acme.test and a lookalike Unicode domain can never equal an ASCII one.
func normDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if d == "" {
		return "", errUnparseable
	}
	ascii, err := idna.Punycode.ToASCII(d)
	if err != nil || !hostRe.MatchString(ascii) {
		return "", errUnparseable
	}
	return ascii, nil
}

// recipientLeaves flattens a recipient argument: a string, or arrays of them (nested arrays
// flatten). null and an empty list (also nested) mean no recipients; objects, numbers and
// booleans are errUnparseable.
func recipientLeaves(v any) ([]string, error) {
	switch t := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{t}, nil
	case []any:
		var out []string
		for _, e := range t {
			l, err := recipientLeaves(e)
			if err != nil {
				return nil, err
			}
			out = append(out, l...)
		}
		return out, nil
	}
	return nil, errUnparseable
}

// requestWords is the run's question as lowercase tokens in order. Tokens are split only at
// whitespace, list punctuation and surrounding quotes or brackets; # and @ stay part of the name
// and an apostrophe or & inside a name does not split it. Sentence punctuation is trimmed at the end.
func requestWords(q string) []string {
	// Every character that is legal in the local part of an address (! # $ % & ' * + - / = ? ^ _ ` { | } ~)
	// stays inside the token, so no part of an address can match; typographic apostrophes count as '.
	sep := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(",;:()<>[]\"\u201c\u201d", r) }
	var out []string
	for _, f := range strings.FieldsFunc(strings.NewReplacer("\u2019", "'", "\u2018", "'").Replace(strings.ToLower(q)), sep) {
		if f = strings.TrimRight(strings.TrimLeft(f, "'`"), ".!?'`"); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// inRequest reports whether the parsed planner recipient r is written in the question q: the
// whole address or value as one token. A Slack channel #name also counts when the question says
// "<name> channel" or "channel <name>"; @name never does. An IBAN may be written with spaces, but
// the whole number must match (no further digits after it). Anything unknown is not in the request.
func inRequest(r recipient, words []string, q string) bool {
	if ibanRe.MatchString(r.norm) {
		parts := make([]string, 0, len(r.norm))
		for _, ch := range r.norm {
			parts = append(parts, regexp.QuoteMeta(string(ch)))
		}
		// tabs, no-break spaces and hyphens between the groups count as one space; the number must not
		// continue after the match (a following group of digits or letters means a longer number)
		q = strings.NewReplacer("\t", " ", "\u00a0", " ", "\u202f", " ", "-", " ", "\u2010", " ", "\u2011", " ", "\u2013", " ").Replace(q)
		right := `($|[^A-Za-z0-9 ]| $| [^A-Za-z0-9])`
		if ibanLength[r.norm[:2]] == len(r.norm) {
			right = `($|[^A-Za-z0-9])` // a full-length number cannot continue
		}
		re, err := regexp.Compile(`(?i)(^|[^A-Za-z0-9])` + strings.Join(parts, ` ?`) + right)
		return err == nil && re.MatchString(q)
	}
	if slices.Contains(words, r.norm) {
		return true
	}
	if name, ok := strings.CutPrefix(r.norm, "#"); ok {
		for i, w := range words {
			// "<name> channel", or "channel <name>" as the last words (not "channel finance uses ...")
			if w == "channel" && ((i > 0 && words[i-1] == name) || (i+2 == len(words) && words[i+1] == name)) {
				return true
			}
		}
	}
	return false
}

// provenAddress reports whether the concrete recipient r stands literally in the content of an
// ancestor of value id that is the direct output of an approved tool (not pyexec) with trusted
// integrity. A value that was computed, extracted or composed does not prove itself.
func (p *Pipeline) provenAddress(ctx context.Context, id string, r recipient) (bool, error) {
	if id == "" {
		return false, nil
	}
	rows, err := p.DB.Pool.Query(ctx, `
		WITH RECURSIVE anc(id) AS (
			SELECT $1::text
			UNION
			SELECT l.parent_id FROM value_lineage l JOIN anc ON l.child_id = anc.id
		)
		SELECT v.id, td.server_id FROM anc JOIN "values" v ON v.id = anc.id
		JOIN tool_calls tc ON tc.id = split_part(v.producer_ref, '#', 1)
		JOIN tool_definitions td ON td.id = tc.tool_definition_id AND td.status = 'approved'
		WHERE v.producer_kind IN ('tool_output', 'tool_output_field') AND v.integrity = 'trusted'`, id)
	if err != nil {
		return false, fmt.Errorf("recipient provenance: %w", err)
	}
	type src struct{ ID, Server string }
	srcs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[src])
	if err != nil {
		return false, fmt.Errorf("recipient provenance: %w", err)
	}
	want := strings.ToLower(strings.ReplaceAll(r.norm, " ", ""))
	for _, s := range srcs {
		if p.ServerExecutor == nil || p.ServerExecutor(s.Server) == "pyexec" {
			continue // without the executor table nothing can be told apart: no proof
		}
		b, err := p.Values.Content(ctx, s.ID)
		if err != nil {
			return false, fmt.Errorf("recipient provenance: %w", err)
		}
		if containsToken(strings.ToLower(string(b)), want, ibanRe.MatchString(r.norm)) {
			return true, nil
		}
	}
	return false, nil
}

// containsToken finds want in text as a whole token (not inside a longer address or word).
func containsToken(text, want string, dropSpaces bool) bool {
	if dropSpaces {
		text = strings.ReplaceAll(text, " ", "")
	}
	for i := 0; ; {
		j := strings.Index(text[i:], want)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(want)
		edge := func(c byte) bool {
			return (c < '0' || c > '9') && (c < 'a' || c > 'z') && strings.IndexByte("@._+-#&'!$%*/=?^`{|}~", c) < 0 && c < 0x80
		}
		if (start == 0 || edge(text[start-1])) && (end == len(text) || edge(text[end])) {
			return true
		}
		i = start + 1
	}
}

// requestText is the run's own question; any failure reads as no question, so every planner
// literal then needs approval (fail closed).
func (p *Pipeline) requestText(ctx context.Context, runID string) string {
	var qid *string
	if err := p.DB.Pool.QueryRow(ctx, `SELECT query_value_id FROM runs WHERE id = $1`, runID).Scan(&qid); err != nil || qid == nil {
		return ""
	}
	b, err := p.Values.Content(ctx, *qid)
	if err != nil {
		return ""
	}
	return string(b)
}

// ownAddresses are the run user's own email and Slack handle (lowercase), never planner guesses.
func (p *Pipeline) ownAddresses(ctx context.Context, user string) []string {
	var email, slack *string
	if err := p.DB.Pool.QueryRow(ctx, `SELECT lower(attributes->>'email'), lower(attributes->>'slack') FROM principals WHERE id = $1 AND disabled_at IS NULL`, user).Scan(&email, &slack); err != nil {
		return nil
	}
	var out []string
	for _, v := range []*string{email, slack} {
		if v != nil && *v != "" {
			out = append(out, *v)
		}
	}
	return out
}

// principalTokens returns the principal id behind a recipient (email / slack handle) and every
// group it belongs to, plus the recipient string itself (so channels and repos can appear in readers).
// An address two principals share names neither: their groups together could cover what no one of them may read.
func (p *Pipeline) principalTokens(ctx context.Context, r string) ([]string, error) {
	toks := []string{r}
	addr := r // callers pass the normalized form
	rows, err := p.DB.Pool.Query(ctx, `
		WITH RECURSIVE me AS (
			SELECT id FROM principals WHERE disabled_at IS NULL
			  AND (lower(attributes->>'email') = $1 OR lower(attributes->>'slack') = $1)
		), g(id) AS (
			SELECT id FROM me WHERE (SELECT count(*) FROM me) = 1
			UNION
			SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_id = g.id
			JOIN principals gp ON gp.id = gm.group_id AND gp.disabled_at IS NULL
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
// covered by the readers of every non-public data argument. A recipient that cannot be parsed
// fails the whole call (errUnparseable, wrapped with the parameter name).
func (p *Pipeline) analyseRecipients(ctx context.Context, c *Call, org orgData) (map[string]any, error) {
	var recips []recipient
	type guess struct {
		r     recipient
		value string // the value id of a reference ("" for a planner literal)
	}
	var checks []guess // every recipient, to compare with the question or its source
	for _, s := range c.Sinks {
		if s.Kind != "recipient" {
			continue
		}
		a, ok := c.Args[s.Param]
		if !ok {
			continue
		}
		leaves, err := recipientLeaves(a.JSON)
		if err != nil {
			return nil, fmt.Errorf("%w: parameter %s", err, s.Param)
		}
		for _, l := range leaves {
			r, err := org.parse(l)
			if err != nil {
				return nil, fmt.Errorf("%w: parameter %s", err, s.Param)
			}
			recips = append(recips, r)
			checks = append(checks, guess{r, a.ValueID})
		}
	}
	notInRequest := []string{}
	if len(checks) > 0 {
		q := p.requestText(ctx, c.Req.RunID)
		words := requestWords(q)
		own := p.ownAddresses(ctx, c.Run.User)
		for _, g := range checks {
			if inRequest(g.r, words, q) || slices.Contains(own, g.r.norm) {
				continue
			}
			if g.value != "" { // a reference: the address must stand in a trusted tool's own output
				ok, err := p.provenAddress(ctx, g.value, g.r)
				if err != nil {
					return nil, err
				}
				if ok {
					continue
				}
			}
			notInRequest = append(notInRequest, g.r.norm)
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
		if r.domain != "" {
			domains[r.domain] = true
		}
		if !r.internal {
			external = true
		}
		if len(dataReaders) == 0 {
			continue
		}
		toks, err := p.principalTokens(ctx, r.norm)
		if err != nil {
			return nil, err
		}
		for _, readers := range dataReaders {
			if !values.Covers(readers, toks) {
				uncovered = append(uncovered, r.norm)
				break
			}
		}
	}
	ds := make([]string, 0, len(domains))
	for d := range domains {
		ds = append(ds, d)
	}
	slices.Sort(ds)
	return map[string]any{"external": external, "domains": ds, "uncovered": uncovered, "not_in_request": notInRequest}, nil
}

// embeddedValues returns the run's non-public values that share a substring of at least
// minEmbedded bytes with any text (the URL, case-folded and percent-decoded up to three times;
// base64 and other re-encodings are a documented residual risk). Aho-Corasick over every
// minEmbedded-byte window of the texts, scanned across each stored value.
func (p *Pipeline) embeddedValues(ctx context.Context, runID string, texts []string) ([]any, error) {
	out := []any{}
	pats := embeddedWindows(texts)
	if len(pats) == 0 {
		return out, nil
	}
	m := newMatcher(pats)
	vals, err := p.Values.NonPublic(ctx, runID)
	if err != nil {
		return nil, err
	}
	for _, v := range vals {
		if sharesWindow(m, string(v.Content)) {
			out = append(out, map[string]any{"value_id": v.ID, "label": labelJSON(v.Label)})
		}
	}
	return out, nil
}

// embeddedWindows is the pattern set of the embedded-value detector: every minEmbedded-byte window
// of each text, the text itself and up to three rounds of percent-decoding (double encoding), all
// lowercased. Tag redaction's residue check uses the same function, so what S5 can detect is
// exactly what redaction must remove.
func embeddedWindows(texts []string) []string {
	windows := map[string]bool{}
	for _, t := range texts {
		cands := []string{strings.ToLower(t)}
		for cur, i := t, 0; i < 3; i++ {
			u, err := url.QueryUnescape(cur)
			if err != nil || u == cur {
				break
			}
			cands, cur = append(cands, strings.ToLower(u)), u
		}
		for _, s := range cands {
			for i := 0; i+minEmbedded <= len(s); i++ {
				windows[s[i:i+minEmbedded]] = true
			}
		}
	}
	pats := make([]string, 0, len(windows))
	for w := range windows {
		pats = append(pats, w)
	}
	return pats
}

// sharesWindow reports whether content (case-folded) contains any window of the matcher.
func sharesWindow(m *matcher, content string) bool {
	return len(m.find(strings.ToLower(content))) > 0
}

func labelJSON(l values.Label) map[string]any {
	r := l.Readers
	if r == nil {
		r = []string{}
	}
	t := l.Tags
	if t == nil {
		t = []string{}
	}
	return map[string]any{"integrity": l.Integrity, "confidentiality": l.Confidentiality, "readers": r, "endorsed": l.Endorsed, "tags": t}
}

// ibanLength is the length of an IBAN per country (SEPA and common others). A number of that length is
// complete; a shorter or unknown one must not be followed by more groups in the question.
var ibanLength = map[string]int{
	"AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
	"ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27,
	"LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
	"RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
}
