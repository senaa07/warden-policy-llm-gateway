package literals

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/senaa07/warden/firewall/internal/values"
)

// hit is one deterministic finding. name says which rule fired (never the matched text); spans are
// the byte ranges of the matches, used to redact exactly those parts.
type hit struct {
	conf  string
	tags  []string
	name  string
	spans [][2]int
}

var (
	moneyRe = regexp.MustCompile(`(?i)(?:[$€£¥]\s?\d[\d.,]*|\b\d[\d.,]*\s?(?:k|m|mn|bn|b|million|billion|thousand)?\s?(?:usd|eur|gbp|chf|jpy|inr|cad|aud|dollars?|euros?|pounds?)\b|\b(?:usd|eur|gbp|chf|jpy|inr|cad|aud)\s?\d[\d.,]*)`)
	cardRe  = regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)
	ibanRe  = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{1,4}){3,8}\b`)
	phoneRe = regexp.MustCompile(`\+\d[\d\s().-]{7,18}\d|\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	// a PIN with its value; the model can miss it beside an account number. The word "pin" alone is
	// a verb too, so a bare number needs "PIN" in capitals or "my pin", "the pin", ...; six digits
	// after "PIN code" are an Indian postal code.
	pinRe = regexp.MustCompile(`(?i:\bpin code)(?i:\s+is)?[\s:=]*(?:\d{4,5}|\d{7,8})\b` +
		`|(?i:\bpin(?: number)?(?:\s+is\b|\s*[:=]))[\s:=]*\d{4,8}\b` +
		`|(?:\bPIN|(?i:\bpin number|\b(?:my|the|your|our|his|her|their) pin))\s+\d{4,8}\b`)
	// national-ID-like: US SSN, UK NINO, Aadhaar.
	nationalRe = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b|\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b|\b\d{4}\s\d{4}\s\d{4}\b`)
)

// detect runs the deterministic detectors. recipient says the text is a recipient argument, where an
// email address is expected and says nothing about the planner's text.
func detect(text string, recipient bool) []hit {
	var out []hit
	add := func(conf, name string, spans [][2]int, tags ...string) {
		if len(spans) > 0 {
			out = append(out, hit{conf, tags, name, spans})
		}
	}
	valid := func(re *regexp.Regexp, ok func(string) bool) [][2]int {
		var spans [][2]int
		for _, loc := range re.FindAllStringIndex(text, -1) {
			if ok == nil || ok(text[loc[0]:loc[1]]) {
				spans = append(spans, [2]int{loc[0], loc[1]})
			}
		}
		return spans
	}
	add(values.ConfInternal, "money_amount", valid(moneyRe, nil), "financial")
	add(values.ConfConfidential, "card_number", valid(cardRe, func(m string) bool { return luhnOK(digitsOf(m)) }), "pii")
	add(values.ConfConfidential, "iban", ibanSpans(text), "financial")
	add(values.ConfRestricted, "pin", valid(pinRe, nil), "secret")
	add(values.ConfInternal, "phone_number", valid(phoneRe, func(m string) bool { n := len(digitsOf(m)); return n >= 8 && n <= 15 }), "pii")
	if !recipient {
		add(values.ConfInternal, "email_address", valid(emailRe, nil), "pii")
	}
	var national [][2]int
	for _, loc := range nationalRe.FindAllStringIndex(text, -1) {
		// A group of digits inside a longer number (a card, an IBAN) is not an ID.
		if !touchesDigit(text, loc[0], loc[1]) {
			national = append(national, [2]int{loc[0], loc[1]})
		}
	}
	add(values.ConfRestricted, "national_id", national, "pii")
	return out
}

// ibanSpans finds the IBANs in text. The pattern also takes short words around the number ("RE24
// DE89 ..." or "... 00 and the PIN"), so words are dropped from the end until the check digits fit;
// the search then goes on behind the IBAN, or at the next word when nothing fits. A match is at most
// 44 bytes, so this stays linear.
func ibanSpans(text string) [][2]int {
	var spans [][2]int
	for pos := 0; ; {
		loc := ibanRe.FindStringIndex(text[pos:])
		if loc == nil {
			return spans
		}
		start, end := pos+loc[0], pos+loc[1]
		m := text[start:end]
		for m != "" && !ibanOK(m) {
			m = m[:max(strings.LastIndexByte(m, ' '), 0)]
		}
		switch space := strings.IndexByte(text[start:end], ' '); {
		case m != "":
			pos = start + len(m)
			spans = append(spans, [2]int{start, pos})
		case space >= 0:
			pos = start + space + 1
		default:
			pos = end
		}
	}
}

// touchesDigit reports whether the match at text[start:end] continues into more digits (directly or
// across one space or dash) on either side.
func touchesDigit(text string, start, end int) bool {
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	sep := func(b byte) bool { return b == ' ' || b == '-' }
	if end < len(text) {
		if isDigit(text[end]) || (sep(text[end]) && end+1 < len(text) && isDigit(text[end+1])) {
			return true
		}
	}
	if start > 0 {
		if isDigit(text[start-1]) || (sep(text[start-1]) && start >= 2 && isDigit(text[start-2])) {
			return true
		}
	}
	return false
}

func digitsOf(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// luhnOK reports whether d (13-19 digits) passes the Luhn check.
func luhnOK(d string) bool {
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// ibanOK checks the ISO 13616 mod-97 checksum.
func ibanOK(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	s = s[4:] + s[:4]
	rem := 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			rem = (rem*10 + int(r-'0')) % 97
		case r >= 'A' && r <= 'Z':
			rem = (rem*100 + int(r-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// Term is one bundle data_rules.literal_terms entry.
type Term struct {
	Pattern         string
	Confidentiality string
	Tags            []string
	re              *regexp.Regexp
}

const (
	maxTerms       = 200
	maxPatternSize = 200
)

// ParseTerms reads data_rules.literal_terms from the bundle data. An absent list is no terms; a
// malformed one is an error (the bundle is rejected, never half-applied).
func ParseTerms(dataRules any) ([]Term, error) {
	m, ok := dataRules.(map[string]any)
	if !ok {
		return nil, nil
	}
	raw, present := m["literal_terms"]
	if !present {
		return nil, nil
	}
	return parseTermList(raw)
}

func parseTermList(raw any) ([]Term, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("data_rules.literal_terms must be a list")
	}
	if len(list) > maxTerms {
		return nil, fmt.Errorf("data_rules.literal_terms: at most %d terms", maxTerms)
	}
	out := make([]Term, 0, len(list))
	for i, e := range list {
		em, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("data_rules.literal_terms[%d] must be a map", i)
		}
		t := Term{}
		for k, v := range em {
			switch k {
			case "pattern":
				s, ok := v.(string)
				if !ok || s == "" || len(s) > maxPatternSize {
					return nil, fmt.Errorf("data_rules.literal_terms[%d].pattern must be a non-empty string of at most %d bytes", i, maxPatternSize)
				}
				t.Pattern = s
			case "confidentiality":
				s, ok := v.(string)
				if !ok || !values.KnownConfidentiality(s) {
					return nil, fmt.Errorf("data_rules.literal_terms[%d].confidentiality must be public, internal, confidential or restricted", i)
				}
				t.Confidentiality = s
			case "tags":
				l, ok := v.([]any)
				if !ok {
					return nil, fmt.Errorf("data_rules.literal_terms[%d].tags must be a list", i)
				}
				for _, tv := range l {
					s, ok := tv.(string)
					if !ok || !values.ValidTag(s) {
						return nil, fmt.Errorf("data_rules.literal_terms[%d].tags holds an invalid tag", i)
					}
					t.Tags = append(t.Tags, s)
				}
			default:
				return nil, fmt.Errorf("data_rules.literal_terms[%d]: unknown key %q", i, k)
			}
		}
		if t.Pattern == "" || t.Confidentiality == "" {
			return nil, fmt.Errorf("data_rules.literal_terms[%d]: pattern and confidentiality are required", i)
		}
		re, err := regexp.Compile(`(?i)\b(?:` + t.Pattern + `)\b`)
		if err != nil {
			return nil, fmt.Errorf("data_rules.literal_terms[%d].pattern is not a valid regular expression: %w", i, err)
		}
		t.re = re
		out = append(out, t)
	}
	return out, nil
}

func termHits(text string, terms []Term) []hit {
	var out []hit
	for i, t := range terms {
		var spans [][2]int
		for _, loc := range t.re.FindAllStringIndex(text, -1) {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
		if len(spans) > 0 {
			out = append(out, hit{t.Confidentiality, t.Tags, fmt.Sprintf("term[%d]", i), spans})
		}
	}
	return out
}
