package approvals

import (
	"context"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/values"
)

// Withheld markers in shown_provenance (stored) and in served views.
const (
	// WithheldNonPublic is stored in place of a preview for any value above public: its content is
	// never written to approvals.
	WithheldNonPublic = "non_public"
	// WithheldNotReader is served when the viewing approver is not a reader of the value's label.
	WithheldNotReader = "not_a_reader"
	// WithheldUnavailable is served when the content cannot be read (fail closed).
	WithheldUnavailable = "unavailable"
	previewRunes        = 200
)

type provenance struct {
	Tool    string                    `json:"tool"`
	RunUser string                    `json:"run_user"`
	Reasons []string                  `json:"reasons"`
	Args    map[string]map[string]any `json:"args"`
}

// covers reports whether viewer may read a value with these readers: an enabled principal that,
// with the enabled groups it belongs to (recursively), covers every clause. An unknown or disabled
// viewer reads nothing.
func (s *Service) covers(ctx context.Context, viewer string, readers []string) (bool, error) {
	rows, err := s.DB.Pool.Query(ctx, `
		WITH RECURSIVE g(id) AS (
			SELECT id FROM principals WHERE id = $1 AND disabled_at IS NULL
			UNION
			SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_id = g.id
			JOIN principals gp ON gp.id = gm.group_id AND gp.disabled_at IS NULL
		) SELECT id FROM g`, viewer)
	if err != nil {
		return false, err
	}
	tokens, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	return values.Covers(readers, tokens), nil
}

// reveal fills the previews that were not stored, for this viewer only: a value above public is
// shown only to an approver who is a reader of its label; otherwise the argument keeps its label,
// producer and type and says why the content is withheld.
func (s *Service) reveal(ctx context.Context, v *View, viewer string) error {
	var p provenance
	if err := json.Unmarshal(v.ShownProvenance, &p); err != nil {
		return fmt.Errorf("shown_provenance: %w", err)
	}
	for name, a := range p.Args {
		if _, has := a["preview"]; has {
			continue
		}
		id, _ := a["value_id"].(string)
		sealed, _ := a["literal_sealed"].(bool)
		switch {
		case sealed && s.LiteralContent == nil, !sealed && (id == "" || s.Content == nil):
			a["preview_withheld"] = WithheldNonPublic
			continue
		}
		var readers []string
		if l, ok := a["label"].(map[string]any); ok {
			if rs, ok := l["readers"].([]any); ok {
				for _, r := range rs {
					if str, ok := r.(string); ok {
						readers = append(readers, str)
					}
				}
			}
		}
		ok, err := s.covers(ctx, viewer, readers)
		if err != nil {
			return fmt.Errorf("readers of %s: %w", name, err)
		}
		if !ok {
			a["preview_withheld"] = WithheldNotReader
			continue
		}
		var content []byte
		if sealed {
			content, err = s.LiteralContent(ctx, v.ToolCallID, name)
		} else {
			content, err = s.Content(ctx, id)
		}
		if err != nil {
			s.logger().Warn("approval preview unavailable", "approval", v.ID, "arg", name, "err", err)
			a["preview_withheld"] = WithheldUnavailable
			continue
		}
		str := string(content)
		if utf8.RuneCountInString(str) > previewRunes {
			str = string([]rune(str)[:previewRunes]) + "..."
		}
		delete(a, "preview_withheld")
		a["preview"] = str
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	v.ShownProvenance = b
	return nil
}
