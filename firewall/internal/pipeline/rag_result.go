package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/values"
)

// RagSearchTool is the registered name (server.tool) of the retrieval tool.
const RagSearchTool = "rag.search"

// MaxRagChunks bounds one rag.search result.
const MaxRagChunks = 20

type ragChunk struct {
	id, docID, content, title, uri string
	label                          values.Label
	deleted                        bool
}

type manifestItem struct {
	ValueID string `json:"value_id"`
	Title   string `json:"title"`
	URI     string `json:"uri"`
}

// principalsOf is the user id, "public" (readers containing public: anyone in the org) and its
// enabled groups (one level); a missing or disabled user has none. It must match the api's retrieval rule (rag_search.py principals_of).
func principalsOf(ctx context.Context, tx pgx.Tx, user string) ([]string, error) {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM principals WHERE id=$1 AND disabled_at IS NULL)`, user).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT m.group_id FROM group_members m JOIN principals g ON g.id = m.group_id
		WHERE m.member_id=$1 AND g.disabled_at IS NULL`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{user, values.Public}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ResultChunks is S10 for rag.search: the api posts only chunk ids; the firewall reads each chunk's
// labels itself (a caller never supplies a label or content). In one transaction it refuses the
// whole post if any chunk is missing, soft-deleted or unreadable by the run's user, then stores one
// value per chunk and a manifest value whose parents are the chunk values and whose label is their
// join. OutputValueID is the manifest.
func (x *ToolExecutor) ResultChunks(ctx context.Context, toolCallID, token string, chunkIDs []string) (ResultOutcome, error) {
	c, err := x.loadExternal(ctx, toolCallID, token)
	if err != nil {
		return ResultOutcome{}, err
	}
	if c.tool != RagSearchTool {
		return ResultOutcome{}, resErr(400, "CHUNKS_NOT_ALLOWED", "chunk_ids are only accepted for rag.search")
	}
	ids := slices.Clone(chunkIDs)
	seen := map[string]bool{}
	ids = slices.DeleteFunc(ids, func(id string) bool { dup := seen[id]; seen[id] = true; return dup })
	if len(ids) > MaxRagChunks {
		return ResultOutcome{}, resErr(400, "BAD_REQUEST", fmt.Sprintf("at most %d chunk_ids", MaxRagChunks))
	}
	var manifest string
	err = x.DB.Tx(ctx, func(tx pgx.Tx) error {
		var cur string
		if err := tx.QueryRow(ctx, `SELECT status FROM tool_calls WHERE id=$1 FOR UPDATE`, toolCallID).Scan(&cur); err != nil {
			return err
		}
		if cur != "decided" {
			return resErr(409, "CONFLICT", "call already has a result")
		}
		chunks, err := x.readableChunks(ctx, tx, c.user, ids)
		if err != nil {
			return err
		}
		put := func(ref string, l values.Label, vt string, content []byte, parents []string) (string, error) {
			return x.Values.Put(ctx, tx, values.NewValue{
				RunID: c.runID, ProducerKind: "tool_output", ProducerRef: ref, Label: l, ValueType: vt, Content: content, Parents: parents,
			})
		}
		items := make([]manifestItem, 0, len(chunks))
		labels := make([]values.Label, 0, len(chunks))
		vids := make([]string, 0, len(chunks))
		for _, ch := range chunks {
			// The query's own lineage (argument refs) is inherited by every chunk value.
			vid, err := put(RagSearchTool+"#"+toolCallID+"#doc:"+ch.docID+"#chunk:"+ch.id, ch.label, "text", []byte(ch.content), c.parents)
			if err != nil {
				return err
			}
			items = append(items, manifestItem{ValueID: vid, Title: ch.title, URI: ch.uri})
			labels = append(labels, ch.label)
			vids = append(vids, vid)
		}
		body, err := json.Marshal(items)
		if err != nil {
			return err
		}
		mparents := vids
		if len(mparents) == 0 {
			mparents = c.parents // an empty result still carries the query's lineage
		}
		ml, err := x.Values.JoinLabels(ctx, tx, labels...)
		if err != nil {
			return err
		}
		manifest, err = put(RagSearchTool+"#"+toolCallID, ml, "json", body, mparents)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tool_calls SET status='succeeded', output_value_id=$2, finished_at=now() WHERE id=$1`, toolCallID, manifest)
		return err
	})
	var re *ResultError
	switch {
	case errors.As(err, &re):
		return ResultOutcome{}, re
	case err != nil:
		return ResultOutcome{}, fmt.Errorf("store rag result: %w", err)
	}
	x.Metrics.ToolCall(c.tool, "succeeded")
	return ResultOutcome{Status: "succeeded", ToolCallID: toolCallID, OutputValueID: manifest}, nil
}

// readableChunks loads the chunks (in request order) joined to their documents and refuses the whole
// set when any is missing, soft-deleted or not readable by the user's principals.
func (x *ToolExecutor) readableChunks(ctx context.Context, tx pgx.Tx, user string, ids []string) ([]ragChunk, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	deny := resErr(409, "CHUNK_NOT_READABLE", "a chunk is missing or not readable by the run's user")
	princ, err := principalsOf(ctx, tx, user)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `
		SELECT c.id, c.document_id, c.content, c.confidentiality::text, c.readers, c.integrity::text,
		       COALESCE(d.title,''), d.uri, d.deleted_at IS NOT NULL
		FROM chunks c JOIN documents d ON d.id = c.document_id WHERE c.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[string]ragChunk{}
	for rows.Next() {
		var ch ragChunk
		var readers []string
		if err := rows.Scan(&ch.id, &ch.docID, &ch.content, &ch.label.Confidentiality, &readers, &ch.label.Integrity, &ch.title, &ch.uri, &ch.deleted); err != nil {
			return nil, err
		}
		ch.label.Readers, ch.label.Tags = readers, []string{}
		byID[ch.id] = ch
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ragChunk, 0, len(ids))
	for _, id := range ids {
		ch, ok := byID[id]
		if !ok || ch.deleted || !slices.ContainsFunc(ch.label.Readers, func(r string) bool { return slices.Contains(princ, r) }) {
			return nil, deny
		}
		if err := ch.label.Valid(); err != nil {
			return nil, fmt.Errorf("chunk %s label: %w", id, err)
		}
		out = append(out, ch)
	}
	return out, nil
}
