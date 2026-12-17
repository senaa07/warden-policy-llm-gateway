package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"text/tabwriter"
)

type syncReport struct {
	Server      string   `json:"server"`
	Inserted    []string `json:"inserted"`
	Unchanged   []string `json:"unchanged"`
	Quarantined []string `json:"quarantined"`
	Updated     []string `json:"updated"`
}

type toolDef struct {
	ID          string          `json:"id"`
	Server      string          `json:"server"`
	ToolName    string          `json:"tool_name"`
	Version     int             `json:"version"`
	Status      string          `json:"status"`
	Risk        string          `json:"risk"`
	OutputConf  string          `json:"output_confidentiality"`
	Sinks       json.RawMessage `json:"sinks"`
	Annotation  json.RawMessage `json:"annotation"`
	Hash        string          `json:"definition_sha256"`
	AnnHash     string          `json:"annotation_sha256"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
	ApprovedBy  *string         `json:"approved_by"`
}

// previouslyApproved reports whether an earlier version of d's tool was ever approved (it is
// approved or quarantined now, or carries an approver). A pending definition for such a tool is a
// CHANGED definition (a rug pull or an upgrade) and needs a deliberate, explicit approval.
func previouslyApproved(d toolDef, all []toolDef) bool {
	for _, o := range all {
		if o.Server == d.Server && o.ToolName == d.ToolName && o.Version < d.Version &&
			(o.Status == "approved" || o.Status == "quarantined" || o.ApprovedBy != nil) {
			return true
		}
	}
	return false
}

func newFlags(name string, errw io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	return fs
}

func (a *app) tools(cmd string, args []string) error {
	switch cmd {
	case "sync":
		return a.toolsSync(args)
	case "list":
		return a.toolsList(args)
	case "approve":
		return a.toolsApprove(args)
	}
	return usagef("unknown tools command %q (sync, list, approve)", cmd)
}

func (a *app) toolsSync(args []string) error {
	fs := newFlags("tools sync", a.errw)
	server := fs.String("server", "", "sync only this server")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usagef("usage: warden tools sync [--server NAME]")
	}
	q := url.Values{}
	if *server != "" {
		q.Set("server", *server)
	}
	raw, err := a.call("POST", "/admin/tools/sync", q, nil, true)
	if err != nil {
		return err
	}
	var resp struct {
		Reports []syncReport `json:"reports"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unreadable sync response: %w", err)
	}
	for _, r := range resp.Reports {
		a.outf("%s: %d new, %d unchanged, %d quarantined, %d updated\n", r.Server, len(r.Inserted), len(r.Unchanged), len(r.Quarantined), len(r.Updated))
		for _, n := range r.Inserted {
			a.outf("  new (pending_review): %s\n", n)
		}
		for _, n := range r.Quarantined {
			a.outf("  QUARANTINED (definition or security settings changed): %s\n", n)
		}
		for _, n := range r.Updated {
			a.outf("  updated in place (pending_review, security settings changed): %s\n", n)
		}
	}
	return nil
}

func (a *app) toolsList(args []string) error {
	fs := newFlags("tools list", a.errw)
	server := fs.String("server", "", "only this server")
	asJSON := fs.Bool("json", false, "print the raw JSON (full descriptions and schemas)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usagef("usage: warden tools list [--server NAME] [--json]")
	}
	if *asJSON {
		q := url.Values{}
		if *server != "" {
			q.Set("server", *server)
		}
		raw, err := a.call("GET", "/admin/tools", q, nil, true)
		if err != nil {
			return err
		}
		a.printJSON(raw)
		return nil
	}
	defs, err := a.listTools(*server)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	a.tabln(tw, "ID\tTOOL\tVER\tSTATUS\tRISK\tSHA256")
	for _, d := range defs {
		a.tabf(tw, "%s\t%s\t%d\t%s\t%s\t%.12s\n", d.ID, d.ToolName, d.Version, d.Status, d.Risk, d.Hash)
	}
	return tw.Flush()
}

// toolsApprove pins definitions. --all takes only first versions of tools that were never
// approved (the initial sync). A changed definition (a new version of a tool that had an approved
// predecessor, e.g. after a rug pull) is never bulk-approved: it needs its explicit id, and the
// difference to the previous definition is printed before it is pinned.
func (a *app) toolsApprove(args []string) error {
	fs := newFlags("tools approve", a.errw)
	all := fs.Bool("all", false, "approve every pending first version (never a changed definition)")
	server := fs.String("server", "", "with --all: only this server")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return usagef("usage: warden tools approve <definition-id> | --all [--server NAME]")
	}
	if *all == (len(pos) == 1) || len(pos) > 1 {
		return usagef("usage: warden tools approve <definition-id> | --all [--server NAME]")
	}
	defs, err := a.listTools("")
	if err != nil {
		return err
	}
	var ids []string
	pins := map[string]toolDef{}
	for _, d := range defs {
		pins[d.ID] = d
	}
	if *all {
		for _, d := range defs {
			if d.Status != "pending_review" || (*server != "" && d.Server != *server) {
				continue
			}
			if previouslyApproved(d, defs) {
				a.outf("skipped %s v%d (%s): changed definition, review and approve it by id: warden tools approve %s\n", d.ToolName, d.Version, d.ID, d.ID)
				continue
			}
			ids = append(ids, d.ID)
		}
	} else {
		var target *toolDef
		for i := range defs {
			if defs[i].ID == pos[0] {
				target = &defs[i]
			}
		}
		// An id the list does not know is still sent: the firewall answers 409 NOT_PENDING_REVIEW.
		if target != nil && previouslyApproved(*target, defs) {
			a.showChange(*target, defs)
		}
		ids = []string{pos[0]}
	}
	for _, id := range ids {
		// An id the list does not know is sent with no pin: the firewall refuses it.
		pin := pins[id]
		body := map[string]string{"definition_sha256": pin.Hash, "annotation_sha256": pin.AnnHash}
		if _, err := a.call("POST", "/admin/tools/"+url.PathEscape(id)+"/approve", nil, body, true); err != nil {
			return err
		}
		a.outf("approved %s\n", id)
	}
	if *all && len(ids) == 0 {
		a.outln("nothing pending")
	}
	return nil
}

// showChange prints how d differs from the latest earlier version of the same tool.
func (a *app) showChange(d toolDef, all []toolDef) {
	var prev *toolDef
	for i := range all {
		o := &all[i]
		if o.Server == d.Server && o.ToolName == d.ToolName && o.Version < d.Version && (prev == nil || o.Version > prev.Version) {
			prev = o
		}
	}
	a.outf("CHANGED DEFINITION %s: v%d -> v%d (review before approving)\n", d.ToolName, prev.Version, d.Version)
	if prev.Description != d.Description {
		a.outf("description:\n  - %s\n  + %s\n", prev.Description, d.Description)
	} else {
		a.outln("description: unchanged")
	}
	if string(compactJSON(prev.InputSchema)) != string(compactJSON(d.InputSchema)) {
		a.outf("input_schema:\n  - %s\n  + %s\n", compactJSON(prev.InputSchema), compactJSON(d.InputSchema))
	} else {
		a.outln("input_schema: unchanged")
	}
	if prev.Risk != d.Risk {
		a.outf("risk: %s -> %s\n", prev.Risk, d.Risk)
	} else {
		a.outln("risk: unchanged")
	}
	if prev.OutputConf != d.OutputConf {
		a.outf("output_confidentiality: %s -> %s\n", prev.OutputConf, d.OutputConf)
	} else {
		a.outln("output_confidentiality: unchanged")
	}
	if string(compactJSON(prev.Sinks)) != string(compactJSON(d.Sinks)) {
		a.outf("sinks:\n  - %s\n  + %s\n", compactJSON(prev.Sinks), compactJSON(d.Sinks))
	} else {
		a.outln("sinks: unchanged")
	}
	if string(compactJSON(prev.Annotation)) != string(compactJSON(d.Annotation)) {
		a.outf("annotation (output labels, fields, sinks, executor, profile, egress):\n  - %s\n  + %s\n", compactJSON(prev.Annotation), compactJSON(d.Annotation))
	} else {
		a.outln("annotation: unchanged")
	}
	a.outf("definition_sha256: %s -> %s\n", prev.Hash, d.Hash)
}

func compactJSON(raw json.RawMessage) []byte {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}

func (a *app) listTools(server string) ([]toolDef, error) {
	q := url.Values{}
	if server != "" {
		q.Set("server", server)
	}
	raw, err := a.call("GET", "/admin/tools", q, nil, true)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Tools []toolDef `json:"tools"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("unreadable tool list: %w", err)
	}
	return resp.Tools, nil
}
