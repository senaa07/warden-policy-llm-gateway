package main

import (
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
}

type toolDef struct {
	ID       string `json:"id"`
	ToolName string `json:"tool_name"`
	Version  int    `json:"version"`
	Status   string `json:"status"`
	Risk     string `json:"risk"`
	Hash     string `json:"definition_sha256"`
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
		a.outf("%s: %d new, %d unchanged, %d quarantined\n", r.Server, len(r.Inserted), len(r.Unchanged), len(r.Quarantined))
		for _, n := range r.Inserted {
			a.outf("  new (pending_review): %s\n", n)
		}
		for _, n := range r.Quarantined {
			a.outf("  QUARANTINED (definition changed): %s\n", n)
		}
	}
	return nil
}

func (a *app) toolsList(args []string) error {
	fs := newFlags("tools list", a.errw)
	server := fs.String("server", "", "only this server")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usagef("usage: warden tools list [--server NAME]")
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

func (a *app) toolsApprove(args []string) error {
	fs := newFlags("tools approve", a.errw)
	all := fs.Bool("all", false, "approve every pending_review definition")
	server := fs.String("server", "", "with --all: only this server")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return usagef("usage: warden tools approve <definition-id> | --all")
	}
	var ids []string
	switch {
	case *all && len(pos) == 0:
		defs, err := a.listTools(*server)
		if err != nil {
			return err
		}
		for _, d := range defs {
			if d.Status == "pending_review" {
				ids = append(ids, d.ID)
			}
		}
	case !*all && len(pos) == 1:
		ids = pos
	default:
		return usagef("usage: warden tools approve <definition-id> | --all")
	}
	for _, id := range ids {
		if _, err := a.call("POST", "/admin/tools/"+url.PathEscape(id)+"/approve", nil, nil, true); err != nil {
			return err
		}
		a.outf("approved %s\n", id)
	}
	if *all && len(ids) == 0 {
		a.outln("nothing pending")
	}
	return nil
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
