package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"text/tabwriter"
	"time"
)

type approvalView struct {
	ID        string    `json:"id"`
	RunID     string    `json:"run_id"`
	RunUser   string    `json:"run_user"`
	Tool      string    `json:"tool"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (a *app) approvals(cmd string, args []string) error {
	switch cmd {
	case "list":
		return a.approvalsList(args)
	case "get":
		if len(args) != 1 {
			return usagef("usage: warden approvals get <id>")
		}
		raw, err := a.call("GET", "/v1/approvals/"+url.PathEscape(args[0]), nil, nil, true)
		if err != nil {
			return err
		}
		a.printJSON(raw)
		return nil
	case "decide":
		fs := newFlags("approvals decide", a.errw)
		comment := fs.String("comment", "", "why (stored with the decision)")
		// Flags may follow the positionals: warden approvals decide ID approve --comment x
		pos, err := parseInterspersed(fs, args)
		if err != nil || len(pos) != 2 || (pos[1] != "approve" && pos[1] != "reject") {
			return usagef("usage: warden approvals decide <id> approve|reject [--comment TEXT]")
		}
		raw, err := a.call("POST", "/v1/approvals/"+url.PathEscape(pos[0])+"/decide", nil,
			map[string]string{"decision": pos[1], "comment": *comment}, true)
		if err != nil {
			return err
		}
		a.printJSON(raw)
		return nil
	}
	return usagef("unknown approvals command %q (list, get, decide)", cmd)
}

func (a *app) approvalsList(args []string) error {
	fs := newFlags("approvals list", a.errw)
	status := fs.String("status", "", "pending (default), approved, rejected, expired or all")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usagef("usage: warden approvals list [--status S]")
	}
	q := url.Values{}
	if *status != "" {
		q.Set("status", *status)
	}
	raw, err := a.call("GET", "/v1/approvals", q, nil, true)
	if err != nil {
		return err
	}
	var resp struct {
		Approvals []approvalView `json:"approvals"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unreadable approvals list: %w", err)
	}
	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTOOL\tRUN\tUSER\tSTATUS\tEXPIRES")
	for _, v := range resp.Approvals {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.Tool, v.RunID, v.RunUser, v.Status, v.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}
