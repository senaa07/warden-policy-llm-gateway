package main

import (
	"encoding/json"
	"fmt"
	"net/url"
)

type chainBreak struct {
	RunID    string `json:"run_id"`
	ChainSeq int    `json:"chain_seq"`
	Reason   string `json:"reason"`
	Expected string `json:"expected"`
	Stored   string `json:"stored"`
}

type anchorBreak struct {
	Day      string `json:"day"`
	Reason   string `json:"reason"`
	Expected string `json:"expected"`
	Stored   string `json:"stored"`
}

func (a *app) audit(cmd string, args []string) error {
	switch cmd {
	case "verify":
		return a.auditVerify(args)
	case "anchor":
		return a.auditAnchor(args)
	}
	return usagef("unknown audit command %q (verify, anchor)", cmd)
}

// auditVerify prints the first broken link and fails (exit 1); an intact log exits 0.
func (a *app) auditVerify(args []string) error {
	fs := newFlags("audit verify", a.errw)
	runID := fs.String("run", "", "verify one run's chain only")
	day := fs.String("day", "", "verify one day's anchor only (YYYY-MM-DD)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*runID != "" && *day != "") {
		return usagef("usage: warden audit verify [--run ID | --day YYYY-MM-DD]")
	}
	q := url.Values{}
	if *runID != "" {
		q.Set("run_id", *runID)
	}
	if *day != "" {
		q.Set("day", *day)
	}
	raw, err := a.call("GET", "/admin/audit/verify", q, nil, true)
	if err != nil {
		return err
	}
	var resp struct {
		OK          bool         `json:"ok"`
		Break       *chainBreak  `json:"break"`
		AnchorBreak *anchorBreak `json:"anchor_break"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unreadable verify response: %w", err)
	}
	switch {
	case resp.OK:
		if *runID != "" {
			a.outf("audit chain of %s intact\n", *runID)
		} else {
			a.outln("audit log intact: every run chain and every daily anchor verified")
		}
		return nil
	case resp.Break != nil:
		b := resp.Break
		a.outf("audit chain BROKEN at run %s, chain_seq %d: %s\n  expected %s\n  stored   %s\n", b.RunID, b.ChainSeq, b.Reason, b.Expected, b.Stored)
		return &failure{}
	case resp.AnchorBreak != nil:
		b := resp.AnchorBreak
		a.outf("audit anchor BROKEN for day %s: %s\n  expected %s\n  stored   %s\n", b.Day, b.Reason, b.Expected, b.Stored)
		return &failure{}
	}
	return &failure{"verify answered neither ok nor a break; treating it as a failure"}
}

func (a *app) auditAnchor(args []string) error {
	fs := newFlags("audit anchor", a.errw)
	day := fs.String("day", "", "UTC day to anchor (default: yesterday)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usagef("usage: warden audit anchor [--day YYYY-MM-DD]")
	}
	q := url.Values{}
	if *day != "" {
		q.Set("day", *day)
	}
	raw, err := a.call("POST", "/admin/audit/anchor", q, nil, true)
	if err != nil {
		return err
	}
	var resp struct {
		Day  string `json:"day"`
		Runs int    `json:"runs_included"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("unreadable anchor response: %w", err)
	}
	a.outf("anchored %s: %d run chain heads\n", resp.Day, resp.Runs)
	return nil
}
