package main

import (
	"net/url"
)

func (a *app) agents(cmd string, args []string) error {
	switch cmd {
	case "revoke":
		if len(args) != 1 {
			return usagef("usage: warden agents revoke <agent-id>")
		}
		raw, err := a.call("POST", "/admin/agents/"+url.PathEscape(args[0])+"/revoke", nil, nil, true)
		if err != nil {
			return err
		}
		a.outf("agent %s suspended; every live capability revoked\n", args[0])
		a.printJSON(raw)
		return nil
	case "restore":
		fs := newFlags("agents restore", a.errw)
		reason := fs.String("reason", "", "why the agent is restored (required, recorded)")
		pos, err := parseInterspersed(fs, args)
		if err != nil || len(pos) != 1 || *reason == "" {
			return usagef("usage: warden agents restore <agent-id> --reason TEXT")
		}
		raw, err := a.call("POST", "/admin/agents/"+url.PathEscape(pos[0])+"/restore", nil,
			map[string]string{"reason": *reason}, true)
		if err != nil {
			return err
		}
		a.outf("agent %s restored; capabilities revoked earlier stay revoked\n", pos[0])
		a.printJSON(raw)
		return nil
	}
	return usagef("unknown agents command %q (revoke, restore)", cmd)
}
