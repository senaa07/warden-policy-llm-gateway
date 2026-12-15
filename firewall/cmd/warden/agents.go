package main

import (
	"fmt"
	"net/url"
)

func (a *app) agents(cmd string, args []string) error {
	if cmd != "revoke" {
		return usagef("unknown agents command %q (revoke)", cmd)
	}
	if len(args) != 1 {
		return usagef("usage: warden agents revoke <agent-id>")
	}
	raw, err := a.call("POST", "/admin/agents/"+url.PathEscape(args[0])+"/revoke", nil, nil, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "agent %s suspended; every live capability revoked\n", args[0])
	a.printJSON(raw)
	return nil
}
