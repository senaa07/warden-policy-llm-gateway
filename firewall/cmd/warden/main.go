// Command warden is the operator CLI of the Warden firewall. It talks to the firewall admin API
// as the service caller "cli" and acts for a principal given with --as (X-Warden-Principal).
//
// Exit codes: 0 success; 1 the command failed (API error, audit break); 2 usage error; 3 the
// firewall is not reachable or the CLI is not configured.
package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Exit codes.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
	exitConfig = 3
)

const usage = `usage: warden [--url URL] [--as PRINCIPAL] <command> [args]

  tools sync [--server NAME]            re-list the tool servers and record changes
  tools list [--server NAME]            list tool definitions
  tools approve <definition-id>         pin a pending_review definition
  tools approve --all [--server NAME]  pin every pending_review definition
  policy test [DIR]                     run the Rego unit tests (default: policies)
  policy activate <bundle.yaml> [--rego-dir DIR]
                                        upload and activate a policy bundle
  agents revoke <agent-id>              kill switch: revoke every live capability of the agent
  agents restore <agent-id> --reason T  lift the kill switch (old capabilities stay revoked)
  approvals list [--status S]           pending (default), approved, rejected, expired or all
  approvals get <id>                    show one approval
  approvals decide <id> approve|reject [--comment TEXT]
  audit verify [--run ID]               check the hash chains and the daily anchors
  audit anchor [--day YYYY-MM-DD]       store the Merkle anchor of a finished UTC day

--as (or WARDEN_PRINCIPAL) names the acting principal: admin for tools, policy, agents and audit;
approver for approvals. Settings come from the process environment, then .env, then env.example
in the current directory: WARDEN_SERVICE_SECRET_CLI, FIREWALL_URL (default http://127.0.0.1:<FIREWALL_HOST_PORT>).
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, loadEnv(os.Getenv), http.DefaultClient))
}

// app is one CLI invocation.
type app struct {
	out, errw io.Writer
	env       func(string) string
	http      *http.Client
	url       string
	principal string
	now       func() time.Time
	werr      error // first failed write to out/errw: a command that could not print did not succeed
}

func run(args []string, out, errw io.Writer, env func(string) string, client *http.Client) int {
	url, principal, rest, err := globalFlags(args)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "warden:", err) // nothing more can be done if stderr is gone
		return exitUsage
	}
	a := &app{out: out, errw: errw, env: env, http: client, now: time.Now}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		a.errf("%s", usage)
		return exitUsage
	}
	if env("WARDEN_SERVICE_SECRET") != "" {
		a.errln("warden: warning: WARDEN_SERVICE_SECRET is set but no longer read; the cli signs with WARDEN_SERVICE_SECRET_CLI")
	}
	a.url = strings.TrimRight(firstNonEmpty(url, env("FIREWALL_URL"), "http://127.0.0.1:"+firstNonEmpty(env("FIREWALL_HOST_PORT"), "18080")), "/")
	a.principal = firstNonEmpty(principal, env("WARDEN_PRINCIPAL"))

	group, cmd := rest[0], ""
	if len(rest) > 1 {
		cmd = rest[1]
	}
	sub := rest[min(2, len(rest)):]
	var cerr error
	switch group {
	case "tools":
		cerr = a.tools(cmd, sub)
	case "policy":
		cerr = a.policy(cmd, sub)
	case "agents":
		cerr = a.agents(cmd, sub)
	case "approvals":
		cerr = a.approvals(cmd, sub)
	case "audit":
		cerr = a.audit(cmd, sub)
	default:
		a.errf("warden: unknown command %q\n\n%s", group, usage)
		return exitUsage
	}
	code := a.exitFor(cerr)
	if code == exitOK && a.werr != nil {
		_, _ = fmt.Fprintln(errw, "warden: writing output:", a.werr) // stderr: best effort
		return exitFailed
	}
	return code
}

// exitFor maps a command error to the exit code and prints it.
func (a *app) exitFor(err error) int {
	var u *usageError
	var f *failure
	var c *configError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &u):
		a.errln("warden:", u.msg)
		return exitUsage
	case errors.As(err, &c):
		a.errln("warden:", c.msg)
		return exitConfig
	case errors.As(err, &f):
		if f.msg != "" {
			a.errln("warden:", f.msg)
		}
		return exitFailed
	default:
		a.errln("warden:", err)
		return exitFailed
	}
}

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

// failure is a command that ran and did not succeed (msg may be empty when the output said it all).
type failure struct{ msg string }

func (e *failure) Error() string { return e.msg }

func usagef(format string, args ...any) error { return &usageError{fmt.Sprintf(format, args...)} }

// globalFlags pulls --url and --as out of args wherever they appear.
func globalFlags(args []string) (url, principal string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(rest) >= 2 { // after "<group> <command>" the flags belong to the command (e.g. --comment text)
			rest = append(rest, args[i:]...)
			break
		}
		take := func(name string, dst *string) (bool, error) {
			switch {
			case a == name:
				if i+1 >= len(args) {
					return true, fmt.Errorf("%s needs a value", name)
				}
				i++
				*dst = args[i]
				return true, nil
			case strings.HasPrefix(a, name+"="):
				*dst = strings.TrimPrefix(a, name+"=")
				return true, nil
			}
			return false, nil
		}
		if ok, e := take("--url", &url); e != nil {
			return "", "", nil, e
		} else if ok {
			continue
		}
		if ok, e := take("--as", &principal); e != nil {
			return "", "", nil, e
		} else if ok {
			continue
		}
		rest = append(rest, a)
	}
	return url, principal, rest, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (a *app) note(err error) {
	if err != nil && a.werr == nil {
		a.werr = err
	}
}

func (a *app) outf(format string, args ...any) {
	_, err := fmt.Fprintf(a.out, format, args...)
	a.note(err)
}

func (a *app) outln(args ...any) {
	_, err := fmt.Fprintln(a.out, args...)
	a.note(err)
}

func (a *app) errf(format string, args ...any) {
	_, err := fmt.Fprintf(a.errw, format, args...)
	a.note(err)
}

func (a *app) errln(args ...any) {
	_, err := fmt.Fprintln(a.errw, args...)
	a.note(err)
}

func (a *app) tabf(w io.Writer, format string, args ...any) {
	_, err := fmt.Fprintf(w, format, args...)
	a.note(err)
}

func (a *app) tabln(w io.Writer, args ...any) {
	_, err := fmt.Fprintln(w, args...)
	a.note(err)
}
