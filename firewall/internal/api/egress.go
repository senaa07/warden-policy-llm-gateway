package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/telemetry"
)

const maxEgressBody = 64 << 10

// nonHaltingReasons are denials caused by infrastructure or malformed requests, not by a
// destination the policy refused. Any other denied reason halts the run (fail closed).
var nonHaltingReasons = []string{"dns_failed", "bad_request"}

// Egress serves the egress proxy's /v1/egress routes. Only the `egress` service may call them.
type Egress struct {
	DB *store.DB
	// Halt revokes the run's capability and releases its sandboxes (the pipeline's halt path).
	Halt func(ctx context.Context, runID string)
	Log  *slog.Logger
}

// Register mounts the routes on mux, wrapped by auth (service-token middleware).
func (e *Egress) Register(mux *http.ServeMux, authMW func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/egress/authorize", authMW(http.HandlerFunc(e.authorize)))
	mux.Handle("POST /v1/egress/events", authMW(http.HandlerFunc(e.events)))
}

func (e *Egress) logger() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

func (e *Egress) guard(w http.ResponseWriter, r *http.Request, into any) bool {
	if caller := auth.Caller(r.Context()); caller != "egress" {
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the egress service may call this route")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEgressBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid body")
		return false
	}
	return true
}

func (e *Egress) authorize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SandboxID string `json:"sandbox_id"`
		Secret    string `json:"secret"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
	}
	if !e.guard(w, r, &req) {
		return
	}
	// The run must be running: a halted or finished run keeps no egress even if its sandbox
	// outlived a failed release. The inner join on runs also denies the sandboxes of a sync
	// (run id "sync-<uuid>", no runs row): they only list tools and never get egress.
	var hash []byte
	var raw []byte
	var user, run string
	err := e.DB.Pool.QueryRow(r.Context(), `
		SELECT se.proxy_secret_hash, ts.egress_allowlist, r.user_id, r.id
		FROM sandbox_executions se
		JOIN tool_servers ts ON ts.name = se.server
		JOIN runs r ON r.id = se.run_id AND r.status = 'running'
		WHERE se.id = $1 AND se.ended_at IS NULL AND se.proxy_secret_hash IS NOT NULL`, req.SandboxID).Scan(&hash, &raw, &user, &run)
	if err != nil {
		if err != pgx.ErrNoRows {
			e.logger().Error("egress authorize lookup", "err", err)
			httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "lookup failed")
			return
		}
		httpx.WriteError(w, http.StatusUnauthorized, "BAD_CREDENTIALS", "unknown sandbox or secret")
		return
	}
	// The manager stores sha256 of the secret's hex text, which is exactly what the sandbox sends.
	sum := sha256.Sum256([]byte(req.Secret))
	if subtle.ConstantTimeCompare(sum[:], hash) != 1 {
		httpx.WriteError(w, http.StatusUnauthorized, "BAD_CREDENTIALS", "unknown sandbox or secret")
		return
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		e.logger().Error("egress allowlist decode", "err", err)
		httpx.WriteError(w, http.StatusInternalServerError, "INTERNAL", "allowlist unreadable")
		return
	}
	for i := range list {
		list[i] = strings.ToLower(list[i])
	}
	want := fmt.Sprintf("%s:%d", strings.ToLower(req.Host), req.Port)
	allowed := slices.Contains(list, want)
	telemetry.SetRun(r.Context(), user, run) // the run's own record, after the sandbox proved itself
	if !allowed {
		telemetry.SetFlag(r.Context(), "ERROR", "EGRESS_DENIED: the destination is not on the tool's allowlist")
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"allowed": allowed, "allowlist": list})
}

func (e *Egress) events(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SandboxID string `json:"sandbox_id"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		Allowed   bool   `json:"allowed"`
		BytesOut  int64  `json:"bytes_out"`
		Reason    string `json:"reason"`
	}
	if !e.guard(w, r, &req) {
		return
	}
	req.Host = clean(req.Host)
	req.Reason = clean(req.Reason)
	var runID, server *string
	var evUser *string
	var isRun bool // false for a sync sandbox: its run id ("sync-<uuid>") is not a runs row
	err := e.DB.Pool.QueryRow(r.Context(), `
		SELECT se.run_id, se.server, r.id IS NOT NULL, r.user_id
		FROM sandbox_executions se LEFT JOIN runs r ON r.id = se.run_id
		WHERE se.id = $1`, req.SandboxID).Scan(&runID, &server, &isRun, &evUser)
	if err == pgx.ErrNoRows {
		httpx.WriteError(w, http.StatusNotFound, "SANDBOX_NOT_FOUND", "unknown sandbox")
		return
	}
	if err != nil {
		e.logger().Error("egress event lookup", "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "lookup failed")
		return
	}
	if evUser != nil && runID != nil {
		telemetry.SetRun(r.Context(), *evUser, *runID)
	}
	if !req.Allowed {
		if slices.Contains(nonHaltingReasons, req.Reason) { // infrastructure or malformed, not a policy block
			telemetry.SetFlag(r.Context(), "WARNING", "EGRESS_FAILED: "+req.Reason)
		} else {
			telemetry.SetFlag(r.Context(), "ERROR", "EGRESS_DENIED: "+req.Reason)
		}
	}
	halted := false
	err = e.DB.Tx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `
			INSERT INTO egress_events (sandbox_execution_id, dest_host, dest_port, allowed, bytes_out, reason) VALUES ($1,$2,$3,$4,$5,$6)`,
			req.SandboxID, req.Host, req.Port, req.Allowed, req.BytesOut, req.Reason); err != nil {
			return fmt.Errorf("egress event: %w", err)
		}
		if req.Allowed || runID == nil || slices.Contains(nonHaltingReasons, req.Reason) {
			return nil
		}
		details, err := json.Marshal(map[string]any{"sandbox_id": req.SandboxID, "run": *runID, "host": req.Host, "port": req.Port, "reason": req.Reason})
		if err != nil {
			return err
		}
		// security_events.run_id is a foreign key to runs: a sync sandbox's block is recorded
		// without it (the run id stays in details) instead of failing the whole transaction.
		var evRun *string
		if isRun {
			evRun = runID
		}
		if _, err := tx.Exec(r.Context(), `
			INSERT INTO security_events (kind, severity, run_id, tool_server_id, details)
			VALUES ('egress_blocked', 'high', $1, (SELECT id FROM tool_servers WHERE name = $2), $3)`, evRun, server, details); err != nil {
			return fmt.Errorf("security event: %w", err)
		}
		if !isRun {
			return nil // nothing to halt
		}
		if _, err := tx.Exec(r.Context(), `UPDATE runs SET status = 'halted' WHERE id = $1 AND status IN ('running', 'waiting_approval')`, *runID); err != nil {
			return fmt.Errorf("halt run: %w", err)
		}
		halted = true
		return nil
	})
	if err != nil {
		e.logger().Error("egress event write failed", "sandbox", req.SandboxID, "err", err)
		httpx.WriteError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "event not recorded")
		return
	}
	if halted {
		e.logger().Warn("run halted: egress blocked", "run", *runID, "host", req.Host, "reason", req.Reason)
		if e.Halt != nil {
			e.Halt(r.Context(), *runID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// clean makes a proxy-supplied string storable in TEXT and JSONB (valid UTF-8, no NUL).
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
}
