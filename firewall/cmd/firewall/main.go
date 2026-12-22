// Command firewall is the Warden policy firewall service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/errgroup"

	"github.com/senaa07/warden/firewall/internal/api"
	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/broker"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/config"
	"github.com/senaa07/warden/firewall/internal/health"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/objstore"
	"github.com/senaa07/warden/firewall/internal/pipeline"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/retention"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
	"github.com/senaa07/warden/firewall/internal/version"
)

const (
	serviceName     = "firewall"
	shutdownTimeout = 10 * time.Second
	// anchorInterval is how often the anchor job looks for finished, unanchored UTC days.
	anchorInterval = audit.AnchorInterval
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(probe())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("firewall exited", "err", err)
		os.Exit(1)
	}
}

// probe is the container healthcheck (distroless has no curl): it hits /healthz.
func probe() int {
	addr := os.Getenv("FIREWALL_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Host is fixed loopback; only the port comes from the process's own listen address.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil) //nolint:gosec // G704: loopback-only probe
	if err != nil {
		return 1
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: same loopback-only probe
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	capKey, err := capability.ParseKey(cfg.CapabilityKey)
	if err != nil {
		return fmt.Errorf("WARDEN_CAPABILITY_SIGNING_KEY: %w", err)
	}

	brokerKey, err := broker.ParseKey(cfg.BrokerKey)
	if err != nil {
		return fmt.Errorf("WARDEN_BROKER_SIGNING_KEY: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, cfg)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := shutdownTelemetry(flushCtx); err != nil {
			log.Warn("telemetry shutdown", "err", err)
		}
	}()

	// pgxpool and go-redis connect lazily, so startup does not depend on them
	// being up; /readyz reports their state.
	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("database config: %w", err)
	}
	defer db.Close()

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return fmt.Errorf("redis config: %w", err)
	}
	rdb := redis.NewClient(redisOpts)
	defer func() { _ = rdb.Close() }()

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := telemetry.NewMetrics(reg)

	callerKeys := make(map[string][]byte, len(cfg.CallerSecrets))
	for caller, key := range cfg.CallerSecrets {
		callerKeys[caller] = []byte(key)
	}
	verifier := auth.Verifier{Secrets: callerKeys, Audience: serviceName}

	anns, err := registry.LoadAnnotations(cfg.AnnotationsDir)
	if err != nil {
		return fmt.Errorf("annotations: %w", err)
	}
	sdb := store.Wrap(db)
	// Sandboxed servers run in per-run sandboxes from the manager; the annotation url is never
	// dialled for them. External-executor servers have no sandbox: their url serves definitions only.
	sbx := &sandboxclient.Client{
		BaseURL: cfg.SandboxMgrURL,
		Mint: func() (string, error) {
			return auth.Mint([]byte(cfg.ServiceSecret), serviceName, "sandboxmgr", time.Now())
		},
	}
	mcpMgr := mcpclient.NewManager(serverTransport(anns, sbx.Transport()))
	mcpMgr.SetReleaser(sbx.ReleaseRun)
	mcpMgr.SetToucher(sbx.Touch)
	toolReg := registry.New(sdb, rdb, mcpMgr, anns, log)
	// Fail closed: with an empty cache no tool is approved, so every call is denied; /readyz
	// stays failing until the first load succeeds (Run retries with backoff).
	go toolReg.Run(ctx)
	if err := toolReg.CheckAnnotations(ctx); err != nil {
		log.Warn("annotation readers not verified", "err", err)
	}
	toolsAdmin := &api.ToolsAdmin{Reg: toolReg, DB: sdb}
	valueObjects, err := objstore.NewS3(cfg.S3Endpoint, cfg.S3AccessKey, cfg.S3SecretKey, cfg.ValuesBucket)
	if err != nil {
		return fmt.Errorf("values object store: %w", err)
	}
	valueStore, err := values.New(sdb, valueObjects, cfg.ValueKey)
	if err != nil {
		return err
	}
	// Group membership or a disabled principal changed (published by the writer): drop cached labels.
	go valueStore.ListenLabelChanges(ctx, rdb, log)
	// Hourly retention sweep (design 6.4): expired values lose their content, rows and lineage
	// stay; unreferenced objects older than an hour are removed. Single-instance assumption.
	go (&retention.Job{DB: sdb, Objects: valueObjects, Log: log}).Run(ctx, retention.DefaultInterval)
	// Nightly Merkle anchors of the audit chain heads (also hourly catch-up of missed days).
	auditLog := &audit.Log{DB: sdb}
	go auditLog.RunAnchors(ctx, anchorInterval, log)
	valuesAPI := &api.Values{Store: valueStore, Log: log}
	capSvc := &capability.Service{Key: capKey, Redis: rdb}
	runsAPI := &api.RunsAPI{
		Admin: toolsAdmin, Log: log,
		Runs: &capability.Runs{Service: capSvc, DB: sdb, Values: valueStore, Sessions: mcpMgr},
	}
	livePolicy := &policy.Holder{}
	pipe := &pipeline.Pipeline{
		DB: sdb, Caps: capSvc, Pins: toolReg, Values: valueStore, Policy: livePolicy,
		Sessions: func(ctx context.Context, runID, server string) (registry.Lister, error) {
			if a, ok := anns[server]; ok && a.Executor == registry.ExecutorPyexec {
				// No MCP server: the annotation's definition is what the per-call check compares.
				return registry.StaticLister{A: a}, nil
			}
			s, err := mcpMgr.Get(ctx, runID, server)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Annotated: func(tool string) bool {
			server, name, ok := strings.Cut(tool, ".")
			a, found := anns[server]
			if !ok || !found {
				return false
			}
			_, found = a.Tools[name]
			return found
		},
		ServerExecutor: func(server string) string {
			if a, ok := anns[server]; ok {
				return a.Executor
			}
			return ""
		},
		CloseRun: mcpMgr.CloseRun, Log: log, Metrics: metrics,
		Literals: literals.New(literals.Config{
			URL: cfg.LiteralClassifierURL, Key: cfg.LiteralClassifierKey, Timeout: cfg.LiteralClassifierTimeout, ModelID: cfg.LiteralClassifierModel, Log: log,
		}),
	}
	if cfg.LiteralClassifierKey == "" {
		log.Warn("WARDEN_LITERAL_CLASSIFIER_KEY is empty: planner literals of three words or more fall back to internal+unclassified (approval for external sinks)")
	}
	valuesAPI.Gate = pipe
	runsAPI.Steps = pipe
	executor := &pipeline.ToolExecutor{
		DB: sdb, Values: valueStore, Caps: capSvc, Broker: &broker.Broker{Key: brokerKey}, Code: sbx,
		Callers: func(ctx context.Context, runID, server string) (pipeline.ToolCaller, error) {
			s, err := mcpMgr.Get(ctx, runID, server)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Output: func(tool string) (registry.OutputLabel, bool) {
			server, name, ok := strings.Cut(tool, ".")
			a, found := anns[server]
			if !ok || !found {
				return registry.OutputLabel{}, false
			}
			t, found := a.Tools[name]
			return t.Output, found
		},
		Metrics: metrics, Log: log,
	}
	pipe.Exec = executor
	// Calls left executing by a previous process are failed (never retried) before serving; the
	// sweep expires external calls whose result never arrives.
	if err := recoverOnStart(ctx, log, executor); err != nil {
		return err
	}
	go executor.Sweep(ctx, time.Minute)
	toolCallsAPI := &api.ToolCalls{Pipe: pipe, Log: log, Admin: toolsAdmin, Audit: auditLog, Results: executor}
	approvalSvc := &approvals.Service{DB: sdb, FourEyes: pipe.FourEyes, Content: valueStore.Content, LiteralContent: pipe.LiteralContent, CallArgs: pipe.CallArgs, Log: log}
	go approvalSvc.Sweep(ctx, 30*time.Second)
	egressAPI := &api.Egress{DB: sdb, Halt: pipe.HaltRun, Log: log}
	approvalsAPI := &api.ApprovalsAPI{Svc: approvalSvc, Admin: toolsAdmin, Log: log}
	objects, err := objstore.NewS3(cfg.S3Endpoint, cfg.S3AccessKey, cfg.S3SecretKey, cfg.PolicyBucket)
	if err != nil {
		return fmt.Errorf("object store: %w", err)
	}
	activator := &policy.Activator{DB: sdb, Objects: objects}
	pipe.Bundles = activator
	// Fail closed: with no engine loaded Holder.Decide errors (PDP_UNAVAILABLE) and /readyz fails.
	// The load retries with backoff until it succeeds (object store or DB may start late).
	go loadPolicy(ctx, log, activator, livePolicy, cfg.PolicyName)
	policyAdmin := &api.PolicyAdmin{Admin: toolsAdmin, Act: activator, Live: livePolicy, LiveName: cfg.PolicyName, Log: log}
	probesOn := os.Getenv("WARDEN_DEV_SANDBOX_PROBES") == "1"
	var probe *api.SandboxProbe
	if probesOn { // the live sandbox suite only; off by default
		log.Warn("WARDEN_DEV_SANDBOX_PROBES=1: POST /v1/debug/sandbox-probe is enabled (development only)")
		probe = &api.SandboxProbe{Client: sbx, Log: log}
	}
	// The database is the truth for the kill switch and S1 reads only Redis: before serving, put every
	// suspended agent back into the revoked set (a crash between a commit and its Redis write, or a Redis
	// that lost its data). Retries while Redis starts; failing to sync fails the start (fail closed).
	if err := resyncRevoked(ctx, log, runsAPI.Runs); err != nil {
		return err
	}
	api := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           telemetry.Middleware(routes(withPolicy(withSandbox(withPins(withProbes(health.NewChecker(db, rdb), probesOn), toolReg), sbx), livePolicy), verifier, toolsAdmin, policyAdmin, valuesAPI, runsAPI, toolCallsAPI, approvalsAPI, egressAPI, probe)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	metricsSrv := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsMux(reg),
		ReadHeaderTimeout: 5 * time.Second,
	}

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		runsAPI.Runs.WatchRevoked(gctx, revokedResyncInterval, log)
		return nil
	})
	for _, s := range []*http.Server{api, metricsSrv} {
		g.Go(func() error {
			log.Info("listening", "addr", s.Addr, "version", version.Version)
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
		g.Go(func() error {
			<-gctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			return s.Shutdown(shutCtx)
		})
	}
	return g.Wait()
}

func routes(checker health.Checker, v auth.Verifier, tools *api.ToolsAdmin, pol *api.PolicyAdmin, vals *api.Values, runs *api.RunsAPI, tcs *api.ToolCalls, apprs *api.ApprovalsAPI, eg *api.Egress, probe *api.SandboxProbe) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health.Healthz)
	mux.HandleFunc("GET /readyz", checker.Readyz)
	mux.Handle("GET /v1/whoami", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"caller": auth.Caller(r.Context())})
	})))
	tools.Register(mux, v.Middleware)
	pol.Register(mux, v.Middleware)
	vals.Register(mux, v.Middleware)
	runs.Register(mux, v.Middleware)
	tcs.Register(mux, v.Middleware)
	apprs.Register(mux, v.Middleware)
	eg.Register(mux, v.Middleware)
	if probe != nil {
		probe.Register(mux, v.Middleware)
	}
	return mux
}

func metricsMux(reg *prometheus.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

func withPins(c health.Checker, r *registry.Registry) health.Checker {
	c.Pins = r
	return c
}

func withProbes(c health.Checker, on bool) health.Checker {
	c.DebugProbes = on
	return c
}

func withSandbox(c health.Checker, s *sandboxclient.Client) health.Checker {
	c.Sandbox = s
	return c
}

// serverTransport routes external-executor servers to their definitions URL and every other
// server to the sandbox transport.
func serverTransport(anns map[string]*registry.ServerAnnotation, sandboxed mcpclient.TransportFunc) mcpclient.TransportFunc {
	external := map[string]string{}
	for name, a := range anns {
		if a.Executor == "external" {
			external[name] = a.URL
		}
	}
	direct := mcpclient.HTTPTransport(external)
	return func(ctx context.Context, runID, server string) (mcp.Transport, error) {
		if _, ok := external[server]; ok {
			return direct(ctx, runID, server)
		}
		a, ok := anns[server]
		if !ok || a.Executor == registry.ExecutorPyexec { // pyexec has no MCP server to dial
			return nil, fmt.Errorf("%w %q", mcpclient.ErrUnknownServer, server)
		}
		return sandboxed(ctx, runID, server)
	}
}

func withPolicy(c health.Checker, h *policy.Holder) health.Checker {
	c.Policy = h
	return c
}

// loadPolicy loads the active bundle, retrying with capped exponential backoff until it works
// or ctx ends. An activation that lands first wins (SetIfEmpty).
func loadPolicy(ctx context.Context, log *slog.Logger, a *policy.Activator, h *policy.Holder, name string) {
	delay := time.Second
	for {
		b, err := a.LoadActive(ctx, name)
		if err == nil {
			if h.SetIfEmpty(policy.NewEngine(b)) {
				log.Info("policy bundle loaded", "name", b.Name, "version", b.Version, "sha256", b.Hex())
			}
			return
		}
		log.Warn("no active policy bundle loaded; retrying", "name", name, "err", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}

type recoverer interface {
	RecoverInterrupted(ctx context.Context) (int, error)
}

// recoverOnStart fails startup when interrupted calls cannot be recovered: a call left executing
// must never be swallowed (the process exits non-zero and the supervisor restarts it).
func recoverOnStart(ctx context.Context, log *slog.Logger, r recoverer) error {
	n, err := r.RecoverInterrupted(ctx)
	if err != nil {
		return fmt.Errorf("recover interrupted tool calls: %w", err)
	}
	if n > 0 {
		log.Warn("interrupted tool calls marked failed", "calls", n)
	}
	return nil
}

// revokedResyncInterval is how often the revoked-agent set is repaired from the database.
const revokedResyncInterval = 30 * time.Second

func resyncRevoked(ctx context.Context, log *slog.Logger, runs *capability.Runs) error {
	var err error
	for i := 0; i < 30; i++ {
		var n int
		if n, err = runs.ResyncRevoked(ctx); err == nil {
			log.Info("revoked-agent set synced from the database", "suspended_agents", n)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("sync the revoked-agent set: %w", err)
}
