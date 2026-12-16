// Command egress is the Warden egress proxy: the only route out of tool-egress sandboxes.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/egress"
)

const (
	defaultListen   = ":3128"
	shutdownTimeout = 10 * time.Second
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(probe())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("egress exited", "err", err)
		os.Exit(1)
	}
}

// probe is the container healthcheck (distroless has no curl): it hits /healthz on loopback.
func probe() int {
	_, port, err := net.SplitHostPort(env("EGRESS_LISTEN_ADDR", defaultListen))
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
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
	secret := os.Getenv("WARDEN_SERVICE_SECRET")
	if secret == "" {
		return errors.New("WARDEN_SERVICE_SECRET is required")
	}
	fake, err := egress.ParsePrefixes(os.Getenv("EGRESS_FAKE_WORLD_CIDR"))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	p := &egress.Proxy{
		FW: &egress.FirewallClient{
			BaseURL: env("WARDEN_FIREWALL_URL", "http://firewall:8080"),
			Mint: func() (string, error) {
				return auth.Mint([]byte(secret), "egress", "firewall", time.Now())
			},
		},
		FakeWorld: fake,
		Log:       log,
	}
	srv := &http.Server{Addr: env("EGRESS_LISTEN_ADDR", defaultListen), Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	log.Info("listening", "addr", srv.Addr, "fake_world", fake)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
