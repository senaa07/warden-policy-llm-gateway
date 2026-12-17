package config

import "testing"

func TestLoad(t *testing.T) {
	t.Setenv("WARDEN_DATABASE_URL", "")
	t.Setenv("WARDEN_SERVICE_SECRET", "")
	if _, err := Load(); err == nil {
		t.Fatal("want error for missing required vars")
	}
	t.Setenv("WARDEN_DATABASE_URL", "postgres://x")
	t.Setenv("WARDEN_SERVICE_SECRET", "s")
	t.Setenv("WARDEN_VALUE_KEY", "k")
	t.Setenv("WARDEN_CAPABILITY_SIGNING_KEY", "ry5yrOo3Lh1iXwSSnhOZzy85lWTbb1NgfNx3p3RveBQ=")
	t.Setenv("WARDEN_BROKER_SIGNING_KEY", "IS+z2m2M7xhJFdhVPF9GIylSjCqjm11D0da4WWgcFdw=")
	t.Setenv("REDIS_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("want error for missing REDIS_URL")
	}
	t.Setenv("REDIS_URL", "redis://r:6379/0")
	if _, err := Load(); err == nil {
		t.Fatal("want error for missing per-caller service secrets")
	}
	for _, caller := range []string{"API", "CLI", "EGRESS"} {
		t.Setenv("WARDEN_SERVICE_SECRET_"+caller, "k-"+caller)
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.MetricsAddr != "127.0.0.1:9090" {
		t.Fatalf("defaults wrong: %+v", c)
	}
	if c.CallerSecrets["egress"] != "k-EGRESS" {
		t.Fatalf("caller secrets: %v", c.CallerSecrets)
	}
	t.Setenv("WARDEN_SERVICE_SECRET_CLI", "k-API")
	if _, err := Load(); err == nil {
		t.Fatal("want error for two callers sharing a key")
	}
	t.Setenv("WARDEN_SERVICE_SECRET_CLI", "k-CLI")
	t.Setenv("WARDEN_SERVICE_SECRET", "k-API")
	if _, err := Load(); err == nil {
		t.Fatal("want error when the firewall's own key equals a caller key")
	}
	t.Setenv("WARDEN_SERVICE_SECRET", "s")
	t.Setenv("WARDEN_CAPABILITY_SIGNING_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("want error for missing WARDEN_CAPABILITY_SIGNING_KEY")
	}
}
