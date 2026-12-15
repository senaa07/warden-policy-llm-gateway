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
	t.Setenv("REDIS_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("want error for missing REDIS_URL")
	}
	t.Setenv("REDIS_URL", "redis://r:6379/0")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.MetricsAddr != ":9090" {
		t.Fatalf("defaults wrong: %+v", c)
	}
}
