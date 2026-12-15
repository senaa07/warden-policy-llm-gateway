// Package config loads firewall configuration from the environment.
package config

import (
	"errors"
	"os"
)

// Config is the firewall's runtime configuration.
type Config struct {
	DatabaseURL       string
	RedisURL          string
	ServiceSecret     string
	ListenAddr        string
	AnnotationsDir    string
	MetricsAddr       string
	LangfuseHost      string
	LangfusePublicKey string
	LangfuseSecretKey string
}

// Load reads configuration from environment variables.
func Load() (Config, error) {
	c := Config{
		DatabaseURL:       os.Getenv("WARDEN_DATABASE_URL"),
		RedisURL:          os.Getenv("REDIS_URL"),
		ServiceSecret:     os.Getenv("WARDEN_SERVICE_SECRET"),
		ListenAddr:        getenv("FIREWALL_LISTEN_ADDR", ":8080"),
		AnnotationsDir:    getenv("WARDEN_ANNOTATIONS_DIR", "/annotations"),
		MetricsAddr:       getenv("FIREWALL_METRICS_ADDR", ":9090"),
		LangfuseHost:      os.Getenv("LANGFUSE_HOST"),
		LangfusePublicKey: os.Getenv("LANGFUSE_PUBLIC_KEY"),
		LangfuseSecretKey: os.Getenv("LANGFUSE_SECRET_KEY"),
	}
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("WARDEN_DATABASE_URL is required"))
	}
	if c.RedisURL == "" {
		errs = append(errs, errors.New("REDIS_URL is required"))
	}
	if c.ServiceSecret == "" {
		errs = append(errs, errors.New("WARDEN_SERVICE_SECRET is required"))
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
