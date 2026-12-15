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
	S3Endpoint        string
	S3AccessKey       string
	S3SecretKey       string
	ValuesBucket      string
	ValueKey          string
	CapabilityKey     string
	BrokerKey         string
	PolicyBucket      string
	PolicyName        string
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
		S3Endpoint:        os.Getenv("S3_ENDPOINT"),
		S3AccessKey:       os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:       os.Getenv("S3_SECRET_KEY"),
		ValuesBucket:      getenv("WARDEN_VALUES_BUCKET", "warden-values"),
		ValueKey:          os.Getenv("WARDEN_VALUE_KEY"),
		CapabilityKey:     os.Getenv("WARDEN_CAPABILITY_SIGNING_KEY"),
		BrokerKey:         os.Getenv("WARDEN_BROKER_SIGNING_KEY"),
		PolicyBucket:      getenv("WARDEN_POLICY_BUCKET", "warden-policies"),
		PolicyName:        getenv("WARDEN_POLICY_NAME", "ops-assistant"),
		LangfuseHost:      os.Getenv("LANGFUSE_HOST"),
		LangfusePublicKey: os.Getenv("LANGFUSE_PUBLIC_KEY"),
		LangfuseSecretKey: os.Getenv("LANGFUSE_SECRET_KEY"),
	}
	var errs []error
	if c.ValueKey == "" {
		errs = append(errs, errors.New("WARDEN_VALUE_KEY is required"))
	}
	if c.CapabilityKey == "" {
		errs = append(errs, errors.New("WARDEN_CAPABILITY_SIGNING_KEY is required"))
	}
	if c.BrokerKey == "" {
		errs = append(errs, errors.New("WARDEN_BROKER_SIGNING_KEY is required"))
	}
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
