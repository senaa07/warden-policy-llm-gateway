// Package config loads firewall configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/senaa07/warden/firewall/internal/literals"
)

// Config is the firewall's runtime configuration.
type Config struct {
	DatabaseURL       string
	RedisURL          string
	ServiceSecret     string            // the firewall's own key (it signs tokens to the sandbox manager)
	CallerSecrets     map[string]string // WARDEN_SERVICE_SECRET_<CALLER>: one key per calling service
	ListenAddr        string
	AnnotationsDir    string
	MetricsAddr       string
	SandboxMgrURL     string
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
	// Planner-literal classifier (task 8b): the gateway's classifier key and the model-step timeout.
	LiteralClassifierURL     string
	LiteralClassifierKey     string
	LiteralClassifierTimeout time.Duration
	LiteralClassifierModel   string // approved classifier model id/tag; part of the cache key
}

// Load reads configuration from environment variables.
func Load() (Config, error) {
	c := Config{
		DatabaseURL:       os.Getenv("WARDEN_DATABASE_URL"),
		RedisURL:          os.Getenv("REDIS_URL"),
		ServiceSecret:     os.Getenv("WARDEN_SERVICE_SECRET"),
		CallerSecrets:     CallerSecretsFromEnv(os.Environ()),
		ListenAddr:        getenv("FIREWALL_LISTEN_ADDR", ":8080"),
		AnnotationsDir:    getenv("WARDEN_ANNOTATIONS_DIR", "/annotations"),
		MetricsAddr:       getenv("FIREWALL_METRICS_ADDR", "127.0.0.1:9090"),
		SandboxMgrURL:     getenv("WARDEN_SANDBOXMGR_URL", "http://sandboxmgr:8300"),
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

		LiteralClassifierURL:   getenv("WARDEN_LITERAL_CLASSIFIER_URL", "http://gateway:4000"),
		LiteralClassifierKey:   os.Getenv("WARDEN_LITERAL_CLASSIFIER_KEY"),
		LiteralClassifierModel: os.Getenv("WARDEN_LITERAL_CLASSIFIER_MODEL"),
	}
	var errs []error
	c.LiteralClassifierTimeout = literals.DefaultTimeout
	if v := os.Getenv("WARDEN_LITERAL_CLASSIFIER_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("WARDEN_LITERAL_CLASSIFIER_TIMEOUT must be a positive duration such as 10s"))
		} else {
			c.LiteralClassifierTimeout = d
		}
	}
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
	for _, caller := range []string{"api", "cli", "egress"} {
		if c.CallerSecrets[caller] == "" {
			errs = append(errs, fmt.Errorf("WARDEN_SERVICE_SECRET_%s is required", strings.ToUpper(caller)))
		}
	}
	// One key per caller: two callers sharing a key could impersonate each other.
	seen := map[string]string{}
	if c.ServiceSecret != "" {
		seen[c.ServiceSecret] = "firewall"
	}
	for _, caller := range slices.Sorted(maps.Keys(c.CallerSecrets)) {
		key := c.CallerSecrets[caller]
		if other, dup := seen[key]; dup {
			errs = append(errs, fmt.Errorf("%s and %s must differ", envName(other), envName(caller)))
		}
		seen[key] = caller
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return c, nil
}

func envName(caller string) string {
	if caller == "firewall" {
		return "WARDEN_SERVICE_SECRET"
	}
	return "WARDEN_SERVICE_SECRET_" + strings.ToUpper(caller)
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// CallerSecretsFromEnv collects WARDEN_SERVICE_SECRET_<CALLER>=key entries (caller lower-cased).
func CallerSecretsFromEnv(environ []string) map[string]string {
	const prefix = "WARDEN_SERVICE_SECRET_"
	out := map[string]string{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, prefix) && len(k) > len(prefix) && v != "" {
			out[strings.ToLower(k[len(prefix):])] = v
		}
	}
	return out
}
