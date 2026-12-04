package config

import (
	"errors"
	"flag"
	"testing"
	"time"
)

func noEnv(string) (string, bool) { return "", false }

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(nil, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Environment: "development",
		Log:         LogConfig{Level: "info", Format: "text"},
		DNS:         DNSConfig{Host: "127.0.0.1", Port: 1053, Upstream: "1.1.1.1:53", Timeout: 5 * time.Second, MaxConcurrent: 128},
	}
	if cfg != want {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadPrecedence(t *testing.T) {
	env := map[string]string{
		"NETSCOPE_ENV":          "production",
		"NETSCOPE_LOG_LEVEL":    "warn",
		"NETSCOPE_LOG_FORMAT":   "json",
		"NETSCOPE_DNS_HOST":     "::1",
		"NETSCOPE_DNS_PORT":     "2053",
		"NETSCOPE_DNS_UPSTREAM": "9.9.9.9:53",
		"NETSCOPE_DNS_TIMEOUT":  "8s",
		"NETSCOPE_DNS_MAX_CONCURRENT": "64",
	}
	lookup := func(key string) (string, bool) { value, ok := env[key]; return value, ok }
	cfg, err := load([]string{"--dns-port=5353"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Environment: "production", Log: LogConfig{Level: "warn", Format: "json"}, DNS: DNSConfig{Host: "::1", Port: 5353, Upstream: "9.9.9.9:53", Timeout: 8 * time.Second, MaxConcurrent: 64}}
	if cfg != want {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadInvalid(t *testing.T) {
	for _, arg := range []string{
		"--dns-port=0", "--dns-port=65536", "--dns-port=abc",
		"--dns-host=0.0.0.0", "--dns-host=192.168.1.1", "--dns-host=invalid",
		"--dns-upstream=invalid", "--dns-upstream=127.0.0.1:1053", "--dns-upstream=0.0.0.0:53", "--dns-upstream=224.0.0.1:53", "--dns-upstream=1.1.1.1:0",
		"--dns-timeout=0s", "--dns-timeout=-1s", "--dns-timeout=31s", "--dns-timeout=abc",
		"--env=", "unexpected", "--unknown",
		"--dns-max-concurrent=0", "--dns-max-concurrent=4097", "--dns-max-concurrent=abc",
		"--log-level=trace", "--log-format=xml", "--log-level=", "--log-format=",
	} {
		t.Run(arg, func(t *testing.T) {
			if _, err := load([]string{arg}, noEnv); err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}

func TestLoadInvalidEnvOverride(t *testing.T) {
	lookup := func(key string) (string, bool) {
		if key == "NETSCOPE_DNS_PORT" {
			return "invalid", true
		}
		return "", false
	}
	if _, err := load(nil, lookup); err == nil {
		t.Fatal("expected invalid environment error")
	}
	cfg, err := load([]string{"--dns-port=2053"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Port != 2053 {
		t.Fatalf("unexpected port: %d", cfg.DNS.Port)
	}
}

func TestAddressIPv6(t *testing.T) {
	cfg, err := load([]string{"--dns-host=::1"}, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.DNS.Address(); got != "[::1]:1053" {
		t.Fatalf("unexpected address: %s", got)
	}
}

func TestLoadHelp(t *testing.T) {
	if _, err := load([]string{"--help"}, noEnv); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
}

func TestLoggingOverrides(t *testing.T) {
	lookup := func(key string) (string, bool) {
		switch key {
		case "NETSCOPE_LOG_LEVEL":
			return "invalid", true
		case "NETSCOPE_LOG_FORMAT":
			return "json", true
		default:
			return "", false
		}
	}
	cfg, err := load([]string{"--log-level=DEBUG", "--log-format=text"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Log != (LogConfig{Level: "debug", Format: "text"}) {
		t.Fatalf("unexpected logging config: %+v", cfg.Log)
	}
}

func TestMaxConcurrentOverride(t *testing.T) {
	lookup := func(key string) (string, bool) {
		if key == "NETSCOPE_DNS_MAX_CONCURRENT" {
			return "64", true
		}
		return "", false
	}
	cfg, err := load([]string{"--dns-max-concurrent=1"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.MaxConcurrent != 1 {
		t.Fatalf("unexpected limit: %d", cfg.DNS.MaxConcurrent)
	}
}
