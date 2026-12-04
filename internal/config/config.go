package config

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Environment string
	DNS         DNSConfig
	Log         LogConfig
}

type LogConfig struct {
	Level  string
	Format string
}

type DNSConfig struct {
	Host          string
	Port          int
	Upstream      string
	Timeout       time.Duration
	MaxConcurrent int
}

func (c DNSConfig) Address() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func Load(args []string) (Config, error) {
	return load(args, os.LookupEnv)
}

func load(args []string, lookup func(string) (string, bool)) (Config, error) {
	env := func(key, fallback string) string {
		if value, ok := lookup(key); ok {
			return value
		}

		return fallback
	}

	flags := flag.NewFlagSet("netscope", flag.ContinueOnError)

	environment := flags.String(
		"env",
		env("NETSCOPE_ENV", "development"),
		"Application environment",
	)

	host := flags.String(
		"dns-host",
		env("NETSCOPE_DNS_HOST", "127.0.0.1"),
		"DNS listen IP",
	)

	port := flags.String(
		"dns-port",
		env("NETSCOPE_DNS_PORT", "1053"),
		"DNS listen port",
	)

	upstream := flags.String(
		"dns-upstream",
		env("NETSCOPE_DNS_UPSTREAM", "1.1.1.1:53"),
		"Upstream DNS IP and port",
	)

	timeout := flags.String(
		"dns-timeout",
		env("NETSCOPE_DNS_TIMEOUT", "5s"),
		"DNS query timeout",
	)

	maxConcurrent := flags.String(
		"dns-max-concurrent",
		env("NETSCOPE_DNS_MAX_CONCURRENT", "128"),
		"Maximum simultaneous DNS forwarding operations (1-4096)",
	)

	logLevel := flags.String(
		"log-level",
		env("NETSCOPE_LOG_LEVEL", "info"),
		"Log level: debug, info, warn, error",
	)

	logFormat := flags.String(
		"log-format",
		env("NETSCOPE_LOG_FORMAT", "text"),
		"Log format: text or json",
	)

	if err := flags.Parse(args); err != nil {
		return Config{}, err
	}

	if flags.NArg() != 0 {
		return Config{}, fmt.Errorf(
			"unexpected positional arguments: %v",
			flags.Args(),
		)
	}

	if strings.TrimSpace(*environment) == "" {
		return Config{}, fmt.Errorf(
			"environment must not be empty",
		)
	}

	ip, err := netip.ParseAddr(*host)

	if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return Config{}, fmt.Errorf(
			"DNS host must be a loopback IP address",
		)
	}

	portNumber, err := strconv.Atoi(*port)

	if err != nil || portNumber < 1 || portNumber > 65535 {
		return Config{}, fmt.Errorf(
			"DNS port must be between 1 and 65535",
		)
	}

	upstreamAddr, err := netip.ParseAddrPort(*upstream)

	if err != nil ||
		upstreamAddr.Port() == 0 ||
		upstreamAddr.Addr().Unmap().IsUnspecified() ||
		upstreamAddr.Addr().Unmap().IsMulticast() {
		return Config{}, fmt.Errorf(
			"upstream must be a valid unicast IP address and port",
		)
	}

	if upstreamAddr.Addr().Unmap() == ip.Unmap() &&
		int(upstreamAddr.Port()) == portNumber {
		return Config{}, fmt.Errorf(
			"upstream must not point to the NetScope listener",
		)
	}

	duration, err := time.ParseDuration(*timeout)

	if err != nil || duration <= 0 || duration > 30*time.Second {
		return Config{}, fmt.Errorf(
			"DNS timeout must be greater than zero and at most 30s",
		)
	}

	concurrent, err := strconv.Atoi(*maxConcurrent)
	if err != nil || concurrent < 1 || concurrent > 4096 {
		return Config{}, fmt.Errorf("DNS maximum concurrency must be between 1 and 4096")
	}

	level := strings.ToLower(strings.TrimSpace(*logLevel))
	switch level {
	case "debug", "info", "warn", "error":
	default:
		return Config{}, fmt.Errorf("log level must be debug, info, warn or error")
	}

	format := strings.ToLower(strings.TrimSpace(*logFormat))
	if format != "text" && format != "json" {
		return Config{}, fmt.Errorf("log format must be text or json")
	}

	return Config{
		Log:         LogConfig{Level: level, Format: format},
		Environment: *environment,
		DNS: DNSConfig{
			Host:          ip.String(),
			Port:          portNumber,
			Upstream:      upstreamAddr.String(),
			Timeout:       duration,
			MaxConcurrent: concurrent,
		},
	}, nil
}
