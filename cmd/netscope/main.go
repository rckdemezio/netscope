package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/rckdemezio/netscope/internal/config"
	"github.com/rckdemezio/netscope/internal/dnsevent"
	"github.com/rckdemezio/netscope/internal/dnsserver"
)

const (
	appName = "NetScope"
	version = "0.1.0-dev"
)

func printBanner(cfg config.Config) {
	fmt.Println("========================================")
	fmt.Printf("  %s (v%s)\n", appName, version)
	fmt.Println("----------------------------------------")
	fmt.Printf("  Environment : %s\n", cfg.Environment)
	fmt.Printf("  Host        : %s\n", cfg.DNS.Host)
	fmt.Printf("  Port        : %d\n", cfg.DNS.Port)
	fmt.Printf("  Upstream    : %s\n", cfg.DNS.Upstream)
	fmt.Printf("  Timeout     : %s\n", cfg.DNS.Timeout)
	fmt.Println("  Status      : Starting...")
	fmt.Println("========================================")
}

func main() {
	cfg, err := config.Load(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		slog.Error("Invalid configuration", "error", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.Log)
	slog.SetDefault(logger)
	if cfg.Log.Format == "text" {
		printBanner(cfg)
	}
	logger.Info("NetScope starting",
		"version", version,
		"environment", cfg.Environment,
		"address", cfg.DNS.Address(),
		"upstream", cfg.DNS.Upstream,
		"timeout", cfg.DNS.Timeout.String(),
		"max_concurrent", cfg.DNS.MaxConcurrent,
	)

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	if err := dnsserver.ListenAndServe(
		ctx,
		cfg.DNS.Address(),
		cfg.DNS.Upstream,
		cfg.DNS.Timeout,
		cfg.DNS.MaxConcurrent,
		dnsevent.NewLogRecorder(logger),
	); err != nil {
		logger.Error("DNS server failed", "error", err)
		os.Exit(1)
	}

	logger.Info("NetScope stopped successfully")
}

func newLogger(cfg config.LogConfig) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	options := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if cfg.Format == "json" {
		handler = slog.NewJSONHandler(os.Stderr, options)
	} else {
		handler = slog.NewTextHandler(os.Stderr, options)
	}

	return slog.New(handler).With("app", appName)
}
