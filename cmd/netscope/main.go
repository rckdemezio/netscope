package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rckdemezio/netscope/internal/config"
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
		log.Fatalf("Invalid configuration: %v", err)
	}

	printBanner(cfg)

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
	); err != nil {
		log.Fatalf("DNS server failed: %v", err)
	}

	log.Println("NetScope stopped successfully")
}
