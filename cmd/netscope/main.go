package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/rckdemezio/netscope/internal/dnsserver"
)

const (
	version     = "0.1.0-dev"
	environment = "development"
)

func printBanner(appName, host string, port int, status string) {
	fmt.Println("========================================")
	fmt.Printf("  %s (v%s)\n", appName, version)
	fmt.Printf("  Environment : %s\n", environment)
	fmt.Printf("  Host        : %s\n", host)
	fmt.Printf("  Port        : %d\n", port)
	fmt.Printf("  Status      : %s\n", status)
	fmt.Println("========================================")
}

func main() {
	appName := "NetScope"
	appHost := "127.0.0.1"
	appPort := 1053
	appStatus := "Starting..."
	upstream := "1.1.1.1:53"

	printBanner(appName, appHost, appPort, appStatus)

	address := net.JoinHostPort(
		appHost,
		strconv.Itoa(appPort),
	)

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	if err := dnsserver.ListenAndServe(ctx, address, upstream); err != nil {
		log.Fatalf("DNS server failed: %v", err)
	}

	log.Println("NetScope stopped successfully")
}
