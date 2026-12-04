package main

import (
	"fmt"
	"log"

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

	address := fmt.Sprintf("%s:%d", appHost, appPort)

	if err := dnsserver.ListenAndServe(address, upstream); err != nil {
		log.Fatalf("DNS server failed: %v", err)
	}
}
