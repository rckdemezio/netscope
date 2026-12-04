package dnsserver

import (
	"log"
	"time"

	"github.com/miekg/dns"
)

func ListenAndServe(address, upstream string) error {
	server := &dns.Server{
		Addr:    address,
		Net:     "udp",
		UDPSize: 4096,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			handleQuery(w, r, upstream)
		}),
		NotifyStartedFunc: func() {
			log.Printf("DNS server listening on %s (UDP)", address)
		},
	}

	return server.ListenAndServe()
}

func handleQuery(w dns.ResponseWriter, request *dns.Msg, upstream string) {
	if len(request.Question) != 1 {
		response := new(dns.Msg)
		response.SetRcode(request, dns.RcodeFormatError)
		writeResponse(w, response)
		return
	}

	question := request.Question[0]

	client := &dns.Client{
		Net:     "udp",
		Timeout: 3 * time.Second,
	}

	response, latency, err := client.Exchange(request, upstream)

	if err != nil {
		log.Printf("DNS forwarding failed: %v", err)

		response = new(dns.Msg)
		response.SetRcode(request, dns.RcodeServerFailure)
	} else {
		log.Printf(
			"client=%s domain=%q type=%d status=%s latency=%s",
			w.RemoteAddr(),
			question.Name,
			question.Qtype,
			dns.RcodeToString[response.Rcode],
			latency,
		)
	}

	size := 512

	if edns := request.IsEdns0(); edns != nil {
		size = min(int(edns.UDPSize()), 1232)
	}

	response.Truncate(size)
	writeResponse(w, response)
}

func writeResponse(w dns.ResponseWriter, response *dns.Msg) {
	if err := w.WriteMsg(response); err != nil {
		log.Printf("Failed to write DNS response: %v", err)
	}
}
