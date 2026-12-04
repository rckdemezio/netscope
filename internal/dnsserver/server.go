package dnsserver

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const maxUDPSize = 1232

func ListenAndServe(ctx context.Context, address, upstream string, timeout time.Duration) error {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		handleQuery(w, r, upstream, timeout)
	})
	udpServer := &dns.Server{
		Addr:    address,
		Net:     "udp",
		UDPSize: 4096,
		Handler: handler,
	}

	tcpServer := &dns.Server{
		Addr:    address,
		Net:     "tcp",
		Handler: handler,
	}

	udpErrors, err := startServer(udpServer)
	if err != nil {
		return err
	}
	defer stopServer(udpServer, timeout)

	tcpErrors, err := startServer(tcpServer)
	if err != nil {
		return err
	}
	defer stopServer(tcpServer, timeout)

	select {
	case err := <-udpErrors:
		return err

	case err := <-tcpErrors:
		return err

	case <-ctx.Done():
		log.Println("Shutting down DNS servers...")
		return nil
	}
}

func startServer(server *dns.Server) (chan error, error) {
	ready := make(chan struct{})
	errors := make(chan error, 1)

	server.NotifyStartedFunc = func() {
		close(ready)
	}

	go func() {
		errors <- server.ListenAndServe()
	}()

	select {
	case <-ready:
		log.Printf(
			"DNS server listening on %s (%s)",
			server.Addr,
			server.Net,
		)
		return errors, nil

	case err := <-errors:
		return nil, fmt.Errorf(
			"failed to start %s server: %w",
			server.Net,
			err,
		)
	}
}

func stopServer(server *dns.Server, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout+time.Second,
	)
	defer cancel()

	if err := server.ShutdownContext(ctx); err != nil {
		log.Printf("DNS shutdown failed: %v", err)
	}
}

func handleQuery(
	w dns.ResponseWriter,
	request *dns.Msg,
	upstream string,
	timeout time.Duration,
) {
	startedAt := time.Now()

	if len(request.Question) != 1 {
		writeError(w, request, dns.RcodeFormatError)
		return
	}

	question := request.Question[0]

	if request.Opcode != dns.OpcodeQuery ||
		question.Qtype == dns.TypeAXFR ||
		question.Qtype == dns.TypeIXFR ||
		request.IsTsig() != nil {
		writeError(w, request, dns.RcodeRefused)
		return
	}

	protocol := w.RemoteAddr().Network()

	response, transport, err := forwardQuery(
		request,
		upstream,
		protocol,
		timeout,
	)

	if err != nil {
		log.Printf(
			"client=%s domain=%q error=%q",
			w.RemoteAddr(),
			question.Name,
			err.Error(),
		)

		writeError(w, request, dns.RcodeServerFailure)
		return
	}

	response.Id = request.Id

	if strings.HasPrefix(protocol, "udp") {
		size := dns.MinMsgSize

		if edns := request.IsEdns0(); edns != nil {
			size = max(
				dns.MinMsgSize,
				min(int(edns.UDPSize()), maxUDPSize),
			)
		}

		response.Truncate(size)
	} else {
		response.Compress = true
	}

	log.Printf(
		"client=%s domain=%q type=%s protocol=%s upstream_protocol=%s status=%s latency=%s truncated=%t",
		w.RemoteAddr(),
		question.Name,
		dns.TypeToString[question.Qtype],
		protocol,
		transport,
		dns.RcodeToString[response.Rcode],
		time.Since(startedAt),
		response.Truncated,
	)

	writeResponse(w, response)
}

func forwardQuery(
	request *dns.Msg,
	upstream, protocol string,
	timeout time.Duration,
) (*dns.Msg, string, error) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		timeout,
	)
	defer cancel()

	query := request.Copy()
	query.Id = dns.Id()

	if edns := query.IsEdns0(); edns != nil {
		edns.SetUDPSize(
			max(dns.MinMsgSize, min(edns.UDPSize(), maxUDPSize)),
		)
	}

	transport := "udp"

	if strings.HasPrefix(protocol, "tcp") {
		transport = "tcp"
	}

	response, err := exchange(ctx, query, upstream, transport, timeout)
	if err != nil {
		return nil, transport, err
	}

	if transport == "udp" && response.Truncated {
		log.Printf(
			"domain=%q falling back to TCP",
			query.Question[0].Name,
		)

		transport = "tcp"

		response, err = exchange(ctx, query, upstream, transport, timeout)
		if err != nil {
			return nil, transport, err
		}
	}

	return response, transport, nil
}

func exchange(ctx context.Context, query *dns.Msg, upstream, transport string, timeout time.Duration) (*dns.Msg, error) {
	client := &dns.Client{
		Net:     transport,
		Timeout: timeout,
		UDPSize: maxUDPSize,
	}

	response, _, err := client.ExchangeContext(ctx, query, upstream)
	if err != nil {
		return nil, err
	}

	if response == nil ||
		!response.Response ||
		response.Id != query.Id ||
		response.Opcode != query.Opcode ||
		len(response.Question) != 1 {
		return nil, fmt.Errorf("invalid upstream DNS response")
	}

	expected := query.Question[0]
	actual := response.Question[0]

	if !strings.EqualFold(expected.Name, actual.Name) ||
		expected.Qtype != actual.Qtype ||
		expected.Qclass != actual.Qclass {
		return nil, fmt.Errorf("upstream DNS question mismatch")
	}

	return response, nil
}

func writeError(w dns.ResponseWriter, request *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(request, code)

	writeResponse(w, response)
}

func writeResponse(w dns.ResponseWriter, response *dns.Msg) {
	if err := w.WriteMsg(response); err != nil {
		log.Printf("Failed to write DNS response: %v", err)
	}
}
