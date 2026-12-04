package dnsserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/rckdemezio/netscope/internal/dnsevent"
)

const maxUDPSize = 1232

func ListenAndServe(ctx context.Context, address, upstream string, timeout time.Duration, recorder dnsevent.Recorder) error {
	if recorder == nil {
		return fmt.Errorf("DNS event recorder is required")
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		handleQuery(w, r, upstream, timeout, recorder)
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
		slog.Info("Shutting down DNS servers", "component", "dnsserver")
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
		slog.Info("DNS server listening",
			"component", "dnsserver",
			"address", server.Addr,
			"protocol", server.Net,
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
		slog.Error("DNS shutdown failed", "component", "dnsserver", "protocol", server.Net, "error", err)
	}
}

func handleQuery(
	w dns.ResponseWriter,
	request *dns.Msg,
	upstream string,
	timeout time.Duration,
	recorder dnsevent.Recorder,
) {
	startedAt := time.Now()
	clientIP, _, err := net.SplitHostPort(w.RemoteAddr().String())
	if err != nil {
		clientIP = w.RemoteAddr().String()
	}

	event := dnsevent.Event{
		StartedAt:     startedAt.UTC(),
		ClientIP:      clientIP,
		Protocol:      w.RemoteAddr().Network(),
		QuestionCount: len(request.Question),
		Opcode:        request.Opcode,
	}
	defer func() {
		event.DurationMS = float64(time.Since(startedAt)) / float64(time.Millisecond)
		recorder.Record(event)
	}()

	if len(request.Question) != 1 {
		event.Outcome = dnsevent.Malformed
		sendResponse(w, errorResponse(request, dns.RcodeFormatError), &event)
		return
	}

	question := request.Question[0]
	event.Domain = question.Name
	event.QueryTypeCode = question.Qtype
	event.QueryClass = question.Qclass
	event.QueryType = dns.TypeToString[question.Qtype]
	if event.QueryType == "" {
		event.QueryType = fmt.Sprintf("TYPE%d", question.Qtype)
	}

	if request.Opcode != dns.OpcodeQuery ||
		question.Qtype == dns.TypeAXFR ||
		question.Qtype == dns.TypeIXFR ||
		request.IsTsig() != nil {
		event.Outcome = dnsevent.Refused
		sendResponse(w, errorResponse(request, dns.RcodeRefused), &event)
		return
	}

	event.Upstream = upstream
	response, transport, err := forwardQuery(request, upstream, event.Protocol, timeout)
	event.UpstreamProtocol = transport
	if err != nil {
		event.Outcome = dnsevent.ForwardFailed
		event.ForwardError = err.Error()
		sendResponse(w, errorResponse(request, dns.RcodeServerFailure), &event)
		return
	}

	response.Id = request.Id

	if strings.HasPrefix(event.Protocol, "udp") {
		size := dns.MinMsgSize
		if edns := request.IsEdns0(); edns != nil {
			size = max(dns.MinMsgSize, min(int(edns.UDPSize()), maxUDPSize))
		}
		response.Truncate(size)
	} else {
		response.Compress = true
	}

	event.Outcome = dnsevent.Processed
	sendResponse(w, response, &event)
}

func errorResponse(request *dns.Msg, code int) *dns.Msg {
	response := new(dns.Msg)
	response.SetRcode(request, code)
	return response
}

func sendResponse(w dns.ResponseWriter, response *dns.Msg, event *dnsevent.Event) {
	event.RCodeCode = response.Rcode
	event.RCode = dns.RcodeToString[response.Rcode]
	if event.RCode == "" {
		event.RCode = fmt.Sprintf("RCODE%d", response.Rcode)
	}
	event.Truncated = response.Truncated

	if err := w.WriteMsg(response); err != nil {
		event.WriteError = err.Error()
		return
	}
	event.ResponseSent = true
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
		slog.Debug("DNS upstream fallback to TCP",
			"component", "dnsserver",
			"domain", query.Question[0].Name,
			"upstream", upstream,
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
