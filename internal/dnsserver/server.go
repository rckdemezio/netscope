package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/rckdemezio/netscope/internal/dnsevent"
)

const maxUDPSize = 1232

// ListenAndServe binds both transports before accepting requests.
func ListenAndServe(ctx context.Context, address, upstream string, timeout time.Duration, maxConcurrent int, recorder dnsevent.Recorder) (result error) {
	if recorder == nil {
		return fmt.Errorf("DNS event recorder is required")
	}
	if timeout <= 0 || maxConcurrent < 1 || maxConcurrent > 4096 {
		return fmt.Errorf("invalid DNS timeout or concurrency limit")
	}
	if ctx.Err() != nil {
		return nil
	}

	slots := make(chan struct{}, maxConcurrent)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		handleQuery(w, r, upstream, timeout, recorder, slots)
	})

	udpServer, tcpServer, err := bindServers(address, handler)
	if err != nil {
		return err
	}
	defer udpServer.PacketConn.Close()
	defer tcpServer.Listener.Close()

	var running []*runningServer
	defer func() {
		if len(running) == 0 {
			return
		}
		slog.Info("Shutting down DNS servers", "component", "dnsserver")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout+3*time.Second)
		defer cancel()
		result = errors.Join(result, shutdownServers(shutdownCtx, running...))
	}()

	udp, err := startServer(udpServer)
	if err != nil {
		return err
	}
	running = append(running, udp)
	tcp, err := startServer(tcpServer)
	if err != nil {
		return err
	}
	running = append(running, tcp)

	select {
	case <-udp.done:
		return udp.unexpectedExit()
	case <-tcp.done:
		return tcp.unexpectedExit()
	case <-ctx.Done():
		return nil
	}
}

func bindServers(address string, handler dns.Handler) (*dns.Server, *dns.Server, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, nil, fmt.Errorf("bind TCP DNS listener: %w", err)
	}

	// Using the bound TCP address also supports port zero in tests.
	bound := listener.Addr().String()
	packet, err := net.ListenPacket("udp", bound)
	if err != nil {
		_ = listener.Close()
		return nil, nil, fmt.Errorf("bind UDP DNS listener: %w", err)
	}

	udp := &dns.Server{
		Addr: bound, Net: "udp", PacketConn: packet,
		UDPSize: 4096, Handler: handler,
	}
	tcp := &dns.Server{
		Addr: bound, Net: "tcp", Listener: listener,
		Handler: handler,
	}
	return udp, tcp, nil
}

type runningServer struct {
	server *dns.Server
	done   chan struct{}
	err    error // Read only after done is closed.
}

func (r *runningServer) unexpectedExit() error {
	if r.err != nil {
		return fmt.Errorf("%s DNS server stopped: %w", r.server.Net, r.err)
	}
	return fmt.Errorf("%s DNS server stopped unexpectedly", r.server.Net)
}

func startServer(server *dns.Server) (*runningServer, error) {
	ready := make(chan struct{})
	running := &runningServer{server: server, done: make(chan struct{})}
	server.NotifyStartedFunc = func() { close(ready) }

	go func() {
		running.err = server.ActivateAndServe()
		close(running.done)
	}()

	select {
	case <-ready:
		slog.Info("DNS server listening",
			"component", "dnsserver",
			"address", server.Addr,
			"protocol", server.Net,
		)
		return running, nil
	case <-running.done:
		return nil, running.unexpectedExit()
	}
}

// Stop both transports concurrently under one shared deadline.
func shutdownServers(ctx context.Context, servers ...*runningServer) error {
	results := make(chan error, len(servers))
	for _, running := range servers {
		go func(r *runningServer) {
			select {
			case <-r.done:
				results <- r.err
				return
			default:
			}

			if err := r.server.ShutdownContext(ctx); err != nil {
				results <- fmt.Errorf("shutdown %s DNS server: %w", r.server.Net, err)
				return
			}
			select {
			case <-r.done:
				results <- r.err
			case <-ctx.Done():
				results <- fmt.Errorf("wait for %s DNS server: %w", r.server.Net, ctx.Err())
			}
		}(running)
	}

	var result error
	for range servers {
		select {
		case err := <-results:
			result = errors.Join(result, err)
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	}
	return result
}

func handleQuery(
	w dns.ResponseWriter,
	request *dns.Msg,
	upstream string,
	timeout time.Duration,
	recorder dnsevent.Recorder,
	slots chan struct{},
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

	// Refuse excess forwarding work immediately rather than queueing requests.
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		event.Outcome = dnsevent.Overloaded
		sendResponse(w, errorResponse(request, dns.RcodeServerFailure), &event)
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
