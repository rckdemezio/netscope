package dnsserver

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rckdemezio/netscope/internal/dnsevent"
)

func TestOverloadedQuery(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	recorder := &eventRecorder{}
	writer := &eventWriter{}
	query := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)

	handleQuery(writer, query, "127.0.0.1:53", time.Second, recorder, slots)

	if len(recorder.events) != 1 {
		t.Fatalf("got %d events, want 1", len(recorder.events))
	}
	event := recorder.events[0]
	if event.Outcome != dnsevent.Overloaded || event.RCodeCode != dns.RcodeServerFailure ||
		event.Upstream != "" || !event.ResponseSent {
		t.Fatalf("unexpected event: %+v", event)
	}
	if writer.response == nil || writer.response.Rcode != dns.RcodeServerFailure ||
		writer.response.Id != query.Id || len(slots) != 1 {
		t.Fatalf("unexpected response or semaphore state: %v", writer.response)
	}
}

func TestBindServersRollback(t *testing.T) {
	occupied, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	address := occupied.LocalAddr().String()
	udp, tcp, err := bindServers(address, dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {}))
	if err == nil {
		udp.PacketConn.Close()
		tcp.Listener.Close()
		t.Fatal("expected UDP bind failure")
	}

	// TCP must be released when binding UDP fails.
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("TCP listener leaked: %v", err)
	}
	listener.Close()
}

func TestServerLifecycle(t *testing.T) {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	udp, tcp, err := bindServers("127.0.0.1:0", handler)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.PacketConn.Close()
	defer tcp.Listener.Close()

	u, err := startServer(udp)
	if err != nil {
		t.Fatal(err)
	}
	running := []*runningServer{u}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = shutdownServers(ctx, running...)
	}()
	v, err := startServer(tcp)
	if err != nil {
		t.Fatal(err)
	}
	running = append(running, v)

	for _, transport := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: transport, Timeout: time.Second}
		query := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		reply, _, err := client.Exchange(query, udp.Addr)
		if err != nil || reply == nil || reply.Id != query.Id {
			t.Fatalf("%s exchange failed: %v", transport, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := shutdownServers(ctx, running...); err != nil {
		t.Fatal(err)
	}
	for _, r := range running {
		select {
		case <-r.done:
		default:
			t.Fatalf("%s server did not stop", r.server.Net)
		}
	}

	// Both transports must be available for a subsequent start.
	reboundUDP, reboundTCP, err := bindServers(udp.Addr, handler)
	if err != nil {
		t.Fatalf("could not rebind after shutdown: %v", err)
	}
	reboundUDP.PacketConn.Close()
	reboundTCP.Listener.Close()
}

func TestCanceledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ListenAndServe(ctx, "invalid address", "127.0.0.1:53", time.Second, 1, &eventRecorder{}); err != nil {
		t.Fatal(err)
	}
}
