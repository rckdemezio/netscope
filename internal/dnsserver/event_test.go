package dnsserver

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rckdemezio/netscope/internal/dnsevent"
)

type eventRecorder struct {
	events []dnsevent.Event
}

func (r *eventRecorder) Record(event dnsevent.Event) {
	r.events = append(r.events, event)
}

// Only the methods used by handleQuery are implemented. No network is needed.
type eventWriter struct {
	dns.ResponseWriter
	response *dns.Msg
	err      error
}

func (w *eventWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000}
}

func (w *eventWriter) WriteMsg(response *dns.Msg) error {
	w.response = response.Copy()
	return w.err
}

func TestRejectedQueryEvents(t *testing.T) {
	for _, tt := range []struct {
		name     string
		query    *dns.Msg
		outcome  dnsevent.Outcome
		rcode    int
		writeErr error
	}{
		{"malformed", new(dns.Msg), dnsevent.Malformed, dns.RcodeFormatError, nil},
		{"refused", new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR), dnsevent.Refused, dns.RcodeRefused, nil},
		{"write failure", new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR), dnsevent.Refused, dns.RcodeRefused, errors.New("write failed")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &eventRecorder{}
			writer := &eventWriter{err: tt.writeErr}
			handleQuery(writer, tt.query, "127.0.0.1:53", time.Second, recorder, make(chan struct{}, 1))

			if len(recorder.events) != 1 {
				t.Fatalf("got %d events, want 1", len(recorder.events))
			}
			event := recorder.events[0]
			if event.Outcome != tt.outcome || event.RCodeCode != tt.rcode ||
				event.ResponseSent != (tt.writeErr == nil) || event.Upstream != "" {
				t.Fatalf("unexpected event: %+v", event)
			}
			if writer.response == nil || writer.response.Rcode != tt.rcode {
				t.Fatalf("unexpected response: %v", writer.response)
			}
			if event.ClientIP != "127.0.0.1" || event.Protocol != "udp" ||
				event.StartedAt.IsZero() || event.DurationMS < 0 {
				t.Fatalf("unexpected event metadata: %+v", event)
			}
			if tt.writeErr != nil && event.WriteError != tt.writeErr.Error() {
				t.Fatalf("missing write error: %+v", event)
			}
		})
	}
}
