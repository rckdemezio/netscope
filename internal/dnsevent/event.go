// Package dnsevent defines the events produced by the DNS engine.
package dnsevent

import (
	"context"
	"log/slog"
	"time"
)

type Outcome string

const (
	Processed     Outcome = "processed"
	Malformed     Outcome = "malformed"
	Refused       Outcome = "refused"
	ForwardFailed Outcome = "forward_failed"
	Overloaded    Outcome = "overloaded"
)

// Event describes one handled DNS request and its attempted response.
// ResponseSent means the local write succeeded, not that the client received it.
type Event struct {
	StartedAt        time.Time `json:"started_at"`
	ClientIP         string    `json:"client_ip"`
	Protocol         string    `json:"protocol"`
	QuestionCount    int       `json:"question_count"`
	Opcode           int       `json:"opcode"`
	Domain           string    `json:"domain,omitempty"`
	QueryType        string    `json:"query_type,omitempty"`
	QueryTypeCode    uint16    `json:"query_type_code"`
	QueryClass       uint16    `json:"query_class"`
	Upstream         string    `json:"upstream,omitempty"`
	UpstreamProtocol string    `json:"upstream_protocol,omitempty"`
	RCode            string    `json:"rcode"`
	RCodeCode        int       `json:"rcode_code"`
	Outcome          Outcome   `json:"outcome"`
	DurationMS       float64   `json:"duration_ms"`
	Truncated        bool      `json:"truncated"`
	ResponseSent     bool      `json:"response_sent"`
	ForwardError     string    `json:"forward_error,omitempty"`
	WriteError       string    `json:"write_error,omitempty"`
}

// Recorder receives completed events. Implementations must be concurrency-safe
// and should return promptly because recording runs in the DNS request handler.
type Recorder interface {
	Record(Event)
}

// LogRecorder records events using the application's structured logger.
type LogRecorder struct {
	logger *slog.Logger
}

func NewLogRecorder(logger *slog.Logger) *LogRecorder {
	return &LogRecorder{logger: logger.With("component", "dnsserver")}
}

func (r *LogRecorder) Record(event Event) {
	level := slog.LevelInfo
	message := "DNS query processed"
	switch event.Outcome {
	case Malformed:
		level, message = slog.LevelWarn, "Malformed DNS query"
	case Refused:
		level, message = slog.LevelWarn, "Unsupported DNS query"
	case ForwardFailed:
		level, message = slog.LevelWarn, "DNS forwarding failed"
	case Overloaded:
		level, message = slog.LevelWarn, "DNS concurrency limit reached"
	}
	if event.WriteError != "" {
		level, message = slog.LevelError, "Failed to write DNS response"
	}

	attrs := []slog.Attr{
		slog.Time("started_at", event.StartedAt),
		slog.String("client_ip", event.ClientIP),
		slog.String("protocol", event.Protocol),
		slog.Int("question_count", event.QuestionCount),
		slog.Int("opcode", event.Opcode),
		slog.String("outcome", string(event.Outcome)),
		slog.String("rcode", event.RCode),
		slog.Int("rcode_code", event.RCodeCode),
		slog.Float64("duration_ms", event.DurationMS),
		slog.Bool("truncated", event.Truncated),
		slog.Bool("response_sent", event.ResponseSent),
	}
	if event.QuestionCount == 1 {
		attrs = append(attrs,
			slog.String("domain", event.Domain),
			slog.String("query_type", event.QueryType),
			slog.Int("query_type_code", int(event.QueryTypeCode)),
			slog.Int("query_class", int(event.QueryClass)),
		)
	}
	if event.Upstream != "" {
		attrs = append(attrs, slog.String("upstream", event.Upstream),
			slog.String("upstream_protocol", event.UpstreamProtocol))
	}
	if event.ForwardError != "" {
		attrs = append(attrs, slog.String("forward_error", event.ForwardError))
	}
	if event.WriteError != "" {
		attrs = append(attrs, slog.String("write_error", event.WriteError))
	}
	r.logger.LogAttrs(context.Background(), level, message, attrs...)
}
