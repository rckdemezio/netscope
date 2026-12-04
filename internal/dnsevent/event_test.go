package dnsevent

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

func TestLogRecorder(t *testing.T) {
	tests := []struct {
		name    string
		outcome Outcome
		write   string
		level   string
	}{
		{"processed", Processed, "", "INFO"},
		{"malformed", Malformed, "", "WARN"},
		{"refused", Refused, "", "WARN"},
		{"forward failure", ForwardFailed, "", "WARN"},
		{"write failure", Processed, "connection closed", "ERROR"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			recorder := NewLogRecorder(slog.New(slog.NewJSONHandler(&output, nil)))
			event := Event{
				StartedAt:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				ClientIP:      "127.0.0.1",
				Protocol:      "udp",
				QuestionCount: 1,
				Domain:        "example.com.",
				QueryType:     "A",
				QueryTypeCode: 1,
				QueryClass:    1,
				RCode:         "NOERROR",
				Outcome:       tt.outcome,
				DurationMS:    12.5,
				ResponseSent:  tt.write == "",
				WriteError:    tt.write,
			}
			recorder.Record(event)

			var got map[string]any
			if err := json.Unmarshal(output.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]any{
				"level": tt.level, "component": "dnsserver",
				"outcome": string(tt.outcome), "client_ip": event.ClientIP,
				"domain": event.Domain, "duration_ms": event.DurationMS,
				"response_sent": event.ResponseSent, "query_type_code": float64(1),
			} {
				if got[key] != want {
					t.Errorf("%s: got %v, want %v", key, got[key], want)
				}
			}
			if tt.write != "" && got["write_error"] != tt.write {
				t.Errorf("missing write error: %v", got)
			}
		})
	}
}

func TestLogRecorderMalformedWithoutQuestion(t *testing.T) {
	var output bytes.Buffer
	recorder := NewLogRecorder(slog.New(slog.NewJSONHandler(&output, nil)))
	recorder.Record(Event{Outcome: Malformed, QuestionCount: 0, RCode: "FORMERR"})

	var got map[string]any
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"domain", "query_type", "upstream", "upstream_protocol"} {
		if _, exists := got[key]; exists {
			t.Errorf("unexpected field %q", key)
		}
	}
}

func TestLogRecorderRespectsLevel(t *testing.T) {
	var output bytes.Buffer
	recorder := NewLogRecorder(slog.New(slog.NewJSONHandler(&output,
		&slog.HandlerOptions{Level: slog.LevelWarn})))
	recorder.Record(Event{Outcome: Processed})
	if output.Len() != 0 {
		t.Fatal("INFO event should be filtered")
	}
	recorder.Record(Event{Outcome: Refused})
	if output.Len() == 0 {
		t.Fatal("WARN event should be recorded")
	}
}
