package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"log/slog"
)

func TestAccessLogSafeStructuredFields(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	secret := "credential-secret-xyz"
	for _, tc := range []struct {
		name   string
		method string
		status int
	}{
		{name: "success", method: http.MethodGet, status: http.StatusOK},
		{name: "rejected", method: http.MethodGet, status: http.StatusUnauthorized},
		{name: "unsupported method", method: "SECRET-METHOD", status: http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) })
			req := httptest.NewRequest(tc.method, "/"+secret+"?q="+secret, strings.NewReader(secret))
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set("X-Secret", secret)
			req.Header.Set("X-Request-ID", "attacker-controlled-id")
			rec := httptest.NewRecorder()
			accessLog(logger, next).ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("response status = %d, want %d", rec.Code, tc.status)
			}
			line := strings.TrimSpace(logs.String())
			var fields map[string]any
			if err := json.Unmarshal([]byte(line), &fields); err != nil {
				t.Fatalf("invalid JSON log %q: %v", line, err)
			}
			if fields["status"] != float64(tc.status) || fields["path"] != "[redacted]" {
				t.Fatalf("log fields = %#v", fields)
			}
			if fields["method"] != tc.method && tc.method != "SECRET-METHOD" {
				t.Fatalf("method = %v, want %s", fields["method"], tc.method)
			}
			if tc.method == "SECRET-METHOD" && fields["method"] != "OTHER" {
				t.Fatalf("unsafe method was logged: %v", fields["method"])
			}
			id, ok := fields["request_id"].(string)
			if !ok || id == "" || id == "attacker-controlled-id" {
				t.Fatalf("request_id = %#v", fields["request_id"])
			}
			if _, ok := fields["duration"].(string); !ok {
				t.Fatalf("duration missing: %#v", fields)
			}
			for _, forbidden := range []string{secret, "attacker-controlled-id", "Authorization", "X-Secret"} {
				if strings.Contains(line, forbidden) {
					t.Fatalf("log contains forbidden input %q: %s", forbidden, line)
				}
			}
		})
	}
}

func TestSafeMethodAndRequestIDs(t *testing.T) {
	if got := safeMethod("get"); got != http.MethodGet {
		t.Fatalf("safeMethod(get) = %q", got)
	}
	if got := safeMethod("x-secret"); got != "OTHER" {
		t.Fatalf("safeMethod(unknown) = %q", got)
	}
	if a, b := newRequestID(), newRequestID(); a == "" || a == b {
		t.Fatalf("request IDs are empty or repeated: %q, %q", a, b)
	}
}
