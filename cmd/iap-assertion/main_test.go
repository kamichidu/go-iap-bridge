package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kamichidu/go-iap-bridge/assertion"
)

func TestAccessLogWrapsAssertionHandler(t *testing.T) {
	const (
		assertionValue = "assertion-secret-value"
		pathSecret     = "path-credential-observed"
		querySecret    = "query-secret-value"
		bodySecret     = "body-secret-value"
		headerSecret   = "header-secret-value"
		bearerSecret   = "bearer-secret-value"
	)
	cases := []struct {
		name        string
		method      string
		path        string
		assertion   string
		wantStatus  int
		wantBody    string
		wantContent string
		wantCache   string
		wantAllow   string
	}{
		{
			name: "assertion returned", method: http.MethodGet,
			path: "/private/" + pathSecret, assertion: assertionValue,
			wantStatus: http.StatusOK, wantBody: assertionValue,
			wantContent: "text/plain; charset=utf-8", wantCache: "no-store",
		},
		{
			name: "assertion absent", method: http.MethodGet,
			path:       "/rejected/" + pathSecret,
			wantStatus: http.StatusUnauthorized, wantBody: "unauthorized\n", wantContent: "text/plain; charset=utf-8",
		},
		{
			name: "method rejected", method: "pOsT",
			path:       "/method/" + pathSecret,
			wantStatus: http.StatusMethodNotAllowed, wantBody: "method not allowed\n", wantContent: "text/plain; charset=utf-8", wantAllow: http.MethodGet,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			pathAndQuery := tc.path + "?private=" + querySecret
			req := httptest.NewRequest(tc.method, pathAndQuery, strings.NewReader(bodySecret))
			req.Header.Set("Authorization", "Bearer "+bearerSecret)
			req.Header.Set("X-Secret", headerSecret)
			req.Header.Set("X-Request-ID", "untrusted-external-request-id")
			if tc.assertion != "" {
				req.Header.Set(assertion.HeaderName, tc.assertion)
			}
			rec := httptest.NewRecorder()

			accessLog(logger, assertion.Handler()).ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus || rec.Body.String() != tc.wantBody {
				t.Fatalf("response = (%d, %q), want (%d, %q)", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantBody)
			}
			if got := rec.Header().Get("Content-Type"); got != tc.wantContent {
				t.Errorf("Content-Type = %q, want %q", got, tc.wantContent)
			}
			if got := rec.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tc.wantCache)
			}
			if got := rec.Header().Get("Allow"); got != tc.wantAllow {
				t.Errorf("Allow = %q, want %q", got, tc.wantAllow)
			}

			line := strings.TrimSpace(logs.String())
			var fields map[string]any
			if err := json.Unmarshal([]byte(line), &fields); err != nil {
				t.Fatalf("invalid JSON log %q: %v", line, err)
			}
			if fields["method"] != tc.method || fields["path"] != tc.path || fields["status"] != float64(tc.wantStatus) {
				t.Fatalf("access log values = %#v, want method %q path %q status %d", fields, tc.method, tc.path, tc.wantStatus)
			}
			requestID, ok := fields["request_id"].(string)
			if !ok || requestID == "" || requestID == "untrusted-external-request-id" {
				t.Fatalf("request_id = %#v", fields["request_id"])
			}
			if _, ok := fields["duration"].(string); !ok {
				t.Fatalf("duration missing: %#v", fields)
			}
			for _, forbidden := range []string{querySecret, bodySecret, headerSecret, bearerSecret, assertionValue, "Authorization", assertion.HeaderName, "X-Secret", "untrusted-external-request-id"} {
				if strings.Contains(line, forbidden) {
					t.Errorf("log contains excluded request data %q: %s", forbidden, line)
				}
			}
		})
	}
}
