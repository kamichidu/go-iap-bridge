package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kamichidu/go-iap-bridge"
)

const testResource = "https://mcp.example.com/mcp"

// unreachableBridge builds a Bridge whose endpoint refuses connections, so any
// request that reaches the network fails with an external failure.
func unreachableBridge(t *testing.T) *iapbridge.Bridge {
	t.Helper()
	bridge, err := iapbridge.New(context.Background(), iapbridge.Config{
		Endpoint: "https://127.0.0.1:1/",
		Audience: "/projects/1/locations/r/services/s",
	})
	if err != nil {
		t.Fatal(err)
	}
	return bridge
}

func serve(t *testing.T, bridge *iapbridge.Bridge, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := newHandler(bridge, testResource)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestMetadataIsPublic(t *testing.T) {
	rec := serve(t, unreachableBridge(t), httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", rec.Code)
	}
}

func TestMissingBearerIsChallenged(t *testing.T) {
	rec := serve(t, unreachableBridge(t), httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	want := `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := rec.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestRejectedBearerIsInvalidToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer not a valid token")
	rec := serve(t, unreachableBridge(t), req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, `Bearer error="invalid_token",`) {
		t.Fatalf("WWW-Authenticate = %q, want error=invalid_token", got)
	}
}

func TestExternalFailureIsUnavailable(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer ya29.token")
	rec := serve(t, unreachableBridge(t), req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestNewHandlerRequiresEndpointPath(t *testing.T) {
	if _, err := newHandler(unreachableBridge(t), "https://mcp.example.com"); err == nil {
		t.Fatal("newHandler accepted a resource without a path")
	}
}

func TestWhoamiReturnsEstablishedPrincipal(t *testing.T) {
	ctx := context.WithValue(context.Background(), principalKey{}, iapbridge.Principal{Subject: "s", Email: "e@example.com"})
	_, out, err := whoami(ctx, nil, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Subject != "s" || out.Email != "e@example.com" {
		t.Fatalf("output = %+v", out)
	}
	if _, _, err := whoami(context.Background(), nil, struct{}{}); err == nil {
		t.Fatal("whoami without a principal must fail")
	}
}
