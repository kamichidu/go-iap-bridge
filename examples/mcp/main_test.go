package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kamichidu/go-iap-bridge"
	"github.com/kamichidu/go-iap-bridge/oauthresource"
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

func TestRejectionResponse(t *testing.T) {
	res, err := oauthresource.New(oauthresource.Config{Resource: testResource})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name          string
		err           *iapbridge.Error
		code          int
		wantChallenge bool
		wantError     bool
	}{
		{name: "malformed bearer is an invalid token", err: &iapbridge.Error{Kind: iapbridge.ErrRejected, Reason: iapbridge.ReasonBearerMalformed},
			code: http.StatusUnauthorized, wantChallenge: true, wantError: true},
		{name: "endpoint 401 carries no error parameter", err: &iapbridge.Error{Kind: iapbridge.ErrRejected, Reason: iapbridge.ReasonEndpointUnauthorized, EndpointStatus: http.StatusUnauthorized},
			code: http.StatusUnauthorized, wantChallenge: true, wantError: false},
		{name: "endpoint 403 has no challenge", err: &iapbridge.Error{Kind: iapbridge.ErrRejected, Reason: iapbridge.ReasonEndpointUnauthorized, EndpointStatus: http.StatusForbidden},
			code: http.StatusForbidden, wantChallenge: false, wantError: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, challenge := rejectionResponse(c.err, res)
			if code != c.code {
				t.Fatalf("status = %d, want %d", code, c.code)
			}
			if got := challenge != ""; got != c.wantChallenge {
				t.Fatalf("challenge = %q, want present=%v", challenge, c.wantChallenge)
			}
			if got := strings.Contains(challenge, "error="); got != c.wantError {
				t.Fatalf("challenge = %q, error parameter present=%v, want %v", challenge, got, c.wantError)
			}
			if c.wantChallenge && !strings.Contains(challenge, "resource_metadata=") {
				t.Fatalf("challenge = %q, want resource_metadata", challenge)
			}
		})
	}
}
