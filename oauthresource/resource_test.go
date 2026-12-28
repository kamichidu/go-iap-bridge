package oauthresource

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestNewRejectsInvalidResource(t *testing.T) {
	for _, raw := range []string{
		"http://mcp.example.com/mcp",
		"https://user@mcp.example.com/mcp",
		"https://mcp.example.com/mcp#frag",
		"/mcp",
		"mcp.example.com/mcp",
		"",
	} {
		if _, err := New(Config{Resource: raw}); err == nil {
			t.Errorf("New(%q) succeeded, want error", raw)
		}
	}
}

func TestPathFollowsRFC9728(t *testing.T) {
	cases := map[string]string{
		"https://mcp.example.com":          "/.well-known/oauth-protected-resource",
		"https://mcp.example.com/":         "/.well-known/oauth-protected-resource",
		"https://mcp.example.com/mcp":      "/.well-known/oauth-protected-resource/mcp",
		"https://mcp.example.com/a%20b/mc": "/.well-known/oauth-protected-resource/a%20b/mc",
	}
	for resource, want := range cases {
		r, err := New(Config{Resource: resource})
		if err != nil {
			t.Fatalf("New(%q): %v", resource, err)
		}
		if got := r.Path(); got != want {
			t.Errorf("Path(%q) = %q, want %q", resource, got, want)
		}
	}
}

func TestHandlerServesMetadata(t *testing.T) {
	r, err := New(Config{
		Resource:             "https://mcp.example.com/mcp",
		AuthorizationServers: []string{"https://accounts.google.com"},
		ScopesSupported:      []string{"openid", "email"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, r.Path(), nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d content-type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"resource":              "https://mcp.example.com/mcp",
		"authorization_servers": []any{"https://accounts.google.com"},
		"scopes_supported":      []any{"openid", "email"},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Fatalf("document = %v, want %v", doc, want)
	}
}

func TestHandlerOmitsEmptyOptionalFieldsAndRejectsOtherMethods(t *testing.T) {
	r, err := New(Config{Resource: "https://mcp.example.com/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, r.Path(), nil))
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc, map[string]any{"resource": "https://mcp.example.com/mcp"}) {
		t.Fatalf("document = %v", doc)
	}

	rec = httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, r.Path(), nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST: status %d Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestChallengeNamesMetadataURL(t *testing.T) {
	r, err := New(Config{Resource: "https://mcp.example.com/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	const metadata = `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
	if got, want := r.Challenge(ChallengeErrorNone), "Bearer "+metadata; got != want {
		t.Fatalf("Challenge(ChallengeErrorNone) = %q, want %q", got, want)
	}
	if got, want := r.Challenge(ChallengeErrorInvalidToken), `Bearer error="invalid_token", `+metadata; got != want {
		t.Fatalf("Challenge(ChallengeErrorInvalidToken) = %q, want %q", got, want)
	}
	if got, want := r.Challenge(ChallengeError("secret\"\r\nInjected: yes")), "Bearer "+metadata; got != want {
		t.Fatalf("Challenge(unknown) = %q, want %q", got, want)
	}
}
