package assertion

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlerReturnsAssertionOnlyForGET(t *testing.T) {
	const value = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"

	req := httptest.NewRequest(http.MethodGet, "/any/path?q=1", nil)
	req.Header.Set(HeaderName, value)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); body != value {
		t.Fatalf("body = %q, want the assertion", body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestHandlerRejectsMissingHeader(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if rec.Body.Len() == 0 || rec.Header().Get("Cache-Control") != "" {
		t.Fatalf("unexpected 401 response: body %q, Cache-Control %q", rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
}

func TestHandlerRejectsOtherMethods(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodHead} {
		req := httptest.NewRequest(method, "/", nil)
		req.Header.Set(HeaderName, "value")
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: status %d Allow %q, want 405 with Allow: GET", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
}
