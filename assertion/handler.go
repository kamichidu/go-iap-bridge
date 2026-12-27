// Package assertion provides the handler of the verification endpoint. It returns
// the IAP signed assertion that IAP attached to the request, and nothing else.
//
// The handler does not verify the assertion; the caller does. The header is
// trusted only because IAP sets it, so the endpoint must be reachable only
// through IAP. Without that placement any client can set the header.
package assertion

import (
	"io"
	"net/http"
)

// HeaderName is the header in which IAP forwards its signed assertion.
const HeaderName = "x-goog-iap-jwt-assertion"

// Handler returns the verification endpoint. It answers GET with the assertion
// as the body, 401 when the header is absent, and 405 for any other method.
func Handler() http.Handler {
	return http.HandlerFunc(serve)
}

func serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	value := r.Header.Get(HeaderName)
	if value == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The assertion is short-lived; no cache may keep it.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, value)
}
