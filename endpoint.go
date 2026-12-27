package iapbridge

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
)

// maxAssertionBytes bounds the response body. An IAP assertion is far smaller.
const maxAssertionBytes = 16 << 10

// newEndpointClient returns the client that presents bearers. tlsConfig is nil
// in production; tests use it to trust a test server.
//
// Redirects are not followed, so the bearer reaches only the configured URL.
// The transport has no Proxy, so environment proxies are not used. The client
// caches nothing and sets no timeout of its own: the caller bounds each call
// with its context.
func newEndpointClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: tlsConfig},
	}
}

// fetchAssertion presents bearer to endpoint and returns the assertion in the
// response body. status is the HTTP status of the response, or 0 when none was
// received. The returned *Error never contains the bearer or the response body.
func fetchAssertion(ctx context.Context, client *http.Client, endpoint, bearer string) (string, int, *Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", 0, newError(ReasonEndpointRequestFailed, 0)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, newError(ReasonEndpointRequestFailed, 0)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		// IAP answers 401 for a missing or unacceptable credential and 403 when
		// the principal lacks access. Both refuse the bearer.
		return "", resp.StatusCode, newError(ReasonEndpointUnauthorized, resp.StatusCode)
	default:
		return "", resp.StatusCode, newError(ReasonEndpointStatusUnexpected, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAssertionBytes+1))
	if err != nil || len(body) > maxAssertionBytes {
		return "", resp.StatusCode, newError(ReasonEndpointResponseInvalid, resp.StatusCode)
	}
	assertion := strings.TrimSpace(string(body))
	if assertion == "" {
		return "", resp.StatusCode, newError(ReasonEndpointResponseInvalid, resp.StatusCode)
	}
	return assertion, resp.StatusCode, nil
}

// keyFetchKey carries a *keyFetch in the context of a verification call.
type keyFetchKey struct{}

// keyFetch records whether retrieving the IAP key set failed during one call.
type keyFetch struct {
	failed bool
}

// keyFetchTransport observes the requests idtoken makes for the IAP key set. A
// transport error or a non-200 response marks the call's keyFetch as failed.
// idtoken reports these failures as untyped errors, so this is the only way to
// tell a key-set outage from a rejected assertion.
type keyFetchTransport struct {
	base http.RoundTripper
}

func (t keyFetchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if rec, ok := req.Context().Value(keyFetchKey{}).(*keyFetch); ok && (err != nil || resp.StatusCode != http.StatusOK) {
		rec.failed = true
	}
	return resp, err
}
