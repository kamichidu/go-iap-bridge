package iapbridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAudience = "/projects/123/locations/us-central1/services/verify"
	testBearer   = "ya29.test-bearer_token-1"
	testSubject  = "subject-1"
	testEmail    = "alice@example.com"
	iapKeysURL   = "https://www.gstatic.com/iap/verify/public_key-jwk"
)

// fakeIAP signs assertions the way IAP does (ES256, kid, raw r||s) and publishes
// the matching public key as the IAP key set.
type fakeIAP struct {
	key *ecdsa.PrivateKey
	kid string
}

func newFakeIAP(t *testing.T) *fakeIAP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeIAP{key: key, kid: "test-kid"}
}

func (f *fakeIAP) jwks() []byte {
	x := f.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := f.key.PublicKey.Y.FillBytes(make([]byte, 32))
	body, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": f.kid,
		"x": base64.RawURLEncoding.EncodeToString(x),
		"y": base64.RawURLEncoding.EncodeToString(y),
	}}})
	return body
}

// assertion returns an ES256 assertion with the valid claims for testAudience,
// adjusted by mutate.
func (f *fakeIAP) assertion(t *testing.T, mutate func(claims map[string]any)) string {
	t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss":   iapIssuer,
		"aud":   testAudience,
		"sub":   testSubject,
		"email": testEmail,
		"iat":   now,
		"exp":   now + 300,
	}
	if mutate != nil {
		mutate(claims)
	}
	return f.signWith(t, map[string]any{"alg": "ES256", "kid": f.kid, "typ": "JWT"}, claims)
}

func (f *fakeIAP) signWith(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// keyTransport answers requests for the IAP key set.
type keyTransport struct {
	status int // 0 means 200
	body   []byte
	err    error
}

func (k *keyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != iapKeysURL {
		return nil, errors.New("unexpected request in test")
	}
	if k.err != nil {
		return nil, k.err
	}
	status := k.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(k.body)),
		Request:    req,
	}, nil
}

// endpointReply is what the fake verification endpoint answers.
type endpointReply struct {
	status   int // 0 means 200
	body     string
	location string
}

// harness is a Bridge wired to a fake verification endpoint and a fake IAP key
// set. The endpoint client trusts only the fake servers.
type harness struct {
	bridge      *Bridge
	iap         *fakeIAP
	keys        *keyTransport
	endpoint    *httptest.Server
	redirectURL string

	mu       sync.Mutex
	reply    endpointReply
	lastAuth string
	hits     atomic.Int32
	redirect atomic.Int32
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{iap: newFakeIAP(t), keys: &keyTransport{}}
	h.keys.body = h.iap.jwks()

	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.redirect.Add(1)
	}))
	t.Cleanup(target.Close)

	h.endpoint = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		h.mu.Lock()
		reply := h.reply
		h.lastAuth = r.Header.Get("Authorization")
		h.mu.Unlock()
		if reply.location != "" {
			w.Header().Set("Location", reply.location)
		}
		status := reply.status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply.body)
	}))
	t.Cleanup(h.endpoint.Close)
	h.redirectURL = target.URL

	pool := x509.NewCertPool()
	pool.AddCert(h.endpoint.Certificate())
	pool.AddCert(target.Certificate())
	endpointClient := newEndpointClient(&tls.Config{RootCAs: pool})
	keyClient := &http.Client{Transport: keyFetchTransport{base: h.keys}}

	bridge, err := newBridge(context.Background(), Config{Endpoint: h.endpoint.URL, Audience: testAudience}, endpointClient, keyClient)
	if err != nil {
		t.Fatal(err)
	}
	h.bridge = bridge
	return h
}

func (h *harness) setReply(r endpointReply) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reply = r
}

func (h *harness) receivedAuth() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastAuth
}

func TestAuthenticateEstablishesPrincipal(t *testing.T) {
	h := newHarness(t)
	h.setReply(endpointReply{body: h.iap.assertion(t, nil) + "\n"})

	p, err := h.bridge.Authenticate(context.Background(), testBearer)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if want := (Principal{Subject: testSubject, Email: testEmail}); p != want {
		t.Fatalf("principal = %+v, want %+v", p, want)
	}
	if got := h.receivedAuth(); got != "Bearer "+testBearer {
		t.Fatalf("endpoint received Authorization %q", got)
	}
	if n := h.hits.Load(); n != 1 {
		t.Fatalf("endpoint hits = %d, want 1", n)
	}

	// Nothing is cached: a second call presents the bearer again.
	if _, err := h.bridge.Authenticate(context.Background(), testBearer); err != nil {
		t.Fatalf("second Authenticate: %v", err)
	}
	if n := h.hits.Load(); n != 2 {
		t.Fatalf("endpoint hits after second call = %d, want 2", n)
	}
}

func TestAuthenticateRejectsWithoutEstablishingPrincipal(t *testing.T) {
	type tc struct {
		name         string
		bearer       string
		setup        func(t *testing.T, h *harness)
		reason       string
		status       int
		endpointHits int32
	}
	withClaims := func(mutate func(map[string]any)) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			h.setReply(endpointReply{body: h.iap.assertion(t, mutate)})
		}
	}
	cases := []tc{
		{name: "endpoint 401", bearer: testBearer, reason: ReasonEndpointUnauthorized, status: 401, endpointHits: 1,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{status: 401}) }},
		{name: "endpoint 403", bearer: testBearer, reason: ReasonEndpointUnauthorized, status: 403, endpointHits: 1,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{status: 403}) }},
		{name: "bearer with space", bearer: "a b", reason: ReasonBearerMalformed, endpointHits: 0,
			setup: func(t *testing.T, h *harness) {}},
		{name: "empty bearer", bearer: "", reason: ReasonBearerMalformed, endpointHits: 0,
			setup: func(t *testing.T, h *harness) {}},
		{name: "wrong audience", bearer: testBearer, reason: ReasonAssertionInvalid, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { c["aud"] = "/projects/other" })},
		{name: "wrong issuer", bearer: testBearer, reason: ReasonIssuerMismatch, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { c["iss"] = "https://accounts.google.com" })},
		{name: "expired", bearer: testBearer, reason: ReasonAssertionInvalid, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) {
				c["iat"] = time.Now().Add(-6 * time.Minute).Unix()
				c["exp"] = time.Now().Add(-1 * time.Minute).Unix()
			})},
		{name: "issued in the future", bearer: testBearer, reason: ReasonIssuedAtInvalid, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) {
				c["iat"] = time.Now().Add(10 * time.Minute).Unix()
				c["exp"] = time.Now().Add(15 * time.Minute).Unix()
			})},
		{name: "iat missing", bearer: testBearer, reason: ReasonIssuedAtInvalid, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { delete(c, "iat") })},
		{name: "lifetime over 11 minutes", bearer: testBearer, reason: ReasonLifetimeExceeded, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { c["exp"] = time.Now().Unix() + 12*60 })},
		{name: "subject missing", bearer: testBearer, reason: ReasonSubjectMissing, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { delete(c, "sub") })},
		{name: "email missing", bearer: testBearer, reason: ReasonEmailMissing, status: 200, endpointHits: 1,
			setup: withClaims(func(c map[string]any) { delete(c, "email") })},
		{name: "signed by another key with the same kid", bearer: testBearer, reason: ReasonAssertionInvalid, status: 200, endpointHits: 1,
			setup: func(t *testing.T, h *harness) {
				other := newFakeIAP(t)
				other.kid = h.iap.kid
				h.setReply(endpointReply{body: other.assertion(t, nil)})
			}},
		{name: "RS256 header", bearer: testBearer, reason: ReasonAssertionAlgorithm, status: 200, endpointHits: 1,
			setup: func(t *testing.T, h *harness) {
				h.setReply(endpointReply{body: h.iap.signWith(t, map[string]any{"alg": "RS256", "kid": h.iap.kid}, map[string]any{
					"iss": iapIssuer, "aud": testAudience, "sub": testSubject, "email": testEmail,
					"iat": time.Now().Unix(), "exp": time.Now().Unix() + 300,
				})})
			}},
		{name: "alg none", bearer: testBearer, reason: ReasonAssertionAlgorithm, status: 200, endpointHits: 1,
			setup: func(t *testing.T, h *harness) {
				h.setReply(endpointReply{body: h.iap.signWith(t, map[string]any{"alg": "none"}, map[string]any{"sub": testSubject})})
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			c.setup(t, h)
			p, err := h.bridge.Authenticate(context.Background(), c.bearer)
			assertFailure(t, p, err, ErrRejected, c.reason, c.status)
			if n := h.hits.Load(); n != c.endpointHits {
				t.Fatalf("endpoint hits = %d, want %d", n, c.endpointHits)
			}
			assertNoBearerOrToken(t, err, c.bearer)
		})
	}
}

func TestAuthenticateUnavailableIsNotRejection(t *testing.T) {
	type tc struct {
		name   string
		setup  func(t *testing.T, h *harness)
		reason string
		status int
	}
	cases := []tc{
		{name: "endpoint 500", reason: ReasonEndpointStatusUnexpected, status: 500,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{status: 500}) }},
		{name: "endpoint redirect is not followed", reason: ReasonEndpointStatusUnexpected, status: 302,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{status: 302, location: h.redirectURL}) }},
		{name: "endpoint 200 empty body", reason: ReasonEndpointResponseInvalid, status: 200,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{body: " \n"}) }},
		{name: "endpoint 200 body over limit", reason: ReasonEndpointResponseInvalid, status: 200,
			setup: func(t *testing.T, h *harness) {
				h.setReply(endpointReply{body: strings.Repeat("a", maxAssertionBytes+1)})
			}},
		{name: "endpoint 200 not a JWT", reason: ReasonEndpointResponseInvalid, status: 200,
			setup: func(t *testing.T, h *harness) { h.setReply(endpointReply{body: "not-a-jwt"}) }},
		{name: "endpoint unreachable", reason: ReasonEndpointRequestFailed, status: 0,
			setup: func(t *testing.T, h *harness) { h.endpoint.Close() }},
		{name: "IAP key set answers 500", reason: ReasonKeySetUnavailable, status: 200,
			setup: func(t *testing.T, h *harness) {
				h.setReply(endpointReply{body: h.iap.assertion(t, nil)})
				h.keys.status = 500
			}},
		{name: "IAP key set unreachable", reason: ReasonKeySetUnavailable, status: 200,
			setup: func(t *testing.T, h *harness) {
				h.setReply(endpointReply{body: h.iap.assertion(t, nil)})
				h.keys.err = errors.New("dial failed")
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			c.setup(t, h)
			p, err := h.bridge.Authenticate(context.Background(), testBearer)
			assertFailure(t, p, err, ErrUnavailable, c.reason, c.status)
			if n := h.redirect.Load(); n != 0 {
				t.Fatalf("redirect target received %d requests; redirects must not be followed", n)
			}
			assertNoBearerOrToken(t, err, testBearer)
		})
	}
}

func TestCancelledContextIsUnavailable(t *testing.T) {
	h := newHarness(t)
	h.setReply(endpointReply{body: h.iap.assertion(t, nil)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, err := h.bridge.Authenticate(ctx, testBearer)
	assertFailure(t, p, err, ErrUnavailable, ReasonEndpointRequestFailed, 0)
}

func TestNewValidatesConfig(t *testing.T) {
	const endpoint = "https://verify.example.com/"
	cases := map[string]Config{
		"http endpoint":  {Endpoint: "http://verify.example.com/", Audience: testAudience},
		"userinfo":       {Endpoint: "https://user:pass@verify.example.com/", Audience: testAudience},
		"fragment":       {Endpoint: "https://verify.example.com/#x", Audience: testAudience},
		"no host":        {Endpoint: "https:///path", Audience: testAudience},
		"empty endpoint": {Endpoint: "", Audience: testAudience},
		"empty audience": {Endpoint: endpoint, Audience: ""},
		"unparseable":    {Endpoint: "https://[::1", Audience: testAudience},
	}
	for name, cfg := range cases {
		if _, err := New(context.Background(), cfg); err == nil {
			t.Errorf("%s: New succeeded, want error", name)
		}
	}
	if _, err := New(context.Background(), Config{Endpoint: endpoint, Audience: testAudience}); err != nil {
		t.Fatalf("valid config: %v", err)
	}
}

func assertFailure(t *testing.T, p Principal, err error, kind error, reason string, status int) {
	t.Helper()
	if p != (Principal{}) {
		t.Fatalf("principal established on failure: %+v", p)
	}
	if err == nil {
		t.Fatal("Authenticate succeeded, want failure")
	}
	if !errors.Is(err, kind) {
		t.Fatalf("err = %v, want kind %v", err, kind)
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err %T is not *Error", err)
	}
	if e.Reason != reason || e.EndpointStatus != status {
		t.Fatalf("reason=%q status=%d, want reason=%q status=%d", e.Reason, e.EndpointStatus, reason, status)
	}
}

// assertNoBearerOrToken checks that the error text carries neither the bearer
// nor a JWT-shaped token (JWS headers start with "eyJ").
func assertNoBearerOrToken(t *testing.T, err error, bearer string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if bearer != "" && strings.Contains(msg, bearer) {
		t.Fatalf("error text contains the bearer: %q", msg)
	}
	if strings.Contains(msg, "eyJ") {
		t.Fatalf("error text contains a token-shaped value: %q", msg)
	}
}

// Go does not apply environment proxies to loopback hosts, so a behavioural test
// cannot observe them with httptest servers. The invariant is checked on the
// client configuration instead: the bearer goes directly to the endpoint and is
// never sent to a redirect target.
func TestEndpointClientNeverUsesProxyOrFollowsRedirects(t *testing.T) {
	c := newEndpointClient(nil)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("endpoint transport must be an *http.Transport without a Proxy, got %T", c.Transport)
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
	}
}
