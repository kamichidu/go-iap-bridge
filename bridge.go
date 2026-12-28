// Package iapbridge establishes a Principal from a bearer token by asking a
// fixed, IAP-protected verification endpoint for the IAP signed assertion of
// that request and verifying the assertion.
//
// It does not depend on an MCP SDK or an HTTP router; it uses net/http only as a
// client. Mapping failures to HTTP statuses and logging them is the caller's
// responsibility.
//
// Deployment precondition: Config.Endpoint must be placed behind IAP, with its
// ingress restricted to IAP, and must return the x-goog-iap-jwt-assertion header
// of the request (see package assertion). Config.Audience must be the IAP
// resource of that endpoint. The package cannot check this placement. If the
// placement does not hold, the system guarantee does not hold either: a returned
// principal may not reflect IAP's evaluation of the presented bearer. The package
// does not prevent such a principal from being returned.
package iapbridge

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"

	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

// Config names the verification endpoint and its IAP resource.
type Config struct {
	// Endpoint is the fixed https URL of the IAP-protected verification
	// endpoint. The bearer token is sent only to this URL.
	Endpoint string
	// Audience is the IAP resource the assertion must name in its aud claim,
	// for example /projects/PROJECT_NUMBER/locations/REGION/services/SERVICE.
	Audience string
}

// Principal is the identity established by a verified assertion.
type Principal struct {
	Subject string
	Email   string
}

// Kinds of failure. Every error Authenticate returns wraps exactly one of them.
var (
	// ErrRejected reports that the presented bearer was refused: it is not in
	// the bearer syntax, or the endpoint answered 401 or 403. It does not say
	// why the bearer was refused.
	ErrRejected = errors.New("iapbridge: authentication rejected")
	// ErrUnavailable reports that no trustworthy authentication result was
	// obtained: the endpoint or the IAP key set could not be reached, returned
	// an unusable response, or returned an assertion that failed verification.
	// A failed assertion is not evidence that the bearer was refused.
	ErrUnavailable = errors.New("iapbridge: authentication unavailable")
)

// Fixed reason codes carried by Error.Reason. They never contain credentials,
// response bodies, or error strings from the network or the verifier.
const (
	ReasonBearerMalformed          = "bearer_malformed"
	ReasonEndpointUnauthorized     = "endpoint_unauthorized"
	ReasonAssertionAlgorithm       = "assertion_algorithm_unsupported"
	ReasonAssertionInvalid         = "assertion_invalid"
	ReasonIssuerMismatch           = "issuer_mismatch"
	ReasonIssuedAtInvalid          = "issued_at_invalid"
	ReasonLifetimeExceeded         = "lifetime_exceeded"
	ReasonSubjectMissing           = "subject_missing"
	ReasonEmailMissing             = "email_missing"
	ReasonEndpointRequestFailed    = "endpoint_request_failed"
	ReasonEndpointStatusUnexpected = "endpoint_status_unexpected"
	ReasonEndpointResponseInvalid  = "endpoint_response_invalid"
	ReasonKeySetUnavailable        = "key_set_unavailable"
)

// Error reports why Authenticate did not establish a principal.
type Error struct {
	// Kind is ErrRejected or ErrUnavailable.
	Kind error
	// Reason is one of the Reason constants.
	Reason string
	// EndpointStatus is the HTTP status of the verification endpoint response,
	// or 0 if no response was received. The application may use it to choose
	// the status it returns. It does not establish the cause of a refusal.
	EndpointStatus int
}

func (e *Error) Error() string { return e.Kind.Error() + " (" + e.Reason + ")" }

// Unwrap returns Kind, so errors.Is(err, ErrRejected) and errors.Is(err, ErrUnavailable) work.
func (e *Error) Unwrap() error { return e.Kind }

// rejectedReasons lists the only reasons that report a refused bearer. Every
// other reason means no trustworthy result was obtained.
var rejectedReasons = map[string]bool{
	ReasonBearerMalformed:      true,
	ReasonEndpointUnauthorized: true,
}

func newError(reason string, endpointStatus int) *Error {
	kind := ErrUnavailable
	if rejectedReasons[reason] {
		kind = ErrRejected
	}
	return &Error{Kind: kind, Reason: reason, EndpointStatus: endpointStatus}
}

// Bridge establishes principals. It is safe for concurrent use.
type Bridge struct {
	endpoint string
	client   *http.Client
	verifier *verifier
}

// New returns a Bridge for config. It validates config and prepares the IAP key
// verifier; it does not contact the endpoint.
func New(ctx context.Context, config Config) (*Bridge, error) {
	keys := &http.Client{Transport: keyFetchTransport{base: http.DefaultTransport}}
	return newBridge(ctx, config, newEndpointClient(nil), keys)
}

// newBridge takes the clients explicitly so that tests can point them at fakes.
// New passes the production clients.
func newBridge(ctx context.Context, config Config, endpointClient, keyClient *http.Client) (*Bridge, error) {
	endpoint, err := parseEndpoint(config.Endpoint)
	if err != nil {
		return nil, err
	}
	if config.Audience == "" {
		return nil, errors.New("iapbridge: audience is required")
	}
	validator, err := idtoken.NewValidator(ctx, option.WithHTTPClient(keyClient))
	if err != nil {
		return nil, errors.New("iapbridge: create IAP key verifier")
	}
	return &Bridge{
		endpoint: endpoint,
		client:   endpointClient,
		verifier: &verifier{audience: config.Audience, validator: validator},
	}, nil
}

// bearerPattern is the b64token syntax of RFC 6750 §2.1. A bearer outside it
// cannot be sent in an Authorization header, so no request is made for it.
var bearerPattern = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

// Authenticate presents bearer to the verification endpoint, verifies the
// assertion the endpoint returns, and returns the principal it names.
//
// On failure it returns the zero Principal and an *Error that wraps ErrRejected
// or ErrUnavailable. A cancelled ctx is reported as ErrUnavailable, because no
// verification result was obtained. The call is bounded only by ctx; the caller
// sets the deadline.
func (b *Bridge) Authenticate(ctx context.Context, bearer string) (Principal, error) {
	if !bearerPattern.MatchString(bearer) {
		return Principal{}, newError(ReasonBearerMalformed, 0)
	}
	assertion, status, ferr := fetchAssertion(ctx, b.client, b.endpoint, bearer)
	if ferr != nil {
		return Principal{}, ferr
	}
	p, reason := b.verifier.verify(ctx, assertion)
	if reason != "" {
		return Principal{}, newError(reason, status)
	}
	return p, nil
}

// parseEndpoint admits only an https URL with a host and without userinfo or
// fragment. The bearer must not be sent to a URL whose origin is ambiguous.
func parseEndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("iapbridge: endpoint must be an https URL without userinfo or fragment")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("iapbridge: endpoint must be an https URL without userinfo or fragment")
	}
	return u.String(), nil
}
