// Command mcp is a minimal Application that uses go-iap-bridge to establish a
// principal for each MCP request. It shows the mapping that belongs to the
// Application: a refused bearer becomes 401 or 403 with a challenge, and external
// failures become 503 without one. The package iapbridge does not decide these
// statuses.
//
// Environment:
//
//	MCP_RESOURCE         https URI of this MCP endpoint, for example https://mcp.example.com/mcp
//	IAP_VERIFY_ENDPOINT  https URL of the IAP-protected verification endpoint
//	IAP_VERIFY_AUDIENCE  IAP resource of that endpoint
//	LISTEN               listen address, default 127.0.0.1:8080
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/kamichidu/go-iap-bridge"
	"github.com/kamichidu/go-iap-bridge/oauthresource"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type principalKey struct{}

// newHandler mounts the protected-resource metadata and the MCP endpoint. Every
// MCP request passes through the bridge before it reaches the SDK handler.
func newHandler(bridge *iapbridge.Bridge, resource string) (http.Handler, error) {
	res, err := oauthresource.New(oauthresource.Config{
		Resource:             resource,
		AuthorizationServers: []string{"https://accounts.google.com"},
		ScopesSupported:      []string{"openid", "email"},
	})
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(resource)
	if err != nil {
		return nil, err
	}
	if u.EscapedPath() == "" {
		return nil, errors.New("MCP_RESOURCE must include the path of the MCP endpoint")
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "go-iap-bridge-example", Version: "0.1.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "whoami",
		Description: "Returns the principal established for this request.",
	}, whoami)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})

	mux := http.NewServeMux()
	mux.Handle(res.Path(), res.Handler())
	mux.Handle(u.EscapedPath(), requireBearer(bridge, res, mcpHandler))
	return mux, nil
}

// requireBearer authenticates the request or answers with the failure kind.
func requireBearer(bridge *iapbridge.Bridge, res *oauthresource.Resource, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer, ok := bearerToken(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", res.Challenge(oauthresource.ChallengeErrorNone))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		p, err := bridge.Authenticate(r.Context(), bearer)
		switch {
		case err == nil:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
		case errors.Is(err, iapbridge.ErrRejected):
			log.Printf("auth rejected: %v", err)
			code, challenge := rejectionResponse(err, res)
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			http.Error(w, http.StatusText(code), code)
		default:
			log.Printf("auth unavailable: %v", err)
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		}
	})
}

// rejectionResponse chooses the response to a refused bearer. The error
// parameter is set only for a bearer that this application's bridge found
// malformed, which is an invalid token. The endpoint's 401 and 403 get a
// challenge without an error parameter, because their status does not establish
// the cause of the refusal.
func rejectionResponse(err error, res *oauthresource.Resource) (int, string) {
	var ie *iapbridge.Error
	if errors.As(err, &ie) {
		switch {
		case ie.EndpointStatus == http.StatusForbidden:
			return http.StatusForbidden, res.Challenge(oauthresource.ChallengeErrorNone)
		case ie.Reason == iapbridge.ReasonBearerMalformed:
			return http.StatusUnauthorized, res.Challenge(oauthresource.ChallengeErrorInvalidToken)
		}
	}
	return http.StatusUnauthorized, res.Challenge(oauthresource.ChallengeErrorNone)
}

// bearerToken returns the token of an Authorization header with the Bearer scheme.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return token, true
}

type whoamiOutput struct {
	Subject string `json:"subject"`
	Email   string `json:"email"`
}

func whoami(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, whoamiOutput, error) {
	p, ok := ctx.Value(principalKey{}).(iapbridge.Principal)
	if !ok {
		// Unreachable behind requireBearer; fail closed anyway.
		return nil, whoamiOutput{}, errors.New("no principal")
	}
	return nil, whoamiOutput{Subject: p.Subject, Email: p.Email}, nil
}

func main() {
	resource := os.Getenv("MCP_RESOURCE")
	bridge, err := iapbridge.New(context.Background(), iapbridge.Config{
		Endpoint: os.Getenv("IAP_VERIFY_ENDPOINT"),
		Audience: os.Getenv("IAP_VERIFY_AUDIENCE"),
	})
	if err != nil {
		log.Fatal(err)
	}
	handler, err := newHandler(bridge, resource)
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	log.Printf("listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, handler))
}
