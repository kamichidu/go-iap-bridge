// Package oauthresource describes an OAuth protected resource to clients: the
// RFC 9728 Protected Resource Metadata document and the RFC 6750 Bearer
// challenge that points a client to it.
//
// It does not issue or validate tokens. It also does not check that the token a
// client presents was issued for this resource (RFC 8707); that is not verified
// by this package.
package oauthresource

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// wellKnownPrefix is the RFC 9728 §3.1 well-known path prefix.
const wellKnownPrefix = "/.well-known/oauth-protected-resource"

// Config describes the protected resource.
type Config struct {
	// Resource is the resource identifier: an absolute https URI without a
	// fragment or userinfo (RFC 9728 §2, RFC 8707 §2). Its path is the path of
	// the protected endpoint.
	Resource string
	// AuthorizationServers are the issuer identifiers of the authorization
	// servers that issue tokens for this resource. Optional.
	AuthorizationServers []string
	// ScopesSupported are the scope values the resource advertises. Optional.
	// The package has no default: the caller decides what the resource supports.
	ScopesSupported []string
}

// Resource serves the metadata document and produces challenges for one resource.
type Resource struct {
	metadataPath string
	metadataURL  string
	document     []byte
}

// New validates config and prepares the metadata document and challenge.
func New(config Config) (*Resource, error) {
	u, err := parseResource(config.Resource)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers,omitempty"`
		ScopesSupported      []string `json:"scopes_supported,omitempty"`
	}{
		Resource:             config.Resource,
		AuthorizationServers: config.AuthorizationServers,
		ScopesSupported:      config.ScopesSupported,
	})
	if err != nil {
		return nil, err
	}
	// RFC 9728 §3.1: the terminating slash after the host is removed, so a
	// resource at the root gets the bare well-known path.
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	metadataPath := wellKnownPrefix + path
	return &Resource{
		metadataPath: metadataPath,
		metadataURL:  u.Scheme + "://" + u.Host + metadataPath,
		document:     body,
	}, nil
}

// Path returns the path at which Handler must be mounted (RFC 9728 §3.1).
func (r *Resource) Path() string { return r.metadataPath }

// Handler serves the metadata document. It answers GET and rejects other methods with 405.
func (r *Resource) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(r.document)
	})
}

// ChallengeError identifies the optional RFC 6750 challenge error parameter.
type ChallengeError string

const (
	// ChallengeErrorNone omits the error parameter.
	ChallengeErrorNone ChallengeError = ""
	// ChallengeErrorInvalidToken identifies a token known to be invalid.
	ChallengeErrorInvalidToken ChallengeError = "invalid_token"
)

// Challenge returns the WWW-Authenticate value (RFC 6750 §3) that points the
// client to the metadata document. It is not limited to 401 responses; the
// caller decides which responses carry it. Only ChallengeErrorInvalidToken is
// emitted as an error parameter. Unknown values fail closed to no error
// parameter and are never copied into the header.
func (r *Resource) Challenge(code ChallengeError) string {
	if code == ChallengeErrorInvalidToken {
		return `Bearer error="invalid_token", resource_metadata="` + r.metadataURL + `"`
	}
	return `Bearer resource_metadata="` + r.metadataURL + `"`
}

// parseResource admits an absolute https URI with a host, without userinfo or fragment.
func parseResource(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("oauthresource: resource must be an absolute https URI")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("oauthresource: resource must be an absolute https URI without userinfo or fragment")
	}
	return u, nil
}
