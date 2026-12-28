package iapbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"google.golang.org/api/idtoken"
)

const (
	// iapIssuer is the iss claim IAP sets in its assertions.
	iapIssuer = "https://cloud.google.com/iap"
	// clockSkew is the allowance IAP documents for iat and exp.
	clockSkew = 30 * time.Second
	// maxLifetime is the documented maximum of exp - iat: 10 minutes plus 2 x skew.
	maxLifetime = 10*time.Minute + 2*clockSkew
)

// verifier accepts assertions whose aud equals one fixed audience.
type verifier struct {
	audience  string
	validator *idtoken.Validator
}

// verify returns the principal named by assertion. On failure it returns the
// zero Principal and a reason code; the reason is empty on success.
//
// idtoken checks the ES256 signature against the IAP key set, the kid, aud (exact
// match) and exp (no skew). The ES256 check runs first, because idtoken also
// accepts RS256 against service-account keys, which are not IAP keys. verify
// checks the remaining claims idtoken does not check.
func (v *verifier) verify(ctx context.Context, assertion string) (Principal, string) {
	alg, ok := headerAlgorithm(assertion)
	if !ok {
		// The endpoint returned a body that is not a JWS: no verification input.
		return Principal{}, ReasonEndpointResponseInvalid
	}
	if alg != "ES256" {
		return Principal{}, ReasonAssertionAlgorithm
	}

	rec := &keyFetch{}
	p, err := v.validator.Validate(context.WithValue(ctx, keyFetchKey{}, rec), assertion, v.audience)
	if err != nil {
		if rec.failed {
			return Principal{}, ReasonKeySetUnavailable
		}
		return Principal{}, ReasonAssertionInvalid
	}
	if p.Issuer != iapIssuer {
		return Principal{}, ReasonIssuerMismatch
	}
	if p.IssuedAt == 0 || time.Unix(p.IssuedAt, 0).After(time.Now().Add(clockSkew)) {
		return Principal{}, ReasonIssuedAtInvalid
	}
	if time.Unix(p.Expires, 0).Sub(time.Unix(p.IssuedAt, 0)) > maxLifetime {
		return Principal{}, ReasonLifetimeExceeded
	}
	if p.Subject == "" {
		return Principal{}, ReasonSubjectMissing
	}
	// The IAP documentation says to use the email claim. This package requires it
	// (a project decision; the documentation does not list it as required).
	email, _ := p.Claims["email"].(string)
	if email == "" {
		return Principal{}, ReasonEmailMissing
	}
	return Principal{Subject: p.Subject, Email: email}, ""
}

// headerAlgorithm reads the alg of the unverified JWS header. The signature is
// not checked here. ok is false when the header cannot be read.
func headerAlgorithm(assertion string) (alg string, ok bool) {
	segment, _, found := strings.Cut(assertion, ".")
	if !found {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return "", false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return "", false
	}
	return header.Alg, true
}
