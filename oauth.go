package yunque

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	pathToken  = "/external/2.0/oauth/token"
	pathJWKS   = "/external/2.0/oauth/jwks"
	grantCC    = "client_credentials"
	grantAuthC = "authorization_code"
)

// ClientCredentialsToken obtains an S2S access token using only the client's
// own credentials, with no bound user. Pass the scopes you need, or none to
// receive all scopes granted to the client. Use it for endpoints that do not
// act for a user, such as the backoffice lookups.
func (c *Client) ClientCredentialsToken(ctx context.Context, scopes ...string) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", grantCC)
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	return c.postToken(ctx, form)
}

// ExchangeAuthorizationCode exchanges an authorization code (from
// sceNpAuthGetAuthorizationCode on the console) for an S2S access token bound to
// the user who generated it. Codes are single-use and expire after 10 minutes.
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, code string) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", grantAuthC)
	form.Set("code", code)
	return c.postToken(ctx, form)
}

func (c *Client) postToken(ctx context.Context, form url.Values) (*Token, error) {
	h := c.basicHeader()
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok Token
	if err := c.do(ctx, http.MethodPost, pathToken, h, strings.NewReader(form.Encode()), &tok); err != nil {
		return nil, err
	}
	tok.obtainedAt = time.Now()
	return &tok, nil
}

// IntrospectToken returns metadata about an access token issued to this client:
// its scopes, expiry and the user it is bound to, if any.
func (c *Client) IntrospectToken(ctx context.Context, token string) (*TokenIntrospection, error) {
	var out TokenIntrospection
	path := pathToken + "/" + url.PathEscape(token)
	if err := c.do(ctx, http.MethodGet, path, c.basicHeader(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// JWKS returns the public keys that sign ID tokens. No authentication is
// needed. To verify ID tokens, prefer IDTokenVerifier, which caches the keys.
func (c *Client) JWKS(ctx context.Context) (*JWKS, error) {
	var out JWKS
	if err := c.do(ctx, http.MethodGet, pathJWKS, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TitleConfig returns the extension module registered for a title (CUSA). No
// authentication is needed. Both fields of the result are empty when the title
// has no module.
func (c *Client) TitleConfig(ctx context.Context, cusa string) (*ServiceConfig, error) {
	var out ServiceConfig
	path := "/external/" + url.PathEscape(cusa) + "/config"
	if err := c.do(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
