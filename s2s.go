package yunque

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	pathClientInfo = "/vl/api/v1/s2s/clients/me"
	pathUserInfo   = "/vl/api/v1/s2s/users/me/info"
	pathProfile    = "/vl/api/v1/s2s/profile"
	pathLookupID   = "/vl/api/v1/s2s/users/lookup/id/"
	pathLookupOID  = "/vl/api/v1/s2s/users/lookup/onlineId/"
)

// S2S calls the server-to-server endpoints with a bearer access token. Create
// one with Client.Bind (a token you already hold) or Client.Backoffice (a
// client_credentials token managed for you).
type S2S struct {
	c     *Client
	token func(ctx context.Context) (string, error)
}

// Bind returns an S2S handle that uses the given access token. Use a token from
// ExchangeAuthorizationCode for the user-bound endpoints (UserInfo, Profile),
// or a client_credentials token for the backoffice lookups.
func (c *Client) Bind(accessToken string) *S2S {
	return &S2S{c: c, token: func(context.Context) (string, error) { return accessToken, nil }}
}

// Backoffice returns an S2S handle backed by a client_credentials token that is
// fetched on first use and refreshed when it expires. Pass the scopes you need
// (for example ScopeBackOffice), or none for all granted scopes. The user-bound
// endpoints (UserInfo, Profile) reject such a token.
func (c *Client) Backoffice(scopes ...string) *S2S {
	src := &ccTokenSource{c: c, scopes: scopes}
	return &S2S{c: c, token: src.get}
}

func (s *S2S) do(ctx context.Context, path string, out any) error {
	tok, err := s.token(ctx)
	if err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodGet, path, bearerHeader(tok), nil, out)
}

// ClientInfo returns the client the token was issued to. Works with either
// grant type.
func (s *S2S) ClientInfo(ctx context.Context) (*ClientInfo, error) {
	var out ClientInfo
	if err := s.do(ctx, pathClientInfo, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UserInfo returns the account information of the user bound to the token. The
// token must come from the authorization_code grant.
func (s *S2S) UserInfo(ctx context.Context) (*UserAccount, error) {
	var out UserAccount
	if err := s.do(ctx, pathUserInfo, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Profile returns the full profile (account fields plus linked accounts) of the
// user bound to the token. The token must come from the authorization_code
// grant.
func (s *S2S) Profile(ctx context.Context) (*UserProfile, error) {
	var out UserProfile
	if err := s.do(ctx, pathProfile, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupByAccountID returns any account's profile by account ID. The token must
// carry the backoffice scope.
func (s *S2S) LookupByAccountID(ctx context.Context, accountID string) (*UserProfile, error) {
	var out UserProfile
	if err := s.do(ctx, pathLookupID+url.PathEscape(accountID), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupByOnlineID returns any account's profile by online ID. The match is
// exact and case-sensitive. The token must carry the backoffice scope.
func (s *S2S) LookupByOnlineID(ctx context.Context, onlineID string) (*UserProfile, error) {
	var out UserProfile
	if err := s.do(ctx, pathLookupOID+url.PathEscape(onlineID), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type ccTokenSource struct {
	c      *Client
	scopes []string

	mu  sync.Mutex
	tok *Token
}

func (s *ccTokenSource) get(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.tok != nil && !s.tok.Expired(30*time.Second) {
		return s.tok.AccessToken, nil
	}
	tok, err := s.c.ClientCredentialsToken(ctx, s.scopes...)
	if err != nil {
		return "", err
	}
	s.tok = tok
	return tok.AccessToken, nil
}
