package yunque

import (
	"slices"
	"strings"
	"time"
)

// Scopes a client and its tokens may carry.
const (
	ScopeS2S        = "psn:s2s"
	ScopeBackOffice = "psn:backoffice"
)

// Token is an S2S access token returned by the OAuth token endpoint. Tokens are
// opaque and cannot be refreshed; request a new one when it expires.
type Token struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`

	obtainedAt time.Time
}

// Expiry returns the moment the token expires, or the zero time if the token
// was not obtained through this package.
func (t *Token) Expiry() time.Time {
	if t.obtainedAt.IsZero() {
		return time.Time{}
	}
	return t.obtainedAt.Add(time.Duration(t.ExpiresIn) * time.Second)
}

// Expired reports whether the token is at or past its expiry. The leeway is
// subtracted from the expiry so a token about to expire counts as expired.
func (t *Token) Expired(leeway time.Duration) bool {
	exp := t.Expiry()
	if exp.IsZero() {
		return false
	}
	return !time.Now().Before(exp.Add(-leeway))
}

// Scopes splits Scope into its individual scope strings.
func (t *Token) Scopes() []string { return strings.Fields(t.Scope) }

// HasScope reports whether the token carries the given scope.
func (t *Token) HasScope(scope string) bool { return slices.Contains(t.Scopes(), scope) }

// TokenIntrospection is the metadata of an issued access token. For a
// client_credentials token the user fields are empty.
type TokenIntrospection struct {
	Scopes       string `json:"scopes"`
	Expiration   string `json:"expiration"`
	UserID       string `json:"user_id"`
	ClientID     string `json:"client_id"`
	DUID         string `json:"duid"`
	DeviceType   string `json:"device_type"`
	IsSubAccount bool   `json:"is_sub_account"`
	OnlineID     string `json:"online_id"`
	CountryCode  string `json:"country_code"`
	LanguageCode string `json:"language_code"`
	UserUUID     string `json:"user_uuid"`
	DcimID       string `json:"dcim_id"`
}

// ExpiresAt parses Expiration into a time.Time.
func (i *TokenIntrospection) ExpiresAt() (time.Time, error) {
	return time.Parse("2006-01-02T15:04:05.000Z", i.Expiration)
}

// ServiceConfig is the extension module registered for a title. Both fields are
// empty when the title has none.
type ServiceConfig struct {
	URL    string `json:"url"`
	Sha512 string `json:"sha512"`
}

// ClientInfo describes the client an access token was issued to.
type ClientInfo struct {
	ClientID             string        `json:"clientId"`
	ClientName           string        `json:"clientName"`
	Description          string        `json:"description,omitempty"`
	TitleIDs             []string      `json:"titleIds"`
	Status               string        `json:"status"`
	Scopes               []string      `json:"scopes"`
	AccessTokenTTL       int           `json:"accessTokenTTL"`
	ServiceConfiguration ServiceConfig `json:"serviceConfiguration"`
	CreatedAt            time.Time     `json:"createdAt"`
}

// ParentalControl holds the parental-control flags of an account.
type ParentalControl struct {
	RestrictChat         bool `json:"RestrictChat"`
	RestrictUGM          bool `json:"RestrictUGM"`
	RestrictStoreContent bool `json:"RestrictStoreContent"`
}

// UserAccount is the account information of a user. On the users/me/info
// endpoint Region is lowercase and ProfileAvatar/AboutMe are empty; inside a
// UserProfile.Base, Region is uppercase and those two fields are filled in.
type UserAccount struct {
	AccountID       string          `json:"accountId"`
	Region          string          `json:"region"`
	Language        string          `json:"language"`
	OnlineID        string          `json:"onlineId"`
	Age             int             `json:"age"`
	DateOfBirth     string          `json:"dateOfBirth"`
	CommunityDomain string          `json:"communityDomain"`
	Subaccount      bool            `json:"subaccount"`
	ParentalControl ParentalControl `json:"parentalControl"`
	ProfileAvatar   string          `json:"profileAvatar"`
	AboutMe         string          `json:"aboutMe"`
}

// Linked-account providers.
const (
	ProviderDiscord = "discord"
	ProviderConsole = "console"
)

// LinkedAccount is an account the user has linked on another provider.
type LinkedAccount struct {
	Provider string    `json:"provider"`
	ID       string    `json:"id"`
	Username string    `json:"username,omitempty"`
	LinkedAt time.Time `json:"linkedAt"`
}

// UserProfile is a user's account fields plus their linked accounts.
// LinkedAccounts is nil when nothing is linked.
type UserProfile struct {
	Base           UserAccount     `json:"base"`
	LinkedAccounts []LinkedAccount `json:"linkedAccounts"`
}

// Linked returns the linked account for the given provider, or nil.
func (p *UserProfile) Linked(provider string) *LinkedAccount {
	for i := range p.LinkedAccounts {
		if p.LinkedAccounts[i].Provider == provider {
			return &p.LinkedAccounts[i]
		}
	}
	return nil
}

// JWK is a single public key in a JWKS.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS is the set of public keys that sign ID tokens.
type JWKS struct {
	Keys []JWK `json:"keys"`
}
