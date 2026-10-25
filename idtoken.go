package yunque

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrInvalidIDToken is returned when an ID token fails any verification check.
var ErrInvalidIDToken = errors.New("yunque: invalid id token")

// IDTokenClaims is the payload of a verified ID token.
type IDTokenClaims struct {
	Issuer          string   `json:"iss"`
	Audience        audience `json:"aud"`
	Subject         string   `json:"sub"`
	AccountID       string   `json:"account_id"`
	OnlineID        string   `json:"online_id"`
	CountryCode     string   `json:"country_code"`
	LanguageCode    string   `json:"language_code"`
	Age             int      `json:"age"`
	IsSubAccount    bool     `json:"is_sub_account"`
	CommunityDomain string   `json:"community_domain,omitempty"`
	IssuedAt        int64    `json:"iat"`
	NotBefore       int64    `json:"nbf"`
	Expiry          int64    `json:"exp"`
}

// IDTokenVerifier verifies ID tokens offline against OrbisNet's public keys. It
// fetches the key set lazily, caches it, and refetches when a token presents an
// unknown key ID. It is safe for concurrent use.
type IDTokenVerifier struct {
	client   *Client
	audience string
	leeway   time.Duration

	mu   sync.RWMutex
	keys map[string]*rsa.PublicKey
}

// IDTokenVerifier returns a verifier that checks tokens were issued for this
// client (aud contains the Client ID) using keys from this client's base URL. A
// one-minute clock-skew leeway is applied to exp and nbf.
func (c *Client) IDTokenVerifier() *IDTokenVerifier {
	return &IDTokenVerifier{client: c, audience: c.clientID, leeway: time.Minute}
}

// SetLeeway sets the clock-skew leeway applied to the exp and nbf checks.
func (v *IDTokenVerifier) SetLeeway(d time.Duration) { v.leeway = d }

// Verify checks an ID token and returns its claims. It validates the RS256
// signature, that iss is "orbisnet", that aud contains the client's ID, and
// that the token is within its nbf/exp window. It returns an error wrapping
// ErrInvalidIDToken if any check fails.
func (v *IDTokenVerifier) Verify(ctx context.Context, idToken string) (*IDTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrInvalidIDToken)
	}

	headerJSON, err := b64Decode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidIDToken, err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidIDToken, err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("%w: unexpected alg %q", ErrInvalidIDToken, header.Alg)
	}

	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}

	signed := []byte(parts[0] + "." + parts[1])
	sig, err := b64Decode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrInvalidIDToken, err)
	}
	sum := sha256.Sum256(signed)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, fmt.Errorf("%w: bad signature", ErrInvalidIDToken)
	}

	payloadJSON, err := b64Decode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalidIDToken, err)
	}
	var claims IDTokenClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalidIDToken, err)
	}

	if claims.Issuer != "orbisnet" {
		return nil, fmt.Errorf("%w: unexpected issuer %q", ErrInvalidIDToken, claims.Issuer)
	}
	if !slices.Contains(claims.Audience, v.audience) {
		return nil, fmt.Errorf("%w: audience does not contain %q", ErrInvalidIDToken, v.audience)
	}
	now := time.Now()
	if claims.Expiry != 0 && !now.Before(time.Unix(claims.Expiry, 0).Add(v.leeway)) {
		return nil, fmt.Errorf("%w: expired", ErrInvalidIDToken)
	}
	if claims.NotBefore != 0 && now.Before(time.Unix(claims.NotBefore, 0).Add(-v.leeway)) {
		return nil, fmt.Errorf("%w: not yet valid", ErrInvalidIDToken)
	}

	return &claims, nil
}

func (v *IDTokenVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	key := v.keys[kid]
	v.mu.RUnlock()
	if key != nil {
		return key, nil
	}

	if err := v.refresh(ctx); err != nil {
		return nil, err
	}

	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()
	if key == nil {
		return nil, fmt.Errorf("%w: unknown key id %q", ErrInvalidIDToken, kid)
	}
	return key, nil
}

func (v *IDTokenVerifier) refresh(ctx context.Context) error {
	jwks, err := v.client.JWKS(ctx)
	if err != nil {
		return err
	}
	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return nil
}

func (k JWK) publicKey() (*rsa.PublicKey, error) {
	nBytes, err := b64Decode(k.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := b64Decode(k.E)
	if err != nil {
		return nil, err
	}
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() || e.Int64() <= 0 {
		return nil, errors.New("invalid exponent")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(e.Int64()),
	}, nil
}

func b64Decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// audience decodes a JWT "aud" claim, which may be a single string or an array
// of strings.
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = audience{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}
