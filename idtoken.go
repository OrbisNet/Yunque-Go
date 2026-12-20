package yunque

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidIDToken = errors.New("yunque: invalid id token")

const IDTokenPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9GsXtNv5415BHJ0dvLLb
9HEn1Y8Iyo68GObf6Qmsmo4hfGf5qUh2MCUpOq+BkHBhjSu4eo90VWEtHinJPMVY
Hd8TimNgOaL2CgvkOKNxq7jNN8YLULw9LoSlKgqvb2fe6JM6S1a3ZWSU2iRkcd1T
BRV5iiZ691yDPdY/u/dEVJooGIsiqHG4WTcwWuz1xeHHkiALEgM4PZjijgnSkO4X
B/A0hD0OtKS8fFAh1uCEBLEYPMvJI1FEUeiir/nEgqwte67H8YFS63zgpM0X6OFw
h5k2hQQQqn8Xy03YzI5pXFAo2LEmt/v2A5pgZebXgOgnqAhaVeyKV9eGAOaUoRf9
wQIDAQAB
-----END PUBLIC KEY-----`

const DevIDTokenPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5eY1Z+3/d406euRkGAh3
jsRhGHlHnd6T9G8ijhIGYC2Yp9RMmVGrMo9Z2JZbCJYwJJyeNMx7GgRbfauA6ISt
4sSU1ptbz84brbXj88C8apF+pP3q11c+oIY3uPsXBQofTV1oZ1eDgay3zEkt7oQM
wYr3C8ypA9i1+nTw1mU3tVSgIaVOCNUr8zpCSW4f2MDwAlriS1wjCvYUTT5T91iU
ZO5i2L34zjVCVvF7OKeD7jbAGLB20q4Y3IrtxdIK+FaDXXxG0DYazuoS8zkKDYPH
NKySn8R5wgq7FVdC8lEbSPf6Orf0Z8Kp81rdUChgUB+cPhvz25Ojo3BPso0IClfa
VQIDAQAB
-----END PUBLIC KEY-----`

type IDTokenClaims struct {
	AccountID       int64  `json:"acct_id"`
	AccountIDStr    string `json:"acct_id_str"`
	Age             int    `json:"age"`
	Audience        string `json:"aud"`
	CommunityDomain string `json:"comm_domain"`
	CountryCode     string `json:"ctry_code"`
	DateOfBirth     string `json:"dob"`
	EnvIssuerID     string `json:"env_iss_id"`
	Expiry          int64  `json:"exp"`
	IssuedAt        int64  `json:"iat"`
	Issuer          string `json:"iss"`
	Language        string `json:"lang"`
	OnlineID        string `json:"online_id"`
}

type IDTokenVerifier struct {
	audience string
	key      *rsa.PublicKey
	leeway   time.Duration
}

func (c *Client) IDTokenVerifier() *IDTokenVerifier {
	publicKey := IDTokenPublicKey
	if strings.TrimRight(c.baseURL, "/") == DevBaseURL {
		publicKey = DevIDTokenPublicKey
	}
	v, err := NewIDTokenVerifier(c.clientID, publicKey)
	if err != nil {
		panic(err)
	}
	return v
}

func NewIDTokenVerifier(audience, publicKeyPEM string) (*IDTokenVerifier, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, errors.New("yunque: id token public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("yunque: id token public key: %w", err)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("yunque: id token public key is not RSA")
	}
	return &IDTokenVerifier{audience: audience, key: key, leeway: time.Minute}, nil
}

func (v *IDTokenVerifier) SetLeeway(d time.Duration) { v.leeway = d }

func (v *IDTokenVerifier) Verify(idToken string) (*IDTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrInvalidIDToken)
	}

	headerJSON, err := decodeSegment(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidIDToken, err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidIDToken, err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("%w: unexpected alg %q", ErrInvalidIDToken, header.Alg)
	}

	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrInvalidIDToken, err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(v.key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, fmt.Errorf("%w: bad signature", ErrInvalidIDToken)
	}

	payloadJSON, err := decodeSegment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalidIDToken, err)
	}
	var claims IDTokenClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalidIDToken, err)
	}

	if claims.Audience != v.audience {
		return nil, fmt.Errorf("%w: aud is %q, not %q", ErrInvalidIDToken, claims.Audience, v.audience)
	}
	if claims.Expiry == 0 {
		return nil, fmt.Errorf("%w: no exp (request the openid:exp scope)", ErrInvalidIDToken)
	}
	if !time.Now().Before(time.Unix(claims.Expiry, 0).Add(v.leeway)) {
		return nil, fmt.Errorf("%w: expired", ErrInvalidIDToken)
	}

	return &claims, nil
}

func decodeSegment(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	return base64.RawStdEncoding.DecodeString(s)
}
