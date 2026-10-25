// Package yunque is a client for the OrbisNet Yunque external (server-to-server)
// API. It covers the OAuth token endpoints, the S2S endpoints, the per-title
// service configuration, and offline ID-token verification.
//
// A Client holds your Client ID and Client Secret and talks to the OAuth and
// unauthenticated endpoints. S2S endpoints take a bearer access token, which
// you obtain either from an authorization code generated on the console
// (user-bound) or from the client_credentials grant (no user). Use Client.Bind
// or Client.Backoffice to get an S2S handle that carries a token for you.
package yunque

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// BaseURL is the production Yunque base URL.
	BaseURL = "https://yunque.orbisnet.app"
	// DevBaseURL is the development-branch Yunque base URL.
	DevBaseURL = "https://yunque-dev.orbisnet.app"

	defaultTimeout = 30 * time.Second
	maxBody        = 4 << 20
)

// Client talks to the Yunque external API for a single registered client
// (Client ID + Client Secret). It is safe for concurrent use.
type Client struct {
	clientID     string
	clientSecret string
	baseURL      string
	userAgent    string
	http         *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL overrides the API base URL. Defaults to BaseURL. Pass DevBaseURL
// to target the development branch.
func WithBaseURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.baseURL = u
		}
	}
}

// WithHTTPClient sets the underlying *http.Client. Defaults to a client with a
// 30s timeout.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.http = h
		}
	}
}

// WithUserAgent sets the User-Agent header sent on every request.
func WithUserAgent(ua string) Option {
	return func(c *Client) { c.userAgent = ua }
}

// New creates a Client for the given Client ID and Client Secret.
func New(clientID, clientSecret string, opts ...Option) *Client {
	c := &Client{
		clientID:     clientID,
		clientSecret: clientSecret,
		baseURL:      BaseURL,
		http:         &http.Client{Timeout: defaultTimeout},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// ClientID returns the Client ID the Client was created with. It is also the
// audience to check ID tokens against.
func (c *Client) ClientID() string { return c.clientID }

func (c *Client) basicHeader() http.Header {
	cred := base64.StdEncoding.EncodeToString([]byte(c.clientID + ":" + c.clientSecret))
	h := http.Header{}
	h.Set("Authorization", "Basic "+cred)
	return h
}

func bearerHeader(token string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	return h
}

func (c *Client) do(ctx context.Context, method, path string, header http.Header, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if out != nil {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return parseAPIError(resp.StatusCode, data)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("yunque: decode %s: %w", path, err)
		}
	}
	return nil
}
