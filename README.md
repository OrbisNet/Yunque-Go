# yunque-go

A Go client for the OrbisNet Yunque external (server-to-server) API.

It wraps the OAuth token endpoints, the S2S endpoints, the per-title service
configuration, and offline ID-token verification behind a small typed client.
Standard library only.

## Install

```bash
go get github.com/OrbisNet/yunque-go
```

```go
import yunque "github.com/OrbisNet/yunque-go"
```
## Creating a client

```go
c := yunque.New("your-client-id", "your-client-secret")

// Target the development branch:
c := yunque.New(id, secret, yunque.WithBaseURL(yunque.DevBaseURL))

// Bring your own *http.Client / User-Agent:
c := yunque.New(id, secret,
    yunque.WithHTTPClient(&http.Client{Timeout: 10 * time.Second}),
    yunque.WithUserAgent("my-game-server/1.0"),
)
```

Your Client ID and Client Secret are issued by the OrbisNet Crew. Keep the
secret on your server; never ship it in a title.

## Acting for a signed-in user (authorization_code)

The title gets a code on the console with `sceNpAuthGetAuthorizationCode` (or its
`A`/`V3` variant) and sends it to your server. Exchange it for a user-bound
token, then call the user endpoints. Codes are single-use and expire after 10
minutes; the token cannot be refreshed.

```go
package main

import (
    "context"
    "fmt"
    "log"

    yunque "github.com/OrbisNet/yunque-go"
)

func main() {
    c := yunque.New("client-id", "client-secret")
    ctx := context.Background()

    tok, err := c.ExchangeAuthorizationCode(ctx, codeFromConsole)
    if err != nil {
        log.Fatal(err)
    }

    s := c.Bind(tok.AccessToken)

    acct, err := s.UserInfo(ctx) // GET /users/me/info
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("%s (%s) region=%s age=%d\n",
        acct.OnlineID, acct.AccountID, acct.Region, acct.Age)

    prof, err := s.Profile(ctx) // GET /profile account fields + linked accounts
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("about me:", prof.Base.AboutMe)
    if d := prof.Linked(yunque.ProviderDiscord); d != nil {
        fmt.Println("discord:", d.ID, d.Username)
    }
}
```

## Backoffice lookups (client_credentials)

For endpoints that don't act for a user. `Backoffice` fetches a
`client_credentials` token on first use and refreshes it automatically:

```go
bo := c.Backoffice(yunque.ScopeBackOffice)

prof, err := bo.LookupByAccountID(ctx, "1234567890123456789")
if yunque.IsCode(err, yunque.CodeNotFound) {
    fmt.Println("no such account")
    return
}
if err != nil {
    log.Fatal(err)
}
fmt.Println(prof.Base.OnlineID)

// Exact, case-sensitive:
prof, err = bo.LookupByOnlineID(ctx, "user001")
```

Or manage the token yourself:

```go
tok, err := c.ClientCredentialsToken(ctx, yunque.ScopeBackOffice)
// ...
info, err := c.IntrospectToken(ctx, tok.AccessToken)
fmt.Println(info.ClientID, info.Scopes, info.Expiration)
```

## Verifying an ID token (offline)

Use an ID token when your server only needs to know *who* the user is no call
back to Yunque per request. The verifier fetches the signing keys once, caches
them, and refetches if a token presents an unknown key ID. It is safe for
concurrent use, so build it once and reuse it.

```go
v := c.IDTokenVerifier() // audience = your Client ID

claims, err := v.Verify(ctx, idTokenFromConsole)
if errors.Is(err, yunque.ErrInvalidIDToken) {
    http.Error(w, "bad token", http.StatusUnauthorized)
    return
}
if err != nil {
    log.Fatal(err) // network error fetching keys
}

fmt.Println(claims.AccountID, claims.OnlineID, claims.CountryCode)
```

`Verify` checks `alg=RS256`, the signature, `iss=orbisnet`, that `aud` contains
your Client ID, and the `nbf`/`exp` window (one-minute leeway by default; change
it with `v.SetLeeway`).

## Per-title extension module (no auth)

```go
cfg, err := c.TitleConfig(ctx, "CUSA12345")
if err != nil {
    log.Fatal(err)
}
if cfg.URL != "" {
    // download cfg.URL, verify it against cfg.Sha512, then load it
    fmt.Println(cfg.URL, cfg.Sha512)
}
```

## Errors

Every non-2xx response comes back as `*yunque.APIError`. Branch on `Code`;
`Description` is for humans and may change.

```go
var apiErr *yunque.APIError
if errors.As(err, &apiErr) {
    log.Printf("%s (%s, http %d)", apiErr.Description, apiErr.Code, apiErr.HTTPStatus)
}

// Shorthand:
if yunque.IsCode(err, yunque.CodeInsufficientScope) {
    // token is missing psn:backoffice
}
```

Codes: `invalid_client`, `invalid_token`, `invalid_grant`, `invalid_request`,
`invalid_scope`, `insufficient_scope`, `unsupported_grant_type`, `not_found`,
`server_error`, `internal_server_error`.

## Endpoint map

| Call | Yunque endpoint | Auth |
|------|-----------------|------|
| `ClientCredentialsToken` | `POST /external/2.0/oauth/token` | Basic |
| `ExchangeAuthorizationCode` | `POST /external/2.0/oauth/token` | Basic |
| `IntrospectToken` | `GET /external/2.0/oauth/token/{token}` | Basic |
| `JWKS` / `IDTokenVerifier` | `GET /external/2.0/oauth/jwks` | none |
| `TitleConfig` | `GET /external/{cusa}/config` | none |
| `S2S.ClientInfo` | `GET /vl/api/v1/s2s/clients/me` | Bearer |
| `S2S.UserInfo` | `GET /vl/api/v1/s2s/users/me/info` | Bearer (user) |
| `S2S.Profile` | `GET /vl/api/v1/s2s/profile` | Bearer (user) |
| `S2S.LookupByAccountID` | `GET /vl/api/v1/s2s/users/lookup/id/{accountId}` | Bearer (backoffice) |
| `S2S.LookupByOnlineID` | `GET /vl/api/v1/s2s/users/lookup/onlineId/{onlineId}` | Bearer (backoffice) |

## Runnable example

A small CLI lives in [`example/`](./example). With `YUNQUE_CLIENT_ID` and
`YUNQUE_CLIENT_SECRET` set:

```bash
go run ./example clientinfo
go run ./example lookup-onlineid user001
go run ./example config CUSA12345
go run ./example user <authorization-code>
go run ./example verify-idtoken <id-token>
```

Pass `-dev` to hit the development branch.
