// Set your credentials in the environment first:
//
//	export YUNQUE_CLIENT_ID=...
//	export YUNQUE_CLIENT_SECRET=...
//
// Then run one of the sub-commands:
//
//	go run ./example clientinfo
//	go run ./example lookup-id    1234567890123456789
//	go run ./example lookup-onlineid user001
//	go run ./example config       CUSA12345
//	go run ./example introspect   <access-token>
//	go run ./example user         <authorization-code>
//	go run ./example verify-idtoken <id-token>
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	yunque "github.com/OrbisNet/Yunque-Go"
)

func main() {
	dev := flag.Bool("dev", false, "target the yunque-dev branch")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	clientID := os.Getenv("YUNQUE_CLIENT_ID")
	clientSecret := os.Getenv("YUNQUE_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		fatal(errors.New("set YUNQUE_CLIENT_ID and YUNQUE_CLIENT_SECRET"))
	}

	var opts []yunque.Option
	if *dev {
		opts = append(opts, yunque.WithBaseURL(yunque.DevBaseURL))
	}
	client := yunque.New(clientID, clientSecret, opts...)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd, rest := args[0], args[1:]
	if err := run(ctx, client, cmd, rest); err != nil {
		fatal(err)
	}
}

func run(ctx context.Context, client *yunque.Client, cmd string, args []string) error {
	switch cmd {
	case "clientinfo":
		// A client_credentials token is enough to read our own client record.
		info, err := client.Backoffice().ClientInfo(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%s (%s)\n", info.ClientName, info.ClientID)
		fmt.Printf("  titleIds: %v\n", info.TitleIDs)
		fmt.Printf("  scopes:   %v\n", info.Scopes)
		fmt.Printf("  tokenTTL: %ds\n", info.AccessTokenTTL)
		return nil

	case "lookup-id":
		if len(args) != 1 {
			return errors.New("usage: lookup-id <accountId>")
		}
		return printProfile(client.Backoffice(yunque.ScopeBackOffice).LookupByAccountID(ctx, args[0]))

	case "lookup-onlineid":
		if len(args) != 1 {
			return errors.New("usage: lookup-onlineid <onlineId>")
		}
		return printProfile(client.Backoffice(yunque.ScopeBackOffice).LookupByOnlineID(ctx, args[0]))

	case "config":
		if len(args) != 1 {
			return errors.New("usage: config <cusa>")
		}
		cfg, err := client.TitleConfig(ctx, args[0])
		if err != nil {
			return err
		}
		if cfg.URL == "" {
			fmt.Println("no extension module registered")
			return nil
		}
		fmt.Printf("url:    %s\n", cfg.URL)
		fmt.Printf("sha512: %s\n", cfg.Sha512)
		return nil

	case "introspect":
		if len(args) != 1 {
			return errors.New("usage: introspect <access-token>")
		}
		info, err := client.IntrospectToken(ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Printf("clientId:   %s\n", info.ClientID)
		fmt.Printf("scopes:     %s\n", info.Scopes)
		fmt.Printf("expiration: %s\n", info.Expiration)
		if info.UserID != "" {
			fmt.Printf("user:       %s (%s)\n", info.OnlineID, info.UserID)
		} else {
			fmt.Println("user:       (none - client_credentials)")
		}
		return nil

	case "user":
		// Exchange an authorization code from the console for a user-bound
		// token, then read that user's account and profile.
		if len(args) != 1 {
			return errors.New("usage: user <authorization-code>")
		}
		tok, err := client.ExchangeAuthorizationCode(ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Printf("token scopes: %v (expires in %ds)\n", tok.Scopes(), tok.ExpiresIn)

		s := client.Bind(tok.AccessToken)
		acct, err := s.UserInfo(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("account: %s (%s) region=%s age=%d\n",
			acct.OnlineID, acct.AccountID, acct.Region, acct.Age)

		prof, err := s.Profile(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("aboutMe: %q\n", prof.Base.AboutMe)
		for _, l := range prof.LinkedAccounts {
			fmt.Printf("linked:  %s %s %s\n", l.Provider, l.ID, l.Username)
		}
		return nil

	case "verify-idtoken":
		if len(args) != 1 {
			return errors.New("usage: verify-idtoken <id-token>")
		}
		claims, err := client.IDTokenVerifier().Verify(ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Printf("account:   %s (%s)\n", claims.OnlineID, claims.AccountID)
		fmt.Printf("country:   %s\n", claims.CountryCode)
		fmt.Printf("subacct:   %v\n", claims.IsSubAccount)
		fmt.Printf("expires:   %s\n", time.Unix(claims.Expiry, 0).UTC())
		return nil

	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func printProfile(p *yunque.UserProfile, err error) error {
	if yunque.IsCode(err, yunque.CodeNotFound) {
		fmt.Println("not found")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s (%s) region=%s\n", p.Base.OnlineID, p.Base.AccountID, p.Base.Region)
	fmt.Printf("avatar: %s\n", p.Base.ProfileAvatar)
	if d := p.Linked(yunque.ProviderDiscord); d != nil {
		fmt.Printf("discord: %s %s\n", d.ID, d.Username)
	}
	return nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: example [-dev] <command> [args]")
	fmt.Fprintln(os.Stderr, "commands: clientinfo | lookup-id <id> | lookup-onlineid <onlineId> |")
	fmt.Fprintln(os.Stderr, "          config <cusa> | introspect <token> | user <auth-code> |")
	fmt.Fprintln(os.Stderr, "          verify-idtoken <id-token>")
}

func fatal(err error) {
	var apiErr *yunque.APIError
	if errors.As(err, &apiErr) {
		fmt.Fprintf(os.Stderr, "error: %s [%s] (http %d)\n", apiErr.Description, apiErr.Code, apiErr.HTTPStatus)
	} else {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
	}
	os.Exit(1)
}
