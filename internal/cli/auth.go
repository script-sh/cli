package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/api"
)

func loginCommand(a *app) *cobra.Command {
	var email string
	var withCode, passwordStdin bool
	command := &cobra.Command{
		Use:   "login",
		Short: "Sign in, with a password or a code sent by email",
		Long: `Sign in, with a password or a code sent by email.

An account created with GitHub or Google has no password: use --code.
Signing in also creates a personal access token "scriptsh on <hostname>" that
pull and run use for private playbooks; logout revokes it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if email == "" {
				if email, err = a.prompt("Email: "); err != nil {
					return err
				}
			}
			var challenge *api.Challenge
			if withCode {
				if err := client.RequestCode(ctx, email); err != nil {
					return err
				}
				fmt.Fprintf(a.errOut, "If %s has an account, a six-digit code is on its way.\n", email)
				code, err := a.prompt("Code: ")
				if err != nil {
					return err
				}
				if challenge, err = client.LoginWithCode(ctx, email, code); err != nil {
					return err
				}
			} else {
				var password string
				if passwordStdin {
					password, err = a.prompt("")
				} else {
					password, err = a.secret("Password: ")
				}
				if err != nil {
					return err
				}
				if challenge, err = client.LoginWithPassword(ctx, email, password); err != nil {
					return err
				}
			}
			if challenge != nil {
				code, err := a.prompt("Code from your authenticator app (or a recovery code): ")
				if err != nil {
					return err
				}
				if err := client.FinishMfa(ctx, challenge, code, email); err != nil {
					return err
				}
			}
			if err := a.rememberServer(client.Server); err != nil {
				return err
			}
			if err := ensurePullToken(ctx, client); err != nil {
				return err
			}
			user, err := client.Me(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Signed in to %s as %s.\n", client.Server, displayName(user))
			return nil
		},
	}
	command.Flags().StringVar(&email, "email", "", "the account's email address")
	command.Flags().BoolVar(&withCode, "code", false, "sign in with a six-digit code sent by email instead of a password")
	command.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from standard input")
	return command
}

func (a *app) rememberServer(server string) error {
	settings, err := a.dir.LoadSettings()
	if err != nil {
		return err
	}
	settings.Server = server
	return a.dir.SaveSettings(settings)
}

func ensurePullToken(ctx context.Context, client *api.Client) error {
	session, err := client.Session()
	if err != nil {
		return err
	}
	if session != nil && session.PullTokenID != 0 {
		alive, err := client.PullTokenAlive(ctx, session.PullTokenID)
		if err != nil || alive {
			return err
		}
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "this machine"
	}
	name := "scriptsh on " + host
	if len(name) > 60 {
		name = name[:60]
	}
	created, err := client.CreatePullToken(ctx, name)
	if err != nil {
		return fmt.Errorf("signed in, but could not create the token for pulling: %w", err)
	}
	return client.StorePullToken(created.Token, created.ID)
}

func displayName(user api.User) string {
	if user.Username != nil && *user.Username != "" {
		return *user.Username + " <" + user.Email + ">"
	}
	return user.Email
}

func logoutCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke this machine's pull token and end the session",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			session, err := client.Session()
			if err != nil {
				return err
			}
			if session == nil {
				fmt.Fprintln(a.out, "Not signed in.")
				return nil
			}
			if session.PullTokenID != 0 && session.SignedIn() {
				if err := client.RevokePullToken(cmd.Context(), session.PullTokenID); err != nil {
					fmt.Fprintf(a.errOut, "scriptsh: could not revoke the pull token (%v); revoke it in Settings → Access tokens\n", err)
				}
			}
			if err := client.Logout(cmd.Context()); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Signed out of %s.\n", client.Server)
			return nil
		},
	}
}

func whoamiCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the signed-in account",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			user, err := client.Me(cmd.Context())
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "%s on %s\n", displayName(user), client.Server)
			return nil
		},
	}
}
