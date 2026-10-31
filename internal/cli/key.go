package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/minisign"
	"github.com/script-sh/cli/internal/pull"
)

func keyCommand(a *app) *cobra.Command {
	command := &cobra.Command{
		Use:   "key",
		Short: "Show the signing key pinned for the server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			settings, err := a.dir.LoadSettings()
			if err != nil {
				return err
			}
			pinned, ok := settings.PinnedKeys[client.Server]
			if !ok {
				fmt.Fprintf(a.out, "No key pinned for %s yet; the first pull or run pins it, or run: scriptsh key pin\n", client.Server)
				return nil
			}
			fmt.Fprintf(a.out, "%s\n  key id     %s\n  public key %s\n  pinned     %s\n", client.Server, pinned.KeyID, pinned.PublicKey, pinned.PinnedAt.Local().Format("2006-01-02 15:04"))
			return nil
		},
	}
	var replace bool
	pin := &cobra.Command{
		Use:   "pin",
		Short: "Pin the server's current signing key",
		Long: `Pin the server's current signing key.

A key already pinned is replaced only with --replace. Check the new key id out of
band first (the web app shows it next to the run command): replacing a key is
exactly what a forged server would ask you to do.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			served, err := client.SigningKey(cmd.Context())
			if err != nil {
				return err
			}
			if !served.Enabled || served.PublicKey == nil {
				return errors.New("this server does not sign scripts")
			}
			key, err := minisign.ParsePublicKey(*served.PublicKey)
			if err != nil {
				return err
			}
			settings, err := a.dir.LoadSettings()
			if err != nil {
				return err
			}
			if pinned, ok := settings.PinnedKeys[client.Server]; ok {
				current, err := minisign.ParsePublicKey(pinned.PublicKey)
				if err == nil && current.ID == key.ID && current.Key.Equal(key.Key) {
					fmt.Fprintf(a.out, "Key %s is already pinned for %s.\n", key.IDString(), client.Server)
					return nil
				}
				if !replace {
					return fmt.Errorf("%s now serves key %s, and %s is pinned; pass --replace to pin the new one", client.Server, key.IDString(), current.IDString())
				}
			}
			if err := pull.Pin(a.dir, client.Server, *served.PublicKey, key); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Pinned key %s for %s.\n", key.IDString(), client.Server)
			return nil
		},
	}
	pin.Flags().BoolVar(&replace, "replace", false, "replace a key that is already pinned")
	command.AddCommand(pin)
	return command
}
