package cli

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

var versionID = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

func rollbackCommand(a *app) *cobra.Command {
	var to string
	command := &cobra.Command{
		Use:   "rollback PLAYBOOK_ID --to VERSION",
		Short: "Restore an earlier version as the newest one",
		Long: `Restore an earlier version as the newest one.

VERSION is a version number (3) or a version id. The restore publishes the next
version with that version's steps, settings and systems, through the same checks
and approval as any edit; machines following the playbook pick it up.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			playbookID := args[0]
			target := strings.TrimPrefix(strings.TrimSpace(to), "v")
			if !versionID.MatchString(target) {
				number, err := strconv.Atoi(target)
				if err != nil || number < 1 {
					return fmt.Errorf("--to is a version number or a version id, not %q", to)
				}
				found, err := client.VersionByNumber(cmd.Context(), playbookID, number)
				if err != nil {
					return err
				}
				target = found.ID
			}
			restored, err := client.Restore(cmd.Context(), playbookID, target)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Published version %d of playbook %s, restoring %s\n", restored.VersionNumber, playbookID, target)
			fmt.Fprintf(a.out, "  version  %s\n", restored.ID)
			if !restored.Pullable {
				fmt.Fprintln(a.out, "  not pullable yet: it waits for approval or the safety review")
			}
			return nil
		},
	}
	command.Flags().StringVar(&to, "to", "", "the version to restore: its number or its id")
	_ = command.MarkFlagRequired("to")
	return command
}
