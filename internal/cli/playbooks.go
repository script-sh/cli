package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/playbookfile"
)

func (a *app) printJSON(raw json.RawMessage) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	encoder := json.NewEncoder(a.out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func workspacesCommand(a *app) *cobra.Command {
	var asJSON bool
	command := &cobra.Command{
		Use:   "workspaces",
		Short: "List the workspaces you belong to",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			items, raw, err := client.Workspaces(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return a.printJSON(raw)
			}
			table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(table, "ID\tKIND\tROLE\tMEMBERS\tNAME")
			for _, w := range items {
				fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", w.ID, w.Kind, w.Role, w.MemberCount, w.Name)
			}
			return table.Flush()
		},
	}
	command.Flags().BoolVar(&asJSON, "json", false, "print the server's answer as JSON")
	return command
}

func listCommand(a *app) *cobra.Command {
	var query api.PlaybookQuery
	var asJSON bool
	command := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List playbooks",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			page, raw, err := client.Playbooks(cmd.Context(), query)
			if err != nil {
				return err
			}
			if asJSON {
				return a.printJSON(raw)
			}
			table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(table, "ID\tTITLE\tRUNS ON\tVERSION\tACCESS\tUPDATED")
			for _, p := range page.Items {
				fmt.Fprintf(table, "%s\t%s\t%s\tv%d\t%s\t%s\n", p.ID, p.Title, runsOn(p.CurrentVersion.Targets),
					p.CurrentVersion.VersionNumber, p.Visibility, p.UpdatedAt.Local().Format("2006-01-02 15:04"))
			}
			if err := table.Flush(); err != nil {
				return err
			}
			if page.Total > len(page.Items) {
				fmt.Fprintf(a.errOut, "%d of %d shown; --limit and --offset page through the rest\n", len(page.Items), page.Total)
			}
			return nil
		},
	}
	command.Flags().StringVar(&query.Workspace, "workspace", "", "workspace id (default: your personal workspace)")
	command.Flags().StringVarP(&query.Text, "query", "q", "", "search titles")
	command.Flags().StringVar(&query.Tag, "tag", "", "only playbooks with this tag")
	command.Flags().IntVar(&query.Limit, "limit", 50, "how many")
	command.Flags().IntVar(&query.Offset, "offset", 0, "skip this many")
	command.Flags().BoolVar(&asJSON, "json", false, "print the server's answer as JSON")
	return command
}

func runsOn(targets []string) string {
	if len(targets) == 3 {
		return "any linux"
	}
	return strings.Join(targets, ",")
}

func publishCommand(a *app) *cobra.Command {
	var to, workspace string
	command := &cobra.Command{
		Use:   "publish FILE",
		Short: "Publish a playbook file: a new playbook, or a new version with --to",
		Long: `Publish a playbook file: a new playbook, or a new version of one with --to.

The file is YAML or JSON:

  title: Web server
  targets: [ubuntu, debian]
  context: {umask: "0022"}
  steps:
    - module: package
      name: nginx
    - module: service
      name: nginx
      state: started
      enabled: true

A step is the payload alone, as above, or {payload, context} as the API takes it.
Without targets the playbook runs on every supported Linux (ubuntu, debian,
alpine); os_target: alpine is the shorthand for targets: [alpine]. A package
whose name differs on Alpine carries names: {apk: build-base}.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			playbook, err := playbookfile.Read(args[0])
			if err != nil {
				return err
			}
			client, err := a.client()
			if err != nil {
				return err
			}
			var playbookID string
			var version api.Version
			if to == "" {
				body, err := playbook.CreateRequest(workspace)
				if err != nil {
					return err
				}
				created, err := client.CreatePlaybook(cmd.Context(), body)
				if err != nil {
					return err
				}
				playbookID, version = created.ID, created.CurrentVersion
			} else {
				if workspace != "" {
					return fmt.Errorf("--workspace is for a new playbook; a version stays in its playbook's workspace")
				}
				body, err := playbook.VersionRequest()
				if err != nil {
					return err
				}
				if version, err = client.MintVersion(cmd.Context(), to, body); err != nil {
					return err
				}
				playbookID = to
			}
			fmt.Fprintf(a.out, "Published version %d of playbook %s\n", version.VersionNumber, playbookID)
			fmt.Fprintf(a.out, "  version  %s\n", version.ID)
			fmt.Fprintf(a.out, "  runs on  %s\n", strings.Join(version.Targets, ", "))
			runID := version.ID
			if version.ShortID != "" {
				runID = version.ShortID
			}
			fmt.Fprintf(a.out, "  run      scriptsh run %s\n", runID)
			fmt.Fprintf(a.out, "  on hosts scriptsh run %s -H <host>\n", runID)
			fmt.Fprintf(a.out, "  pinned   %s/pull/%s\n", client.Server, version.ID)
			if !version.Pullable {
				fmt.Fprintln(a.out, "  not pullable yet: it waits for approval or the safety review")
			}
			if len(version.RequiredVariables) > 0 {
				fmt.Fprintf(a.out, "  needs    %s (pass each as -e NAME=value)\n", strings.Join(version.RequiredVariables, ", "))
			}
			return nil
		},
	}
	command.Flags().StringVar(&to, "to", "", "publish as a new version of this playbook id")
	command.Flags().StringVar(&workspace, "workspace", "", "create the playbook in this workspace (default: personal)")
	return command
}

func pullCommand(a *app) *cobra.Command {
	var output string
	var noVerify, verbose, quiet bool
	command := &cobra.Command{
		Use:   "pull ID",
		Short: "Fetch a playbook's script and verify its signature",
		Long: `Fetch a playbook's script and verify its signature.

ID is a short id, a version id (that exact version) or a playbook id (its
latest version). The verified script is written to standard output, or to
--output; a script that fails verification is never written.

` + exitCodesHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			notice := a.errOut
			if quiet {
				notice = io.Discard
			}
			script, _, err := a.fetch(cmd.Context(), args[0], !noVerify, verbose, notice)
			if err != nil {
				return err
			}
			if script.Verified && !verbose {
				fmt.Fprintf(notice, "scriptsh: verified version %d (%s), sha256 %s\n", script.Number, script.Version, script.SHA256)
			}
			if output == "" || output == "-" {
				_, err = a.out.Write(script.Bytes)
				return err
			}
			return os.WriteFile(output, script.Bytes, 0o700)
		},
	}
	command.Flags().StringVarP(&output, "output", "o", "", "write the script to this file")
	command.Flags().BoolVar(&noVerify, "no-verify", false, "do not verify the signature (not recommended)")
	command.Flags().BoolVarP(&verbose, "verbose", "v", false, "show the server, the credential kind and the verification details")
	command.Flags().BoolVarP(&quiet, "quiet", "q", false, "print nothing but the script and errors")
	command.MarkFlagsMutuallyExclusive("quiet", "verbose")
	return command
}
