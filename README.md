# scriptsh

The command-line client for script.sh: publish playbooks kept as files, and run them on many
servers at once over SSH, with the signature verified before anything runs.

```bash
make build                                  # bin/scriptsh

scriptsh login --server https://api.example.com          # or --code for a code by email
scriptsh publish web.yaml                                # a new playbook from a file
scriptsh publish web.yaml --to <playbook id>             # a new version of it
scriptsh ls
scriptsh run <playbook id> -H web1,web2,deploy@web3:2222 -e DB_PASSWORD=… --report
scriptsh run <playbook id> -f hosts.txt --check          # drift: changes nothing, exit 3 on drift
scriptsh pull <version id> -o setup.sh                   # the verified script, to read
scriptsh rollback <playbook id> --to 3                   # restore v3 as the newest version
```

- `run` uses your `ssh`: `~/.ssh/config`, the agent and `known_hosts` apply, and an unknown host
  key fails rather than being trusted. Variables travel on stdin, never on the command line.
- Each host's full output lands in `./scriptsh-logs/<time>/`; the terminal shows progress and a
  table. Exit code `0` all ok, `3` drift found, `1` anything failed.
- The server's signing key is pinned on first use (`scriptsh key`); a different key later is
  refused until `scriptsh key pin --replace`.
- `scriptsh agent` keeps a server on a playbook's latest version: `sudo scriptsh agent install
  --server https://api.example.com --playbook <id> [--check-every 1h]` with a machine token. It
  polls, verifies, applies new versions and reports to the Machines tab (`journalctl -u
  scriptsh-agent`, `sudo scriptsh agent status`).
- On a server or in CI, set `SCRIPTSH_TOKEN` to a machine token (`ssmt_…`) and skip `login`.

The design and its decisions: [`docs/CLI_SPEC.md`](docs/CLI_SPEC.md).
