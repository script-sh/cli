# scriptsh

The command-line client for script.sh: run a playbook on this machine, or on many servers at once
over SSH, with the signature verified before anything runs; publish playbooks kept as files.

```bash
make build                                  # bin/scriptsh

scriptsh login --server https://api.example.com          # or --code for a code by email
scriptsh publish web.yaml                                # a new playbook from a file
scriptsh publish web.yaml --to <playbook id>             # a new version of it
scriptsh ls
scriptsh run <short id>                                  # here: fetch, verify, confirm, run, report
scriptsh run <short id> --check                          # drift: changes nothing, exit 3 on drift
scriptsh run <short id> --sudo --yes --json              # as root, no prompt, a JSON result on stdout
scriptsh run <short id> --dry-run                        # print the verified script, run nothing
scriptsh run <playbook id> -H web1,web2,deploy@web3:2222 -e DB_PASSWORD=… --report
scriptsh run <playbook id> -f hosts.txt --check          # drift: changes nothing, exit 3 on drift
scriptsh pull <version id> -o setup.sh                   # the verified script, to read
scriptsh rollback <playbook id> --to 3                   # restore v3 as the newest version
```

- `run ID` takes a short id (8 letters and digits, shown in the web app), a version id or a playbook
  id. Without `-H`/`-f` it runs here with `bash`, after showing what will run and asking (`-y` skips
  the question; without a terminal and without `-y` nothing runs). The run is reported to the
  playbook's Recent runs with your stored credential - the pull token from `login`, `SCRIPTSH_TOKEN`,
  or as root on an enrolled server its machine credential - which never enters the script's
  environment; `--no-report` keeps it to yourself. `-v` shows the verification details and each
  step's status, `-q` prints only errors.
- Exit codes of `run` and `pull`: `0` done (or clean in a check), `1` the script failed or another
  error, `3` drift found, `4` the signature did not verify, `5` the server does not serve the script
  to you, `6` the server is unreachable or busy, `7` not run (declined, or no terminal and no `-y`).
- Without the CLI, a **public** playbook still runs as `curl -fsSL https://<site>/r/<short id> | bash`;
  `scriptsh run` is the way for everything else, and the only one that checks the signature.
- Over SSH, `run` uses your `ssh`: `~/.ssh/config`, the agent and `known_hosts` apply, and an unknown host
  key fails rather than being trusted. Variables travel on stdin, never on the command line.
- Each host's full output lands in `./scriptsh-logs/<time>/`; the terminal shows progress and a
  table (`--json`: one JSON object with a result per host). Exit code `0` all ok, `3` drift found,
  `1` anything failed.
- The server's signing key is pinned on first use (`scriptsh key`); a different key later is
  refused until `scriptsh key pin --replace`.
- `scriptsh agent` keeps a server on a playbook's latest version: `sudo scriptsh agent install
  --server https://api.example.com --playbook <id> [--check-every 1h]` with a machine token. It
  polls, verifies, applies new versions and reports to the Machines tab (`journalctl -u
  scriptsh-agent`, `sudo scriptsh agent status`).
- On a server or in CI, set `SCRIPTSH_TOKEN` to a machine token (`ssmt_…`) and skip `login`.
- One command sets a server up from the API's installer: `curl -fsSL https://api.example.com/install.sh
  | sudo sh -s -- --token ssmt_…`. It downloads the release binary, refuses it unless its SHA-256 is
  the one the API pins, installs `/usr/local/bin/scriptsh` and runs `scriptsh agent install --key-id …
  --token-stdin` (the token on stdin, never on a command line).

## Releases

Pushing a tag `vX.Y.Z` on a commit of `main` runs `.github/workflows/release.yml`: a read-only
job runs `make check` and builds static linux amd64 and arm64 binaries with the tag built in and
`SHA256SUMS`; a second job, which runs no repository code, attests them and creates the GitHub
Release. Check a download with `sha256sum -c SHA256SUMS --ignore-missing` and `gh attestation verify
scriptsh-linux-amd64 --repo script-sh/cli`. The API's installer trusts only the checksums an
operator pins (`CLI_VERSION`, `CLI_SHA256_LINUX_AMD64`, `CLI_SHA256_LINUX_ARM64`), copied after the
attestation verifies.

The design and its decisions: [`docs/CLI_SPEC.md`](docs/CLI_SPEC.md).
