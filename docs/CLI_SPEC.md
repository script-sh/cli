# scriptsh — the command-line client

**Written:** 2026-10-31. **Status:** phase 1 built 2026-10-31; phase 2 built 2026-11-01.
**Builds on** (all in `script-sh/monolith/docs/`): `FRONTEND_INTEGRATION.md` (sessions, the
refresh body fallback), `ACCESS_TOKENS_SPEC.md` (T1–T9), `MACHINES_SPEC.md` (M1–M17),
`SIGNED_SCRIPTS_SPEC.md` (S1–S10), `RUN_REPORT_SPEC.md`, `RUN_HISTORY_SPEC.md` (H1–H10),
`DRIFT_SPEC.md` (D1–D7), `openapi.json`.

The browser lets a person write a playbook and copy a `curl … | bash` line. That covers one
server at a time, run by hand. `scriptsh` covers the rest:

- **phase 1:** a playbook kept as a file in a repository, published from CI; one command that runs a
  playbook on fifty servers at once over SSH, verifies the signature first, and says per server
  where it stopped; the same in check mode for drift.
- **phase 2:** `scriptsh agent`, a daemon on a server that follows a playbook's latest link and
  applies a new version when one is published.

One static Go binary: nothing to install on the servers it runs against beyond `bash` and `sshd`.

## Decisions

### Credentials

| # | Decision | Reason |
|---|---|---|
| **C1** | `scriptsh login` signs in with **email and password**, or `--code` for an **emailed six-digit code** (`/auth/otp/*`); a `202` answer asks for the authenticator code (`/auth/mfa/verify`) | The code path is the only one an account created through GitHub or Google has: it has no password. Browser sign-in for the CLI (a device flow) needs a backend endpoint and is out of scope |
| **C2** | The refresh token arrives only as the `refresh_token` cookie: the client reads it from `Set-Cookie` and later presents it in the **body** of `/auth/refresh` and `/auth/logout` (the body fallback that exists for a CLI) | The cookie is `Secure` and path-scoped; a cookie jar would drop it over `http://localhost` and buys nothing |
| **C3** | Credentials live in `$XDG_CONFIG_HOME/scriptsh/credentials.json` (default `~/.config/scriptsh/`), created `0600` in a `0700` directory, holding the server, the refresh token, the access token with its expiry, and the pull token | Never in the config file a person may commit or paste |
| **C4** | A refresh happens under an exclusive **`flock`** on `credentials.lock`, re-reading the file after the lock is taken: if another process already rotated, its token is used instead of refreshing again | Rotation retires the old refresh token, and replaying a retired one outside the 10-second grace revokes **every** session of the account. Two `scriptsh` processes refreshing at once must not do that |
| **C5** | The access token is refreshed when it has less than 60 s left, and once more on a `401`; a refresh that is refused deletes the session from the file and says `run scriptsh login` | 15-minute access tokens; a CLI that dies with "401" teaches nothing |
| **C6** | `/pull` takes no session (`ACCESS_TOKENS_SPEC.md` T3, T6), so `login` also creates a **personal access token** named `scriptsh on <hostname>` and keeps it as the pull token. `logout` revokes it, then ends the session | One sign-in is enough to run private playbooks; the pull audit then names the person (M12). Revoking on logout keeps the 20-token cap (T7) from filling up |
| **C7** | `SCRIPTSH_TOKEN` in the environment (a `sspat_` or `ssmt_`) **overrides** the pull token, and is all `pull` and `run` need: no session | CI and servers carry a machine token, never a person's password. It is the same variable the compiled scripts read (H7) |
| **C8** | The server is `--server`, else `SCRIPTSH_SERVER`, else the one stored at login, else `http://localhost:8000`. It is the API origin (`https://api.<domain>`), which also serves `/pull` (`DEPLOY_SPEC.md` P2) | One origin to name |

### Signatures

| # | Decision | Reason |
|---|---|---|
| **V1** | `pull` and `run` fetch the **signature first**, then the script (S8), and verify it with the **pinned key** before anything runs. A script that fails verification is never written or sent anywhere | The point of a signature is that nothing unverified executes |
| **V2** | minisign, prehashed `ED` (Ed25519 over BLAKE2b-512), verified in-process, including the global signature over the trusted comment. The trusted comment must read `script.sh 2 playbook=<uuid> version=<uuid> number=<n> sha256=<hex> compiler=<n> key=<key id>` (G24), and the sha256 of the bytes must equal it | S2, S4. Verifying in-process means no `minisign` on the machine; checking the hash ties the comment to the bytes |
| **V3** | The key is pinned per server in `config.json` **on first use** (`/api/v1/signing-key`), printing its key id. A different key later is refused with both ids until `scriptsh key pin --replace` | S10: a rotation must be loud. Trust on first use is what `ssh` does and what the web panel asks a person to do by hand |
| **V4** | `--no-verify` skips verification and says so on stderr; a server that does not sign (S6) is refused without it | A verifier must fail loudly; turning it off is a visible choice |

### Running over SSH

| # | Decision | Reason |
|---|---|---|
| **R1** | `scriptsh run <id> -H web1,web2 [-f hosts.txt]` fetches and verifies the script **once**, then runs it on every host with the system **`ssh`** binary: `ssh -o BatchMode=yes <host> -- bash -s` (`sudo -n bash -s` with `--sudo`), the script on stdin | The person's `~/.ssh/config` - aliases, ports, keys, `ProxyJump`, the agent - just works, and `known_hosts` is checked by `ssh` itself: an unknown host fails under `BatchMode` instead of being trusted silently. One fetch spends one use of a one-time link and needs no access to the platform from the servers |
| **R1a** | `ID` is a version id or a playbook id. When signed in, a playbook id is resolved to its **current version** through the API first; otherwise it goes to `/pull/<playbook id>`, the latest link | The latest link is off by default, so a person's own playbook would `404` by its id; and resolving once fixes the version every host gets, where the latest link could change between two hosts (S9). A machine token has no API access, so a server needs the latest link on |
| **R2** | Hosts: `-H` (comma-separated) and `-f` (one per line; `#` comments and blank lines ignored), deduplicated in order; `user@host` and `host:port` as `ssh` takes them (the port becomes `-p`) | Inventories are files in the same repository as the playbook |
| **R3** | At most `-j N` hosts at once (default 10) | Fifty servers in the time of five, without opening fifty connections to one bastion |
| **R4** | Variables (`-e NAME=value`, `--env-file`) and the switches below travel as `export NAME='value'` lines **ahead of the script on stdin**, never on the remote command line | A secret on the command line is in `ps` on the server and in its audit log |
| **R5** | `--check` exports `SCRIPTSH_CHECK=1` (D1); `--report` exports `SCRIPTSH_REPORT=<server>` and, when a pull token is in use, `SCRIPTSH_TOKEN` so a private playbook's report is accepted (H7) | The script already knows how to do both; the CLI only switches them on. `--report` hands the pull token to every host, and the help says so |
| **R6** | Each host's output is kept whole in `--log-dir` (default `./scriptsh-logs/<UTC timestamp>/<host>.log`); the terminal shows only the script's progress lines (`script.sh: …`, RR1–RR3) prefixed by the host, or everything with `-v` | Fifty interleaved outputs are unreadable; the progress lines already say where each server is |
| **R7** | Per host the result is **ok**, **failed** (with the step and exit code from `stopped at step i of n (exit c)`), **clean** / **drift** (with the steps from `[i/n] would change`) in a check, or **unreachable** (`ssh` exited 255). A table at the end, then the exit code: `0` all ok or clean, `3` some drift and nothing worse, `1` anything failed or unreachable | The table answers "which ones and where"; the exit code is what a CI step branches on |
| **R8** | `Ctrl-C` stops starting new hosts and lets the running ones finish; a second one kills them | Killing a half-applied step is worse than waiting for it |

### The API client

| # | Decision | Reason |
|---|---|---|
| **A1** | `scriptsh ls [--workspace ID] [-q text] [--tag t]` lists playbooks (`GET /playbooks`), `scriptsh workspaces` lists workspaces, `scriptsh whoami` the account | Finding the id to run |
| **A2** | `scriptsh publish <file> [--to <playbook id>] [--workspace ID]`: without `--to` creates a playbook (`POST /playbooks`), with it mints a new version (`POST /playbooks/{id}/versions`). Prints the version id, the latest link and the run command | Publishing from CI is the reason to keep a playbook in a file |
| **A3** | The file is YAML or JSON (by extension): `title`, `targets` (a list; `os_target` is the shorthand for one, both is an error; neither leaves the server's default, every supported Linux - `UNIVERSAL_SPEC.md`), optional `context`, `steps`. A step is either `{payload, context}` as the API takes it, or the payload alone (`{module: package, name: nginx}`); a package that differs on Alpine carries `names: {apk: …}`. Unknown top-level keys are an error | The short form is what a person writes; the long form is what an export gives. A typo in a key must not silently publish a different playbook |
| **A4** | `scriptsh pull <id> [-o file] [-v\|-q]` writes the verified script to stdout or a file (`0700`); the id may be a short id (G32), the exit codes are G38's | For a person who wants to read it, or run it by other means |
| **A5** | API errors print the server's `error.message` and code; validation errors list each field. `--json` on the listing commands prints the raw response | The server's messages are written for people |
| **A6** | `scriptsh rollback <playbook id> --to <number \| version id>` restores that version as the newest one (`POST /playbooks/{id}/restore`, `ROLLBACK_SPEC.md`); a number is resolved through the version list | An undo a script or a person can run in one line, through the same approval as any edit |

## As built (phase 1)

- Verified live against the dev stack: `login` with a password and with an emailed code, a refresh
  after the access token expired (rotated, stored), `publish` of a YAML file and `--to` a new
  version, `run` on two `sshd` containers in parallel (an unknown host key refused; a failure at
  step 4 of 4 with the command's own error; ok; a check clean, then drift at steps 1 and 2 after a
  hand edit, nothing changed, exit 3), each run's report in the private playbook's Recent runs
  through the pull token, a substituted pinned key refused with both ids, `logout` revoking the
  token.
- Found on the way: a playbook's latest link is off by default, so a person's own playbook id
  answered `404` on `/pull`; hence R1a.
- Mutation-checked: the re-read under the lock, the lock itself, the global signature, the signed
  hash, the unreachable outcome, the parallel bound, an option passed as a host.
- Every run of one person reports under their one pull token, so the Machines tab shows the hosts
  as one identity. Telling hosts apart needs a per-host identity (phase 2's machine tokens).

## Phase 2 — `scriptsh agent`

A daemon on the server itself that keeps it on a playbook's latest version: publish a version in
the web app, and every server following the playbook applies it within one interval.

| # | Decision | Reason |
|---|---|---|
| **G1** | `scriptsh agent run --playbook <id>…` follows each playbook's **latest link**, `/pull/<playbook id>`, with a **machine token** only: `--token-file` or `SCRIPTSH_TOKEN`, never a session. The latest link must be on; a `404` is logged with that hint and retried | A server is not a person (M1-M6). A machine token has no API access, so the API cannot resolve the version for it (R1a) |
| **G2** | Every `--interval` (default 5 min, ±10 % jitter) a `GET` with `If-None-Match` of the last ETag. A `304` changes nothing - and is audited as a cached pull, which is how the Machines tab knows the server is alive (M11) | The cheapest question the API already answers; no new endpoint. Jitter keeps a fleet started together from polling in lockstep |
| **G3** | On a `200`: fetch the signature, verify it against **those bytes** with the agent's pinned key, and only then run. A failed verification runs nothing, keeps the old ETag, and is retried on the next tick. Fetching the script first is safe here because a latest link is never a one-time link; a version published between the two requests fails verification (S9) and the next tick settles it | V1-V2. Polling the signature instead would leave the Machines tab blind to a live agent |
| **G4** | The key is `--public-key` (the line the web app shows), or pinned **on first start** into the state; a different key later stops the agent from running anything until the state's key is replaced (`scriptsh agent pin --replace`) | V3. On a fleet, passing the key at install time removes trust-on-first-use entirely |
| **G5** | The script runs as `bash -s` with the script on stdin, the environment the agent's plus `--env-file` (the playbook's required variables), and `SCRIPTSH_REPORT_FILE` (G26). *Superseded in part by G26:* never `SCRIPTSH_REPORT` or `SCRIPTSH_TOKEN` | The report is what puts the version and the result on the Machines tab (H7, M14). Secrets for `${NAME}` placeholders stay on the server they are for |
| **G6** | **One run at a time on the machine**, whatever the number of playbooks; polls stay concurrent | Two playbooks running `apt-get` at once fight over the dpkg lock |
| **G7** | A failed run is **not** retried for the same ETag until `--retry-after` (default 1 h); a new version is run at once | A broken version must not hammer the server every five minutes, and must not stop the next version from fixing it |
| **G8** | `--check-every <duration>` (off by default): when the last run of the current version succeeded and that long has passed, the stored, re-verified script runs with `SCRIPTSH_CHECK=1`; `drift` is reported (D5, D6). `--fix-drift` then runs it for real | Drift between versions is what a daemon can see and a one-shot run cannot. Fixing is a choice: a hand edit may be a deliberate hotfix |
| **G9** | State in `--state-dir` (default `/var/lib/scriptsh`): `agent.json` (server, pinned key, per playbook: ETag, version, sha256, result, times), the last verified script and signature per playbook, the last 20 run logs per playbook. Written atomically, `0700`/`0600`. An exclusive non-blocking `flock` on `agent.lock`: a second agent on the same state refuses to start | The script that a check re-runs must be the one that was verified, and two agents would run everything twice |
| **G10** | Logs go to stdout/stderr, one line per event with the playbook id, so the journal has them; each run's whole output goes to its log file | `journalctl -u scriptsh-agent` is where an operator looks |
| **G11** | `SIGTERM`/`SIGINT` stop polling at once; a running script is allowed to finish (the unit gives it 15 minutes) | Killing a half-applied step is worse than a slow stop (R8) |
| **G12** | `scriptsh agent install --playbook <id>… --public-key … \| --key-id … [--env-file …]` (root; the key is G28): the token from `SCRIPTSH_TOKEN` or a prompt into `/etc/scriptsh/agent.token` (`0600`), a copy of `--env-file` into `/etc/scriptsh/agent.env`, a unit `/etc/systemd/system/scriptsh-agent.service` running this binary's absolute path as root, then `systemctl daemon-reload` and `enable --now`. `agent uninstall` stops and removes the unit and `/etc/scriptsh` (state is kept). `agent status` prints the state | One command per server; the token is never in the unit file, which is world-readable |
| **G13** | `--once`: one pass over the playbooks (poll, run, check if due), then exit with `0`, or `1` if anything failed | cron, CI and tests |

### As built (phase 2)

- `internal/agent`: `Open` takes the state lock, loads the state and pins the key; `Pass` is one
  tick per playbook (concurrent), `Loop` repeats it with jitter. Each tick works on a copy of its
  playbook's entry and commits it under a mutex, so concurrent ticks never race on the state; runs
  go through one machine-wide mutex (G6).
- Verified live: the agent in a Debian container with a scoped machine token applied the current
  version, then a version published from the host within one interval, then a check found the hand
  edit as drift at step 2 and left the file alone; the Machines tab shows the container as its own
  `machine` row with version 3 and `drift`. `SIGTERM` stopped it cleanly. `agent install` into a
  scratch root wrote the unit (accepted by `systemd-analyze verify`), the token and the env file
  `0600`. A live `systemctl enable` was not run here (no root on the development machine).
- Mutation-checked: the retry wait, the machine-wide run lock, the check interval, `--fix-drift`,
  replacing a pinned key, storing the ETag only after a verified run, the exclusive state lock.
- A check that keeps finding the same drift reports it on every check, so `run.drift` notifies
  each time; `--check-every` sets how often.

### Fleet (`script-sh/monolith` `FLEET_SPEC.md`)

| # | Decision | Reason |
|---|---|---|
| **G14** | `scriptsh agent enroll [--name] [--label k=v]…` uses a machine token **once** and keeps the machine's own credential (`ssmc_…`) in the state, `0600`; the token is not stored. `--replace` enrols again. `agent install` enrols first when the state has none, and the unit then carries no token file | A credential per server is what makes one server one row, and revocable alone |
| **G15** | An enrolled agent pulls, reports and checks in with its credential; it heartbeats every interval and sends **facts** only when their hash (hostname, OS, kernel, arch, CPUs, memory, packages, services - not uptime, disk usage or the clock) changed or six hours passed. A `401` means the machine or its token was revoked: it says to enrol again | Liveness is cheap; facts cost bandwidth only when something about the machine changed |
| **G16** | Facts are collected in Go without root-only tools beyond what the agent already runs: `/etc/os-release`, `uname`, `/proc/meminfo`, `/proc/mounts` + `statfs` (real filesystems, at most 20), `dpkg-query` or `apk list -I` (at most 10 000, marked truncated beyond), `systemctl` or OpenRC (at most 1 000 services), `/proc/uptime`. Nothing else | What `FLEET_SPEC.md` E10-E11 promises, and the help of `agent enroll` says so |

### Jobs (`script-sh/monolith` `COMMAND_CHANNEL_SPEC.md`)

A person applies or checks a version on chosen machines from the web app; an enrolled agent takes
those jobs and reports each step.

| # | Decision | Reason |
|---|---|---|
| **G17** | An **enrolled** agent runs a job loop beside its playbook loops: `GET /api/v1/agent/jobs/next?wait=30` with its credential, again at once after a `204`. A `404` (an API without jobs) is logged once and asked again after a minute; `401` is G15's "enrol again"; `429` waits its `Retry-After`; a network error or a `5xx` is retried after 2 s, doubling to at most a minute, and any other answer resets that - never the playbook interval, which is minutes and would leave a fleet deaf to jobs for that long after an API restart. An agent with only a machine token has no job loop | The server holds the poll and answers when a job is dispatched; no inbound port, and a server older than jobs is not an error |
| **G18** | `--playbook` becomes optional for an enrolled agent: one that follows nothing still takes jobs. Not enrolled, it still needs at least one | A server managed only through jobs is a real setup; a token-only agent has nothing to do without playbooks |
| **G19** | A job fetches **its pinned version**, `/pull/<version_id>` and its signature, verifies them with the pinned key and requires the signed version to be the job's; anything else runs nothing and finishes the job with the reason (`error`). A pull answering `401`, `403`, `404` or `410` finishes it the same way; `429` (after `Retry-After`), `503`, other `5xx` and network errors are retried for up to 10 minutes, sending `progress` meanwhile | V1-V2 hold for jobs as for following; a fleet behind one address meets the per-address pull throttle and must not fail for it (`COMMAND_CHANNEL_SPEC.md` C24) |
| **G20** | The script runs under the **same machine-wide run lock** as following (G6), with G5's environment, `SCRIPTSH_CHECK=1` for a check, and `SCRIPTSH_STATUS_FILE` = an absolute file in the state directory. The job loop does not ask for another job while one runs | One script at a time on a machine, whichever loop started it (C12) |
| **G21** | While it runs, every 30 s the agent sends `progress` with the `step` lines read since the last one (the lease is 2 min). `finish` sends the exit code, the remaining lines (the first per step index), and the last 256 KiB of the run's output; a `422` on `finish` is retried once without the log. A `409 lease_lost` stops reporting that job; the script is still allowed to finish (G11) | The server requeues a job whose lease lapses; a stalled agent must not write into the next attempt, and a half-applied step is worse than a late one |
| **G22** | Each job's output is a run log like any other, under the logs of the playbook named in the **verified** script's trusted comment (`job-apply`, `job-check`), never the claim's `playbook_id` | `journalctl` and `agent status` stay the places an operator looks |
| **G23** | A job of any kind but `apply` or `check` runs nothing: the agent finishes it at once with *this agent does not know the job kind <kind>*, before fetching anything | Until this rule every kind that was not `check` ran as an apply, so a new read-only kind (a plan, `monolith/docs/SERVER_PLAN_SPEC.md`) would have changed machines on an older agent |

### Signing v2 (`script-sh/monolith` `SIGNED_SCRIPTS_SPEC.md`, `.plans/security/SIGNING_V2_PLAN.md`)

A signature now says which playbook, version and number it is for, a job carries its own signature,
and the agent's credential never enters a script's environment.

| # | Decision | Reason |
|---|---|---|
| **G24** | The script verifier accepts only `script.sh 2 playbook=<uuid> version=<uuid> number=<n> sha256=<hex> compiler=<n> key=<key id>`: lowercase uuids, positive numbers, the key id that of the signing key; a v1 comment (`script.sh version=…`) or a job line is refused. **Following:** the signed `playbook` must be the followed id, else nothing runs (a `refused:` problem, as G3). A signed `number` lower than the one applied for that playbook runs nothing: the agent keeps the newer script it has, logs it once and records `held` (the older version id) in its state, shown by `agent status`; nothing is sent to the server. A later answer of the same version and hash only updates the ETag and is not run again. **`pull`/`run <arg>`:** the signed script must have `version` = the argument or `playbook` = the argument as typed, before R1a's resolve - the resolved id is not trusted | A latest link that falls back to an older servable version while the newest is held (four-eyes) is the one honest lower number; only an explicit job goes back. A proxy that answers the resolve with another playbook's version must not get it run |
| **G25** | A claim carries `job_signature` (beside `lease`): minisign over the line itself, trusted comment `script.sh-job 1 job=<uuid> machine=<uuid> kind=<apply\|check> version=<uuid> not_after=<unix> key=<key id>`. Before fetching anything (after G23), the agent requires a valid signature by the pinned key, `job` = the claimed id, `machine` = its enrolled id, `kind` = the claimed kind, `version` = the claimed version (which G19 then requires of the script), and its clock before `not_after` + 5 min. A claim without a signature, or failing any check, runs nothing and finishes with the reason | A database writer could insert job rows pointing a machine at any version; the server signs only what it dispatches. The script and job formats cannot stand in for each other. Five minutes covers clock skew |
| **G26** | The agent runs scripts without `SCRIPTSH_TOKEN` and `SCRIPTSH_REPORT`. It creates `SCRIPTSH_REPORT_FILE`, `0600` in `<state-dir>/reports/`, into which a v12 script writes its report query string (one line, no `?`); after the run it parses it with `url.ParseQuery`, keeps only `status`, `step`, `total`, `exit`, `seconds`, `os`, `drifted`, `unchecked`, `packages` (the first value of each), re-encodes them and `POST`s `/pull/<verified version>/runs` with its credential as the `Authorization` header. An empty file sends nothing; a failed post is logged | Any step could read the credential from its environment and act as the machine. Reports remain claims (C27), so a step rewriting the file gains nothing a step could not already say; the path comes from the verified version, never from the file |
| **G27** | Every command refuses a server that is not `https://`, unless `--insecure`; `localhost`, `127.0.0.0/8` and `::1` are always allowed. `agent install --insecure` writes `--insecure` into the unit | Tokens, scripts and signatures in clear text let anyone on the path substitute a key on first use (V3) or read a credential |
| **G28** | `agent install` requires `--public-key` or `--key-id` and prints the key id it installs: with `--key-id` the served key must have that id. The unit always carries `--public-key` | Installing is where a fleet is set up; trust on first use stays only in `agent run` and `pull`/`run` (V3, G4) |
| **G29** | `agent install --token-stdin` reads the machine token as the first line of stdin, trimmed; an empty line or empty stdin is refused. It replaces `SCRIPTSH_TOKEN` and the prompt for that run. On a server whose state already holds a credential it refuses, non-zero, with *this server is already connected as machine <id> (<name>); to move it, run: sudo scriptsh agent enroll --replace* and installs nothing. `agent install` checks for systemd (`/run/systemd/system` and `systemctl`) **before** enrolling, so a server it cannot install on never spends an enrolment | The installer (`GET /install.sh`, `script-sh/monolith` `FLEET_SPEC.md`) hands the token over a pipe from a shell builtin, so it is never in the argv or the environment of a process it starts. A token silently ignored would leave the onboarding screen waiting for a machine that never comes |
| **G30** | **Releases:** a `v*` tag runs `.github/workflows/release.yml` in two jobs. `build` (`contents: read` only) refuses a tag that is not `vMAJOR.MINOR.PATCH[-pre]` with a pre-release of at most 40 characters (what the API's `CLI_VERSION` accepts) or whose commit is not an ancestor of `origin/main`, then runs `make check`, `make dist` for linux amd64 and arm64 (`-trimpath`, the tag as `api.BuildVersion` through `-ldflags`, checked with `--version`) and `SHA256SUMS`, and uploads them. `publish` (`contents: write`, `id-token: write`, `attestations: write`) runs no repository code: it downloads the artifact, re-checks `SHA256SUMS`, attests the binaries (`actions/attest-build-provenance`) and creates the GitHub Release (a tag with `-` is a prerelease). Assets are `scriptsh-linux-<arch>`, the names the installer downloads. No platform key is in CI. **Repository setting to enable:** a tag ruleset on `v*` that only maintainers may create, and that forbids updating or deleting them | Test and module code never runs with the right to publish or attest; a tag on a branch cannot publish. The attestation is for people: the installer trusts only the SHA-256 the API pins, which an operator copies only after `gh attestation verify` (`script-sh/monolith` `DEPLOY_SPEC.md`) |

As built (signing v2): `internal/minisign` has `Verify` (G24) and `VerifyJob` (G25) over one shared
minisign reader; `internal/minisign/minisigntest` signs in the v2 formats for tests. The fixtures in
`internal/minisign/testdata` were made with a fixed test key through `minisigntest` while the
monolith's signer was being changed; they are to be regenerated with the monolith's `MinisignSigner`.

As built (jobs):

- `internal/agent/jobs.go`: `jobLoop` beside the playbook loops for an enrolled agent; `Pass` (`--once`)
  asks for a job once with `wait=0`, which is also what registers the machine as able to take jobs.
  Runs go through `executeWith`, the same mutex as following, with `SCRIPTSH_STATUS_FILE` in
  `<state-dir>/jobs/`; `progress` every 30 s from a goroutine stopped before `finish`.
- Verified live against `script-sh/monolith#60` on a throwaway database: an agent in Debian 12 enrolled,
  polled once, took an `apply` dispatched to `role=web` (steps `changed, changed, ran`), a second
  (`ok, ok, ran`), and after a hand `chmod` a `check` (`ok, drift, unchecked`, outcome `drift`, the mode
  left as it was). Running as a daemon with `--interval 10m`, it finished a dispatched job less than a
  second after the dispatch.
- Mutation-checked: the signed version not compared with the job's, a `429` treated as final, step
  lines not deduplicated, a lost lease ignored, a check run without `SCRIPTSH_CHECK`.

Out of scope for the agent: pushing playbook versions from the server (following still polls - a
`304` is cheap; jobs are the long poll), rolling updates across a fleet, a per-host identity other than one
machine token per server, Windows and non-systemd init systems (`agent run` itself works anywhere).

### Jobs without a version: inspect and reboot (`script-sh/monolith` `MACHINE_INSIGHT_PLAN.md` 2.2, 11.2)

- **Two signatures.** `apply` and `check` are verified as before (`script.sh-job 1`). `inspect` and
  `reboot` need `script.sh-job 2 ... version= params_sha256=...`: the claim carries `params` as a string,
  the agent checks `sha256(string)` against the signed hash and only then parses it, with unknown fields
  refused. A v1 signature never authorises a job without a version and a v2 one never a versioned job;
  the fixture `internal/minisign/testdata/job_v2.minisig` is made by the monolith's signer.
- **Inspections** (`internal/inspect`, advertised as capability `inspect`): `top_processes` (two samples a
  second apart), `process_tree`, `service_log`, `disk_usage`, `connections` (established TCP
  sockets from `/proc/net/tcp` and `tcp6`, loopback left out, split by whether this machine listens on
  the local port: `incoming` per peer and local port, `outgoing` per peer and remote port, plus the
  listening ports and the machine's own `addresses` (the non-loopback local ends of its sockets); no process names, at most 200 entries each). Each decodes its own struct with
  `DisallowUnknownFields`; a unit name must start with a letter or digit (never an option) and runs
  `journalctl` with an argument list, never a shell; every journal line is redacted (secret-looking
  assignments, URL credentials, long tokens) and cut to 1 000 characters before it is sent; a disk walk
  refuses relative, unclean and `..` paths and pseudo filesystems (`/proc`, `/sys`), does not cross devices
  and stops after 20 s. The result is at most 256 KiB and goes back as `finish {exit_code: 0, result}`.
  Not built yet: `listening_now`, `connections`, `boot_analysis`, `package_files` (an unknown name is
  finished with an error), and the live loop.
- **Reboot** (capability `reboot`): needs root and `systemctl` or `reboot`, else the job finishes with an
  error. The agent acknowledges with `finish {exit_code: 0, rebooting: true}` first, reboots two seconds
  later and takes no job for ten minutes; the server finishes the job when it sees another boot id.

## Live metrics

While a page watches a machine, the server holds a window (`live_until`, five minutes, renewed by the
page every minute). The agent learns of it three ways, whichever comes first: the heartbeat answer's
`live_until`, the `X-Scriptsh-Live-Until` header of an empty job poll (the page's request wakes that
poll at once, so the start does not wait for a heartbeat), and the answer to its own previous sample.
Inside the window it takes a fresh sample and posts it to `POST /agent/live {metrics}` every two
seconds, in the shape of the heartbeat's aggregate over exactly the two samples around the tick, so
the rates are those of the last interval. The server's answer is the only authority: `live_until:
null` (or a 401 or 404) ends the window at once, a later window extends it and never shortens it, and
a lost answer ends it by the clock. A 429 or a network error skips a tick. The sampler's ring keeps
serving the 30-second heartbeat meanwhile; nothing here changes its cadence.

## Running here, short ids (`.plans/BATCH_2026-11-27.md` step 2+3)

`scriptsh run <id>` is now the main way to run a playbook: one command that fetches, verifies, runs
and reports, with nothing in a header or an environment variable on the command line and no pipe.
`curl -fsSL <site>/r/<short id> | bash` remains only for public playbooks (`script-sh/monolith`
`FRONTEND_INTEGRATION.md`).

| # | Decision | Reason |
|---|---|---|
| **G31** | `scriptsh run ID` **without `-H`/`-f` runs on this machine**: `bash -s` with, on stdin, `unset SCRIPTSH_TOKEN SCRIPTSH_REPORT`, then `export` lines for `SCRIPTSH_CHECK`, `SCRIPTSH_STATUS_FILE`, `SCRIPTSH_REPORT_FILE` and the `-e`/`--env-file` variables, then the verified script. The child's environment drops `SCRIPTSH_TOKEN`, `SCRIPTSH_REPORT`, `SCRIPTSH_CHECK` and both `*_FILE` names. With hosts, `run` is the SSH mode of R1-R8 | The switches on stdin survive `sudo`'s environment reset, and a variable set in the shell that ran `scriptsh` cannot turn an apply into a check or hand the credential to a step |
| **G32** | `ID` may be a **short id** (`^[0-9A-Za-z]{8}$`, `script-sh/monolith` short ids). Signed in: `GET /api/v1/short-ids/{id}`; a version's short id continues as that version id, a playbook's as R1a with the playbook id, and G24 binds the signed script to that id. Not signed in, or a `404` from the resolve: `/pull/<short id>` and its signature directly, **unbound**: the signature must still verify with the pinned key, but which version the short id names is the server's answer; `-v` says so and prints the signed ids | `/pull` accepts short ids, so a machine credential or a pull token needs no API session; R1a still needs one for a playbook whose latest link is off |
| **G33** | The credential, in order: `SCRIPTSH_TOKEN` (C7), the pull token from `login`, and, **as root with an enrolled agent** (`/var/lib/scriptsh/agent.json` holding a credential), the machine's credential with the agent's pinned key - and its server, when neither `--server`, `SCRIPTSH_SERVER`, a session nor `config.json` names one. `-v` names the kind, never the value | A person runs as themselves; an enrolled server runs as the machine the Machines tab already shows, verified with the key installed with it (G28) |
| **G34** | **Reports** as G26: `SCRIPTSH_REPORT_FILE` and `SCRIPTSH_STATUS_FILE` are `0600` files in a `0700` temporary directory, removed after the run; the report's whitelisted keys are posted to `/pull/<verified version>/runs` with the credential as the `Authorization` header. `--no-report` sends nothing; an unverified script (`--no-verify`) is never reported, since it has no version to report against; a failed post is one warning line, not a failure | The script never sees the credential; the path comes from the verified signature, never from the file |
| **G35** | `--sudo` runs **the script**, not `scriptsh`, as `sudo -- bash -s` when the effective uid is not 0 (no-op as root). `sudo` asks for its password on the terminal as usual; the script still arrives on stdin and the report files stay the caller's | Re-executing `scriptsh` under `sudo` would either lose the person's credential (root's own config) or let root write into the person's credentials file. Fetching and verifying as the person and elevating only the verified bytes keeps both |
| **G36** | Without `-y/--yes`, `run` shows what will run - where (here, here as root, or the hosts), playbook, version and number, sha256, the verifying key, the mode, and each step's label read from the verified script - and asks `Run it? [y/N]` **when stdin is a terminal**. With stdin not a terminal it runs nothing and exits `7` with a one-line hint to pass `--yes`. This holds over SSH too | The script comes from the network, not from stdin, so nothing on a non-terminal stdin is a person agreeing; refusing is the only safe default. CI and cloud-init add `-y` once |
| **G37** | Output: `-v` adds the server, the credential kind, the verification details (key, signed playbook, version, number, sha256, compiler, whether the id is bound) and each step's status; `-q` prints nothing but errors and, on a failure, the last 20 lines of the script's output; `--json` prints one object on stdout - `mode`, `playbook`, `version`, `number`, `sha256`, `verified`, `result` (`ok`, `failed`, `clean`, `drift`), `exit_code`, `step`, `total`, `seconds`, `drifted`, `unchecked`, `steps` (`[{index, status, seconds}]`, the first line per step from the status file) and `reported` - with the script's own output on stderr; over SSH it is the same head with `hosts` (`[{host, result, exit_code, step, total, drifted, unchecked, seconds, problem, log}]`). `--dry-run` prints the verified script and runs nothing; with `--no-verify` it prints what was fetched, after the "verification is OFF" line. `-q`/`-v` and `--dry-run`/`--json` are exclusive. `pull` takes `-v` and `-q` | A CI step branches on the exit code and reads the JSON; a person reads the steps |
| **G38** | **Exit codes** of `run` and `pull`: `0` done, or clean in a check; `1` the script failed, or any other error; `3` drift in a check; `4` refused - the signature did not verify, the signed ids are not the asked one (G24), the key changed (V3), or the server does not sign; `5` the server does not serve the script to the caller (`4xx`: not found, private, revoked, rejected, awaiting approval, held, expired, used up); `6` unreachable, `429` or `5xx`; `7` not run (G36). Every error is one line, `scriptsh: <reason>`, with the server's `#` comment as the reason | `1` stays what R7 made it; the rest tell a script whether retrying (`6`), asking for access (`5`) or alarming (`4`) is the answer |
| **G39** | `publish` prints `scriptsh run <short id>` for the version it published (its version id from an API without short ids) | The line a person copies is the short one |
| **G40** | An enrolled agent heartbeats every **`--heartbeat`** (default 30 s, ±10 % jitter), independent of `--interval`; `agent install` writes the flag into the unit. Each beat says `protocol: 2`, `heartbeat_seconds`, `boot_id` (`/proc/sys/kernel/random/boot_id`), `boot_time` and `capabilities`, and carries `metrics` (`internal/metrics`: a sample every 5 s into a ring of 64; rates from the first and last sample of the window since the last accepted beat; a counter that went down restarts the window; the first beat has no rates). A `429` keeps the window for the next beat | Metrics every 5 minutes draw nothing and make a silent-machine alert fire on healthy hosts; the server's throttle is one beat per 20 s, so 30 s never loses a sample (`MACHINE_INSIGHT_PLAN` 2.0, 3.1) |
| **G41** | Facts schema 2 (failed services, listening sockets from `/proc/net/{tcp,tcp6,udp,udp6}` with no pid, users from `/etc/passwd` and `/etc/group`) is sent only after a `200` heartbeat answer with `facts_schema: 2`; a `204` or `422` drops the agent back to schema 1 on the next beat, so a rolled-back server never sees a document it refuses. Packages are re-collected only when the mtime or size of `/var/lib/dpkg/status` or `/lib/apk/db/installed` changed | An old server answers `204`, and a rejected heartbeat would leave the machine silent; at 30 s `dpkg-query` over every package on every beat is the dominant cost (`MACHINE_INSIGHT_PLAN` 2.1) |
| **G42** | The deep scan (`internal/inventory`, `MACHINE_INSIGHT_PLAN` 4.1) runs in its own goroutine, never inside a heartbeat: 60 s after start, every 6 h (±10 %), when a heartbeat answer says `scan: true`, and after every finished `apply` job. It sends one gzip document to `POST /api/v1/agent/inventory` (compressed at most 2 MiB, raw at most 8 MiB; a larger one is logged and not sent). Sections: `packages` (dpkg-query, apt, apk), `kernels`, `python`, `node`, `containers` and `images` (Docker's socket, `GET` only, a fixed field list: no `Env`, no mounts, label keys only), `reboot_required`; each section has 10 s and the scan 30 s, a section that fails is named in `errors` and a machine without Docker says nothing. Files a local user controls are opened `O_NOFOLLOW\|O_NONBLOCK`, must be regular, at most 64 KiB are read, the walk never follows a symlink, skips `.git`, `proc`, `sys`, `dev` and network mounts, and stops at 50 roots, 5 000 items per root and 20 000 in all (`truncated`). Commands run under `nice -n 10` and `ionice -c3` with `LC_ALL=C`. `--scan-root` (repeatable) replaces the default roots `/opt /srv /var/www /home/* /root`. A `404` or `405` marks the server as not taking inventories until it asks for one; a `429` retries after `Retry-After` | A local user can plant any file under `/home` and the agent reads it as root: a FIFO named `METADATA` would block forever, a link could leave the root. The scan after an apply lets a fix show within a minute; a server that does not know the endpoint must not be asked every 6 h |
| **G43** | The deep scan adds a `last_used` section (`MACHINE_INSIGHT_PLAN` 6.2) for the manually installed packages (`apt-mark showmanual`, `/etc/apk/world`) that no other installed package depends on, at most 300: per package the newest access time of its files under `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` and `/usr/lib/<package>` (at most 60 files, regular files only, `Lstat`, never followed), and whether one of them is a running executable (`/proc/*/exe`, ` (deleted)` stripped). A package something depends on is not a candidate: its first ten dependents are listed instead (`Depends` and `Pre-Depends` on apt; `D:` resolved through `p:` provides on apk, conflicts skipped). `atime_tracked` is false when the mount holding `/usr/bin` is `noatime` (the most specific mount wins), and then no access time is sent | `relatime` makes an access time coarse but never wrong in direction; `noatime` makes it a lie, so it is reported as unknown rather than as "never used". A dependency on a package is a reason to keep it, so it must be named, not scanned |

As built (running here): `internal/local` runs a verified script on this machine and reads its status
and report files; `internal/report` is the report parsing and posting shared with the agent (G21,
G26); `internal/cli/fetch.go` holds the credential order, the error classes and the exit codes.
Mutation-checked: verification bypassed (the tampered script then runs through an unbound short id),
`SCRIPTSH_CHECK` not set by `--check`, the token scrubbing (the `unset` line and the environment filter
together - each alone is enough, deliberately), the script's stdout on the JSON stream, the first
status line per step, the short-id resolve when signed in and its binding, the non-terminal refusal,
the report's `Authorization` header. Not verified live here: `--sudo` and the machine credential (no
root on the development machine), and a run against the dev stack's `/pull/<short id>`.

## Out of scope (phase 1)

Browser or device-flow sign-in, generating steps from a description, editing a playbook's
settings (access, tags, IP rules, listing), Windows, an inventory format with groups or
per-host variables, copying files to hosts, release packaging (Homebrew, .deb) - releases are
GitHub Releases only (G30).

## Layout

```
cmd/scriptsh/            main
internal/config/         paths, config.json, credentials.json, the lock
internal/api/            HTTP client, sessions and refresh (C2–C5), error decoding
internal/minisign/       signature verification (V2, G24, G25); minisigntest/ signs for tests
internal/pull/           signature + script fetch, pinning (V1, V3, V4)
internal/playbookfile/   the file format (A3)
internal/runner/         hosts, ssh, progress parsing, results (R1–R8)
internal/local/          a verified script run on this machine (G31, G34, G35)
internal/report/         run reports and step status lines, shared with the agent (G21, G26, G34)
internal/cli/            the commands
```

## Tests that must exist

- minisign: a signature made by the server's own adapter (a fixture from the monolith) verifies;
  one changed byte of the script, of the trusted comment, or a different key, is refused; a
  trusted comment whose sha256 is not the script's is refused; a job signature is not a script
  signature and the other way round.
- refresh: two concurrent refreshes against a fake server that refuses a retired token present
  the old token **once**; a refused refresh removes the session.
- runner, with a fake `ssh` on `PATH` that runs the command locally: the results and the exit code
  for ok, a failure at a step, drift, and unreachable; variables reach the script and never appear
  in the fake ssh's argv; `-j` bounds concurrency.
- playbook file: the short and long step forms give the same request; an unknown key is refused.
- run here: a script that fails verification never runs and is never printed, with `--yes`,
  `--dry-run` or both, by a short id or a version id; a non-terminal stdin without `--yes` runs
  nothing; `--check` sets `SCRIPTSH_CHECK=1` and nothing else does; `SCRIPTSH_TOKEN` and
  `SCRIPTSH_REPORT` never reach the script while the report carries the credential; `--json` is the
  only thing on stdout, with the first status line per step; a short id is resolved and bound when
  signed in, fetched as typed otherwise.
- live, against the dev stack: `login --code`, `publish` of a file, `run` against an `sshd`
  container, with the report visible in the playbook's Recent runs.
