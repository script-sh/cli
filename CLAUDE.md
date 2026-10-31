# CLAUDE.md

`scriptsh`, the command-line client of script.sh. The API it talks to and every contract it relies
on live in `script-sh/monolith` (`docs/`, `docs/openapi.json`); what this repository decides is in
`docs/CLI_SPEC.md` (C, V, R, A decisions; G for the agent). Read the spec before changing behaviour, and change the
spec with it.

## Commands

```
make build   # bin/scriptsh
make check   # vet, tests with -race, gofmt  ← run before considering work done
make dist    # static binaries for linux and darwin, amd64 and arm64
```

## Rules

- Go, standard library first; dependencies are cobra, x/crypto (BLAKE2b), x/term, x/sys, yaml.v3.
  `CGO_ENABLED=0`: one static binary.
- No comments in code: names and structure carry the meaning.
- Never run anything that failed signature verification, never log or print a token, and never put
  a variable's value on a remote command line (R4).
- Credentials are written only under the `flock` in `internal/config/lock.go`, re-read after the
  lock is taken (C4): refresh tokens rotate with replay detection on the server.
- Tests are few and aimed at ways the code can be silently wrong; `internal/runner` uses the fake
  `ssh` in `testdata/`. A new behaviour gets a test that fails without it.
- Signature fixtures in `internal/minisign/testdata` are made by the monolith's own
  `MinisignSigner`, so the two sides cannot drift apart unnoticed.
