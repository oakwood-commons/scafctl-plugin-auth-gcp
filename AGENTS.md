# AGENTS.md

Agent guide for `oakwood-commons/scafctl-plugin-auth-gcp`, a scafctl auth-handler plugin exposing the `gcp` auth handler.

## Commands

Repository tasks live in root `actions.yaml`. Run them with `scafctl run action <name>`:

~~~bash
scafctl run action build         # Build dist/scafctl-plugin-auth-gcp (CGO_ENABLED=0)
scafctl run action test          # Run unit tests with -race and -shuffle=on
scafctl run action test-cover    # Run tests with atomic coverage into cover/cover.out
scafctl run action format-check  # Fail if any Go file needs gofmt -s
scafctl run action lint          # Run golangci-lint run ./...
scafctl run action lint-fix      # Run golangci-lint run --fix ./...
scafctl run action bench         # Run benchmarks with memory allocation stats
scafctl run action clean         # Remove dist/, cover/, coverage.out
scafctl run action ci            # Full local gate: format-check, lint, test, build
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

To validate `examples/solution.yaml` against a locally built binary before publishing:

~~~bash
scafctl run action build
scafctl build plugin --force --name gcp --kind auth-handler --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-auth-gcp"
scafctl validate -f examples/solution.yaml
~~~

## Package Layout

- `cmd/scafctl-plugin-auth-gcp/main.go`: Plugin entrypoint calling `sdkplugin.ServeAuthHandler(&gcp.Plugin{})`.
- `internal/gcp/`: `gcp.Plugin` implementation of the scafctl `AuthHandlerPlugin` interface (`auth_handler.go`, `config.go`, `adc_flow.go`, `device_code_flow.go`, `gcloud_adc.go`, `impersonation.go`, `metadata.go`, `service_account.go`, `workload_identity.go`, `token.go`, `http.go`, `file.go`, `errors.go`, `mock.go`, and unit/coverage tests).
- `internal/clock/`: `Clock` interface and deterministic test clock (`clock.go`, `mock.go`, `clock_test.go`).
- `actions.yaml`: Root scafctl Solution defining local and CI tasks.
- `examples/solution.yaml`: Minimal example solution exercising the `gcp` auth handler.
- `.github/workflows/ci.yaml`: Calls `oakwood-commons/.github/.github/workflows/go-ci.yml@v1` (`DCO`, `Lint`, `Test`, `Validate`).
- `.github/workflows/release.yaml`: Calls `oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` (GoReleaser v2, Cosign signing, OCI catalog publish and index refresh via `GITHUB_TOKEN`).

## Key Invariants

- **Auth-handler contract coherence**: `GetAuthHandlers`, `ConfigureAuthHandler`, `Login`, `Logout`, `GetStatus`, `GetToken`, `ListCachedTokens`, `PurgeExpiredTokens`, `StopAuthHandler`, and `DetectAvailableFlows` must agree on `HandlerName` (`"gcp"`), advertised flows (`interactive`, `device_code`, `service_principal`, `workload_identity`, `metadata`, `gcloud_adc`), and advertised capabilities (`scopes_on_login`, `scopes_on_token_request`, `federated_token`, `callback_port`, `flow_override`).
- **Stateless per-RPC profile and settings isolation**: Honor `auth.ProfileFromContext(ctx)` and `sdkplugin.RequestSettingsFromContext(ctx)` without racing on mutable plugin-global config; coordinate per-profile credential mutations and refresh-grant consumption via `refreshLock` -> `profileLock` without holding `profileLock` across external HTTP or browser I/O.
- **Token and secret hygiene**: Never log raw access tokens, refresh tokens, client secrets, service account private keys, or assertions; isolate cached credentials by profile and source identity.
- **Formatting and lint**: Keep all Go code `gofmt -s` clean and pass `golangci-lint` (`.golangci.yml`) and `go mod tidy` with no diff.
- **Testing**: Write table-driven tests using `testify`, keep tests `-race`-clean, and maintain 70%+ coverage on new or changed code.

## Commits and PRs

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Every commit must include both DCO sign-off (`-s`) and a cryptographic signature (`-S`): `git commit -s -S`.
- Keep all code, comments, docs, and examples strictly public open-source content.
- Follow `REVIEW.md` for code review criteria.
