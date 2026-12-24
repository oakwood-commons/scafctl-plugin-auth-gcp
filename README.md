# scafctl-plugin-auth-gcp

Google Cloud Platform authentication handler plugin for scafctl.

## Supported Flows

| Flow | Description | Use Case |
|------|-------------|----------|
| `interactive` | Application Default Credentials (browser OAuth with PKCE) | Local developer workstations |
| `device_code` | OAuth 2.0 device authorization grant | Headless/CI environments |
| `metadata` | GCE metadata server | Workloads running on GCE/GKE/Cloud Run |
| `service_principal` | Service account key JWT assertion | CI/CD with service account JSON keys |
| `workload_identity` | Workload Identity Federation (STS token exchange) | Cross-cloud or OIDC-federated workloads |
| `gcloud_adc` | Reads gcloud's cached ADC credentials | Fallback when gcloud is already authenticated |

When no `--flow` flag is passed, login auto-detection checks `workload_identity`, `service_principal`, and `metadata` before defaulting to `interactive` browser OAuth; existing `gcloud` ADC credentials remain used as an ambient fallback when logged out or explicitly via `--flow gcloud-adc`.

Service account impersonation (`impersonateServiceAccount`) can be combined with any credential source above to mint short-lived tokens via the IAM Credentials API.

## Configuration

Configure `auth.gcp` in your scafctl `config.yaml`:

~~~yaml
auth:
  gcp:
    clientId: "YOUR_OAUTH_CLIENT_ID.apps.googleusercontent.com"
    clientSecret: "YOUR_OAUTH_CLIENT_SECRET"
    defaultScopes:
      - openid
      - email
      - profile
      - https://www.googleapis.com/auth/cloud-platform
    project: my-gcp-project
    impersonateServiceAccount: deploy@my-gcp-project.iam.gserviceaccount.com
    activeProfile: work
    profiles:
      work:
        project: work-gcp-project
        serviceAccountKeyFile: /path/to/work-sa.json
      personal:
        project: personal-gcp-project
~~~

Keys under `auth.gcp` (and `auth.gcp.profiles.<name>`):

| Key | Default | Notes |
|-----|---------|-------|
| `clientId` | Google public ADC client ID | OAuth 2.0 client ID for interactive and device-code flows |
| `clientSecret` | Google public ADC client secret | OAuth 2.0 client secret |
| `defaultScopes` | `openid`, `email`, `profile`, `https://www.googleapis.com/auth/cloud-platform` | Default OAuth scopes requested during login |
| `impersonateServiceAccount` | *(empty)* | Service account email to impersonate on token requests |
| `project` | *(empty)* | Default GCP project ID recorded in session metadata |
| `serviceAccountKeyFile` | *(empty)* | Path to service account JSON key; takes precedence over `GOOGLE_APPLICATION_CREDENTIALS` |
| `externalAccountFile` | *(empty)* | Path to Workload Identity Federation JSON config; takes precedence over `GOOGLE_EXTERNAL_ACCOUNT` |
| `httpClient` | 30s timeout, 3 retries, cache off | Optional HTTP client overrides (`timeout`, `retryMax`, `enableCircuitBreaker`, etc.) |

### Environment Variables

| Variable | Description |
|----------|-------------|
| `GOOGLE_EXTERNAL_ACCOUNT` | Path to Workload Identity Federation external account JSON file |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to service account key JSON file (or `authorized_user` gcloud ADC JSON file) |
| `CLOUDSDK_CONFIG` | Custom gcloud configuration directory for `gcloud_adc` discovery |
| `GCE_METADATA_HOST` | Loopback/metadata override for the GCE metadata server |
| `BROWSER` | Preferred browser executable or fallback list for interactive login when `--browser` is not passed |

## Security Note

The `metadata` flow communicates with the GCE metadata server at
`169.254.169.254`. This uses a dedicated `net/http` client (not `httpc`)
because httpc's SSRF protection blocks link-local addresses by design.
The metadata client is hardcoded to only contact the metadata IP and
includes the required `Metadata-Flavor: Google` header.

## Names

This plugin uses the following names across different surfaces:

| Surface | Value |
|---------|-------|
| Repository | `scafctl-plugin-auth-gcp` |
| Go module | `github.com/oakwood-commons/scafctl-plugin-auth-gcp` |
| Binary | `scafctl-plugin-auth-gcp` |
| Handler name | `gcp` |
| Catalog artifact | `gcp` |

The **handler name** is what users reference in solutions (`authProvider: gcp`).
It comes from the RPC contract (`GetAuthHandlers`), not from the binary filename.

## Installation

~~~bash
# Build from source using scafctl actions.yaml
scafctl run action build

# Or download from releases
gh release download --repo oakwood-commons/scafctl-plugin-auth-gcp
~~~

## Usage

Register this plugin in your scafctl configuration, then use
the **gcp** auth handler:

~~~bash
# Interactive browser login (default)
scafctl auth login gcp

# Login to a named profile
scafctl auth login gcp --profile work

# Open a specific browser for interactive login
scafctl auth login gcp --flow interactive --browser chrome

# Pin the localhost OAuth callback port (e.g. for SSH port forwarding)
scafctl auth login gcp --flow interactive --callback-port 8400

# Authenticate explicitly using existing gcloud application default credentials
scafctl auth login gcp --flow gcloud-adc

# Request additional OAuth scopes at login (for example, Google Drive API)
scafctl auth login gcp --force \
  --scope openid --scope email --scope profile \
  --scope https://www.googleapis.com/auth/cloud-platform \
  --scope https://www.googleapis.com/auth/drive
~~~

On `interactive` and `device_code` logins (and explicit `--scope` `gcloud_adc` logins), the handler verifies that Google's token response grants every requested scope (normalizing short OIDC `email`/`profile` aliases) and records the verified granted scopes. On direct user token requests (`impersonateServiceAccount` unset), `GetToken` verifies that the session's verified granted scopes cover all requested scopes (`https://www.googleapis.com/auth/cloud-platform` also satisfies `https://www.googleapis.com/auth/cloud-platform.read-only`), failing fast with profile-aware re-authentication guidance when a scope is missing or unverified. When `impersonateServiceAccount` is configured, the user token acts only as the IAM Credentials source token and does not need to hold the target service account's requested scope directly.

### Interactive OAuth Callback Pages

During `interactive` browser login, the localhost callback server uses deferred completion (`oauth.WithDeferredCompletion`) and renders host-supplied Blueprint HTML pages (`ProviderConfig.AuthCallbackPages` passed via `ConfigureAuthHandler`) when configured, falling back to `oauth-helpers` built-in dark-mode cards with strict `Content-Security-Policy` headers otherwise:

- **HTTP `200 OK`** (`SuccessHTML`): rendered only after authorization code exchange, granted-scope verification, ID token/claims verification, and credential persistence all succeed.
- **HTTP `503 Service Unavailable`** (`FailureHTML`): rendered when post-callback token exchange, granted-scope verification (partial OAuth consent), claims validation, context cancellation, or credential storage fails, without clobbering any previously authenticated session.
- **HTTP `400 Bad Request` / `403 Forbidden`** (`FailureHTML`): rendered on direct OAuth authorization errors or mismatched OAuth `state` parameters.

Once authenticated, reference the handler in HTTP requests (see [examples/solution.yaml](examples/solution.yaml)). When using default public ADC user credentials without service-account impersonation (`impersonateServiceAccount`), Google Cloud APIs such as Cloud Resource Manager require an `X-Goog-User-Project` quota project header -- pass `-r quotaProject=my-gcp-project`, or omit it when using service-account impersonation, a service-account key, Workload Identity Federation, or GCE metadata:

~~~yaml
resolvers:
  quotaProject:
    description: "Optional GCP quota project ID sent as X-Goog-User-Project"
    type: string
    resolve:
      with:
        - provider: parameter
          inputs:
            key: quotaProject
            type: string
            default: ""
    transform:
      with:
        - provider: cel
          inputs:
            expression: "__self.trim()"
  projects:
    resolve:
      with:
        - provider: http
          inputs:
            url: https://cloudresourcemanager.googleapis.com/v3/projects:search
            authProvider: gcp
            scope: https://www.googleapis.com/auth/cloud-platform.read-only
            headers:
              expr: '_.quotaProject != "" ? {"X-Goog-User-Project": _.quotaProject} : {}'
~~~

## Development

Tasks are defined in [actions.yaml](actions.yaml) and executed with `scafctl`:

~~~bash
# Run tests (with race detector)
scafctl run action test

# Run tests with coverage
scafctl run action test-cover

# Check formatting (gofmt -s)
scafctl run action format-check

# Run benchmarks
scafctl run action bench

# Run linter
scafctl run action lint

# Build plugin binary
scafctl run action build

# Full local CI pipeline (format-check, lint, test, build)
scafctl run action ci
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

## Release

### Publishing to a catalog

A tagged release publishes both the multi-platform plugin OCI artifact and
refreshes the shared catalog index:

~~~bash
# Publish the plugin artifact
scafctl catalog push auth-handler gcp@1.0.0 --catalog oci://ghcr.io/<REGISTRY_OWNER>

# Refresh the catalog index so the plugin is discoverable
scafctl catalog index push --catalog oci://ghcr.io/<REGISTRY_OWNER>
~~~

Both steps are required. Publishing the artifact alone does not make the
plugin appear in catalog listings.

### CI release workflow

`.github/workflows/release.yaml` delegates to the shared
`oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` workflow on
`v*` tags. It verifies tests, builds six platform archives with GoReleaser v2,
generates archive SBOMs, signs release checksums and OCI artifacts with keyless
Cosign, pushes the catalog artifact, and refreshes the shared catalog index.

### Required permissions

No static publishing PAT is required. The release workflow uses the job-scoped
`GITHUB_TOKEN` with `contents: write`, `packages: write`, and `id-token: write`
(relying on the repository's Actions write grant on the shared catalog-index
package).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache-2.0 -- see [LICENSE](LICENSE) for details.
