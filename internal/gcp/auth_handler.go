// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

// Package gcp implements the GCP auth handler plugin for scafctl.
package gcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/oakwood-commons/httpc"
	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"

	"github.com/oakwood-commons/scafctl-plugin-auth-gcp/internal/clock"
)

const (
	// HandlerName is the unique identifier for this auth handler.
	HandlerName = "gcp"

	// HandlerDisplayName is the human-readable name for the handler.
	HandlerDisplayName = "Google Cloud Platform"

	// Version is the auth handler version.
	Version = "0.1.0"

	secretKeyBase            = "scafctl.auth.gcp" //nolint:gosec // key namespace, not a credential
	secretSuffixRefreshToken = "refresh_token"
	secretSuffixMetadata     = "metadata"
	secretSuffixTokenPrefix  = "token."

	// SecretKeyRefreshToken is the secret key for storing the default-profile refresh token.
	SecretKeyRefreshToken = secretKeyBase + "." + secretSuffixRefreshToken //nolint:gosec // key name, not a credential

	// SecretKeyMetadata is the secret key for storing default-profile token metadata.
	SecretKeyMetadata = secretKeyBase + "." + secretSuffixMetadata //nolint:gosec // key name, not a credential

	// SecretKeyTokenPrefix is the prefix for default-profile cached access tokens.
	SecretKeyTokenPrefix = secretKeyBase + "." + secretSuffixTokenPrefix //nolint:gosec // key prefix, not a credential

	// DefaultTimeout is the default timeout for browser OAuth flow.
	DefaultTimeout = 5 * time.Minute

	// DefaultMinValidFor is the minimum remaining validity for a cached token.
	DefaultMinValidFor = 5 * time.Minute

	// maxStatusSessionAttempts bounds retries when stored session metadata changes concurrently.
	maxStatusSessionAttempts = 2
)

// BrowserOpenFunc is the signature for a function that opens a URL in the browser.
type BrowserOpenFunc func(ctx context.Context, url string) error

var _ sdkplugin.AuthHandlerPlugin = (*Plugin)(nil)

// Plugin implements the scafctl AuthHandlerPlugin interface.
type Plugin struct {
	mu               sync.RWMutex
	cfg              sdkplugin.ProviderConfig
	config           *Config
	httpClient       HTTPClient
	clock            clock.Clock
	cachedHostClient *sdkplugin.HostServiceClient
	openBrowser      BrowserOpenFunc

	profileLocks   sync.Map
	refreshLocks   sync.Map
	cleanupTimeout time.Duration

	clientCacheMu   sync.Mutex
	clientCacheSize int
	baseLogger      logr.Logger
	initHTTPKey     effectiveHTTPConfigKey
	hasInitHTTPKey  bool
	httpClientCache *boundedClientCache[effectiveHTTPConfigKey, *DefaultHTTPClient]
}

// profileLock returns the profile-scoped RWMutex coordinating in-process
// credential reads, commits, rotations, and logouts without blocking other
// profiles or holding locks across external HTTP/browser I/O.
func (p *Plugin) profileLock(ctx context.Context) *sync.RWMutex {
	profile := auth.ProfileFromContext(ctx)
	if v, ok := p.profileLocks.Load(profile); ok {
		return v.(*sync.RWMutex)
	}
	mu := &sync.RWMutex{}
	actual, _ := p.profileLocks.LoadOrStore(profile, mu)
	return actual.(*sync.RWMutex)
}

// acquireRefreshLock serializes refresh-token grant consumption per profile
// across mintToken and validateStoredRefreshToken without holding profileLock
// during HTTP requests. Lock acquisition order is always refreshLock -> profileLock.
func (p *Plugin) acquireRefreshLock(ctx context.Context) (func(), error) {
	profile := auth.ProfileFromContext(ctx)
	var ch chan struct{}
	if v, ok := p.refreshLocks.Load(profile); ok {
		ch = v.(chan struct{})
	} else {
		candidate := make(chan struct{}, 1)
		actual, _ := p.refreshLocks.LoadOrStore(profile, candidate)
		ch = actual.(chan struct{})
	}
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type resolvedConfigKeyType struct{}

func withResolvedConfig(ctx context.Context, cfg *Config) context.Context {
	return context.WithValue(ctx, resolvedConfigKeyType{}, cfg)
}

func resolvedConfigFromContext(ctx context.Context) (*Config, bool) {
	cfg, ok := ctx.Value(resolvedConfigKeyType{}).(*Config)
	return cfg, ok && cfg != nil
}

func attachRequestSettings(ctx context.Context, reqSettings map[string]json.RawMessage) context.Context {
	if _, ok := sdkplugin.RequestSettingsFromContext(ctx); !ok && reqSettings != nil {
		return sdkplugin.WithRequestSettings(ctx, reqSettings)
	}
	return ctx
}

func (p *Plugin) baseConfig() *Config {
	p.mu.RLock()
	cfg := p.config
	p.mu.RUnlock()
	if cfg != nil {
		return cfg
	}
	return DefaultConfig()
}

func extractHandlerSettingsJSON(settings map[string]json.RawMessage) ([]byte, error) {
	if nested, hasHandler := settings[HandlerName]; hasHandler {
		if !bytes.Equal(bytes.TrimSpace(nested), []byte("null")) {
			return nested, nil
		}
		return nil, nil
	}
	if len(settings) > 0 {
		raw, err := json.Marshal(settings)
		if err != nil {
			return nil, fmt.Errorf("failed to encode request settings: %w", err)
		}
		return raw, nil
	}
	return nil, nil
}

// effectiveConfig returns the handler Config for ctx: per-RPC request settings
// from RequestSettingsFromContext(ctx) when present, falling back to the
// ConfigureAuthHandler config without mutating p.config.
func (p *Plugin) effectiveConfig(ctx context.Context) (*Config, error) {
	if cfg, ok := resolvedConfigFromContext(ctx); ok {
		return cfg, nil
	}
	if settings, ok := sdkplugin.RequestSettingsFromContext(ctx); ok {
		raw, err := extractHandlerSettingsJSON(settings)
		if err != nil {
			return nil, err
		}
		return parseHandlerConfig(raw)
	}
	return p.baseConfig(), nil
}

func pickHTTPLogger(ctx context.Context, baseLogger logr.Logger) logr.Logger {
	if baseLogger.GetSink() != nil {
		return baseLogger.V(5)
	}
	return logr.FromContextOrDiscard(ctx).V(5)
}

func (p *Plugin) ensureHTTPClientCacheLocked() *boundedClientCache[effectiveHTTPConfigKey, *DefaultHTTPClient] {
	if p.httpClientCache == nil {
		p.httpClientCache = newBoundedClientCache[effectiveHTTPConfigKey, *DefaultHTTPClient](p.clientCacheSize)
	}
	return p.httpClientCache
}

func (p *Plugin) httpClientForConfig(ctx context.Context, cfg *Config) (HTTPClient, error) {
	var appCfg *httpc.AppConfig
	if cfg != nil {
		appCfg = cfg.HTTPClient
	}

	key, clientCfg, err := resolveEffectiveHTTPConfig(appCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP client from httpClient config: %w", err)
	}

	for {
		p.clientCacheMu.Lock()
		curHTTP := p.httpClient
		hasInit := p.hasInitHTTPKey
		initKey := p.initHTTPKey
		baseLgr := p.baseLogger
		if curHTTP != nil {
			if _, isDefault := curHTTP.(*DefaultHTTPClient); !isDefault {
				p.clientCacheMu.Unlock()
				return curHTTP, nil
			}
			if hasInit && key == initKey {
				p.clientCacheMu.Unlock()
				return curHTTP, nil
			}
		}
		cache := p.ensureHTTPClientCacheLocked()
		p.clientCacheMu.Unlock()

		client, ok := cache.GetOrCreate(key, func() *DefaultHTTPClient {
			return newDefaultHTTPClientFromResolved(clientCfg, pickHTTPLogger(ctx, baseLgr))
		})
		if ok {
			return client, nil
		}

		p.clientCacheMu.Lock()
		hasReplacementCache := p.httpClientCache != nil && p.httpClientCache != cache
		p.clientCacheMu.Unlock()
		if !hasReplacementCache {
			return nil, fmt.Errorf("HTTP client cache closed during request")
		}
	}
}

func (p *Plugin) closeHTTPClients() {
	p.clientCacheMu.Lock()
	httpCache := p.httpClientCache
	curHTTP := p.httpClient
	p.httpClientCache = nil
	if _, isDefault := curHTTP.(*DefaultHTTPClient); isDefault {
		p.httpClient = nil
		p.hasInitHTTPKey = false
	}
	p.clientCacheMu.Unlock()

	if httpCache != nil {
		httpCache.CloseAll()
	}
	if defHTTP, ok := curHTTP.(*DefaultHTTPClient); ok {
		_ = defHTTP.Close()
	}
}

// GetAuthHandlers returns the list of auth handlers exposed by this plugin.
//
//nolint:revive // ctx required by interface
func (p *Plugin) GetAuthHandlers(_ context.Context) ([]sdkplugin.AuthHandlerInfo, error) {
	return []sdkplugin.AuthHandlerInfo{
		{
			Name:        HandlerName,
			DisplayName: HandlerDisplayName,
			Flows: []auth.Flow{
				auth.FlowInteractive,
				auth.FlowDeviceCode,
				auth.FlowServicePrincipal,
				auth.FlowWorkloadIdentity,
				auth.FlowMetadata,
				auth.FlowGcloudADC,
			},
			Capabilities: []auth.Capability{
				auth.CapScopesOnLogin,
				auth.CapScopesOnTokenRequest,
				auth.CapFederatedToken,
				auth.CapCallbackPort,
				auth.CapFlowOverride,
			},
		},
	}, nil
}

// ConfigureAuthHandler stores host-side configuration and initializes the handler.
func (p *Plugin) ConfigureAuthHandler(ctx context.Context, handlerName string, cfg sdkplugin.ProviderConfig) error {
	if handlerName != HandlerName {
		return fmt.Errorf("unknown handler: %s", handlerName)
	}

	rawSettings, err := extractHandlerSettingsJSON(cfg.Settings)
	if err != nil {
		return err
	}

	parsedCfg, err := parseHandlerConfig(rawSettings)
	if err != nil {
		return err
	}

	initKey, initClientCfg, err := resolveEffectiveHTTPConfig(parsedCfg.HTTPClient)
	if err != nil {
		return fmt.Errorf("failed to build HTTP client from httpClient config: %w", err)
	}

	baseLgr := logr.FromContextOrDiscard(ctx)
	httpLogger := baseLgr.V(5) // high verbosity for auth HTTP

	p.clientCacheMu.Lock()
	needHTTP := p.httpClient == nil
	if !needHTTP {
		_, needHTTP = p.httpClient.(*DefaultHTTPClient)
	}
	p.clientCacheMu.Unlock()

	var nextHTTP *DefaultHTTPClient
	if needHTTP {
		nextHTTP = newDefaultHTTPClientFromResolved(initClientCfg, httpLogger)
	}

	p.mu.Lock()
	p.cfg = cfg
	p.config = parsedCfg
	if p.clock == nil {
		p.clock = clock.Real{}
	}
	p.cachedHostClient = sdkplugin.HostClientFromContext(ctx)
	if p.openBrowser == nil {
		p.openBrowser = defaultBrowserOpener
	}
	p.mu.Unlock()

	var prevHTTP *DefaultHTTPClient
	p.clientCacheMu.Lock()
	if nextHTTP != nil {
		if defHTTP, isDefault := p.httpClient.(*DefaultHTTPClient); isDefault {
			prevHTTP = defHTTP
		}
		if p.httpClient == nil || prevHTTP != nil {
			p.httpClient = nextHTTP
		} else {
			prevHTTP = nextHTTP
		}
	}
	oldHTTPCache := p.httpClientCache
	p.baseLogger = baseLgr
	p.initHTTPKey = initKey
	p.hasInitHTTPKey = true
	p.httpClientCache = newBoundedClientCache[effectiveHTTPConfigKey, *DefaultHTTPClient](p.clientCacheSize)
	p.clientCacheMu.Unlock()

	if oldHTTPCache != nil {
		oldHTTPCache.CloseAll()
	}
	if prevHTTP != nil {
		_ = prevHTTP.Close()
	}

	return nil
}

// Login performs the authentication flow.
//
// Flow selection precedence:
//  1. WorkloadIdentity -- highest priority when configured or env credentials exist
//  2. ServicePrincipal -- when serviceAccountKeyFile or GOOGLE_APPLICATION_CREDENTIALS is set
//  3. Metadata -- when running on GCE/GKE
//  4. DeviceCode -- when explicitly requested
//  5. GcloudADC -- when explicitly requested
//  6. Interactive (ADC browser OAuth) -- default
func (p *Plugin) Login(ctx context.Context, handlerName string, req sdkplugin.LoginRequest, deviceCodeCb func(sdkplugin.DeviceCodePrompt)) (*sdkplugin.LoginResponse, error) {
	if handlerName != HandlerName {
		return nil, fmt.Errorf("unknown handler: %s", handlerName)
	}

	ctx = attachRequestSettings(ctx, req.Settings)
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	switch req.Flow { //nolint:exhaustive // "" auto-detects; default falls back to interactive
	case auth.FlowWorkloadIdentity:
		return p.workloadIdentityLogin(ctx, req)
	case auth.FlowServicePrincipal:
		return p.serviceAccountLogin(ctx, req)
	case auth.FlowMetadata:
		return p.metadataLogin(ctx, req)
	case auth.FlowDeviceCode:
		return p.deviceCodeLogin(ctx, req, deviceCodeCb)
	case auth.FlowGcloudADC:
		return p.gcloudADCLogin(ctx, req)
	case "":
		if _, wiErr := p.getExternalAccountConfigForConfig(cfg); wiErr == nil {
			return p.workloadIdentityLogin(ctx, req)
		} else if !errors.Is(wiErr, ErrNoWorkloadIdentityConfigured) {
			return nil, fmt.Errorf("workload identity credentials error: %w", wiErr)
		}

		if _, saErr := p.getServiceAccountKeyForConfig(cfg); saErr == nil {
			return p.serviceAccountLogin(ctx, req)
		} else if !errors.Is(saErr, ErrNoServiceAccountConfigured) {
			return nil, fmt.Errorf("service account credentials error: %w", saErr)
		}

		if p.isMetadataServerAvailable(ctx) {
			return p.metadataLogin(ctx, req)
		}
	}

	// Default to ADC (native browser OAuth)
	return p.adcLogin(ctx, req, deviceCodeCb)
}

// Logout revokes the current session for the target profile.
func (p *Plugin) Logout(ctx context.Context, handlerName string, _ sdkplugin.LogoutRequest) error {
	if handlerName != HandlerName {
		return fmt.Errorf("unknown handler: %s", handlerName)
	}
	return p.logoutInternal(ctx)
}

// logoutRevokeTimeout bounds best-effort Google refresh-token revocation during
// Logout so an unreachable revocation endpoint cannot stall Logout indefinitely.
const logoutRevokeTimeout = 10 * time.Second

// logoutInternal clears stored credentials and cached tokens for ctx's profile.
func (p *Plugin) logoutInternal(ctx context.Context) error {
	lgr := logr.FromContextOrDiscard(ctx)
	lgr.V(1).Info("logging out", "handler", HandlerName)

	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return fmt.Errorf("host service not available")
	}

	metadataKey := p.secretKey(ctx, secretSuffixMetadata)
	legacyKey := p.secretKey(ctx, secretSuffixRefreshToken)

	mu := p.profileLock(ctx)

	// Snapshot active session state and refresh token under read lock so network
	// revocation runs unlocked without racing a concurrent replacement Login.
	mu.RLock()
	beforeMetaRaw, beforeHadMeta, beforeMetaErr := hostClient.GetSecret(ctx, metadataKey)
	if beforeMetaErr != nil {
		mu.RUnlock()
		return fmt.Errorf("reading session metadata for logout: %w", beforeMetaErr)
	}
	beforeLegacyRT, beforeHadLegacyRT, beforeLegacyErr := hostClient.GetSecret(ctx, legacyKey)
	if beforeLegacyErr != nil {
		mu.RUnlock()
		return fmt.Errorf("reading refresh token for logout: %w", beforeLegacyErr)
	}

	var rt string
	if beforeHadMeta {
		if _, inspectedRT, hasRefresh, inspectErr := p.inspectStoredMetadataAndRefreshUnlocked(ctx); inspectErr == nil && hasRefresh {
			rt = inspectedRT
		} else if errors.Is(inspectErr, errLegacyMetadata) {
			rt = p.inspectLegacyRefreshTokenForLogout(ctx, hostClient, beforeMetaRaw, beforeLegacyRT, beforeHadLegacyRT)
		}
	} else if beforeHadLegacyRT {
		rt = beforeLegacyRT
	}
	mu.RUnlock()

	if rt != "" {
		revokeCtx, cancel := context.WithTimeout(ctx, logoutRevokeTimeout)
		err := p.revokeRefreshTokenValue(revokeCtx, rt)
		cancel()
		if err != nil {
			lgr.V(1).Info("failed to revoke refresh token (may not exist)", "error", err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	// Verify stored session state still matches our pre-revocation snapshot;
	// abort deletion on reread errors or when a replacement Login committed.
	curMetaRaw, curHadMeta, curMetaErr := hostClient.GetSecret(ctx, metadataKey)
	if curMetaErr != nil {
		return fmt.Errorf("verifying session metadata before logout delete: %w", curMetaErr)
	}

	if !beforeHadMeta {
		if curHadMeta {
			return nil
		}
		curLegacyRT, curHadLegacyRT, curLegacyErr := hostClient.GetSecret(ctx, legacyKey)
		if curLegacyErr != nil {
			return fmt.Errorf("verifying refresh token before logout delete: %w", curLegacyErr)
		}
		if (!beforeHadLegacyRT && curHadLegacyRT) || (beforeHadLegacyRT && curHadLegacyRT && curLegacyRT != beforeLegacyRT) {
			return nil
		}
	} else {
		if !curHadMeta {
			return nil
		}
		var beforeMeta, curMeta auth.HandlerMetadata
		beforeParseErr := json.Unmarshal([]byte(beforeMetaRaw), &beforeMeta)
		curParseErr := json.Unmarshal([]byte(curMetaRaw), &curMeta)
		if beforeParseErr == nil && curParseErr == nil && beforeMeta.SessionID != "" {
			if curMeta.SessionID != beforeMeta.SessionID {
				return nil
			}
		} else if curMetaRaw != beforeMetaRaw {
			return nil
		}
	}

	p.logoutLocked(ctx, hostClient)
	return nil
}

// logoutIfSessionMatches clears stored credentials only when the stored
// session metadata can be read and parsed and its SessionID still matches
// expectedSessionID. Returning without deleting on GetSecret errors, absent
// metadata, or parse failures ensures a transient read error during an old
// refresh's invalid_grant cannot wipe a newer session.
func (p *Plugin) logoutIfSessionMatches(ctx context.Context, expectedSessionID string) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	metaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
	if err != nil || !found || metaRaw == "" {
		return
	}
	curMeta, parseErr := p.parseMetadata(ctx, metaRaw)
	if parseErr != nil || curMeta.SessionID != expectedSessionID {
		return
	}

	p.logoutLocked(ctx, hostClient)
}

// logoutIfRefreshRevisionMatches clears stored credentials on refresh-grant
// invalidation only when both SessionID and the refresh-token revision/hash
// (or legacy refresh token) still match the invalidated grant.
func (p *Plugin) logoutIfRefreshRevisionMatches(ctx context.Context, expectedSessionID, expectedRevID, expectedHash, expectedRefreshToken string) {
	expectedMeta := &auth.HandlerMetadata{SessionID: expectedSessionID}
	if expectedRevID != "" {
		setMetaString(expectedMeta, metaKeyRefreshTokenID, expectedRevID)
	}
	if expectedHash != "" {
		setMetaString(expectedMeta, metaKeyRefreshTokenHash, expectedHash)
	}
	_ = p.logoutIfRefreshRevisionMatchesOrChanged(ctx, expectedMeta, expectedRefreshToken)
}

// logoutIfRefreshRevisionMatchesOrChanged clears stored credentials when the
// stored session and refresh-token revision still match expectedMeta, or returns
// true when the stored session was concurrently replaced, deleted, or modified.
func (p *Plugin) logoutIfRefreshRevisionMatchesOrChanged(ctx context.Context, expectedMeta *auth.HandlerMetadata, expectedRefreshToken string) bool {
	if expectedMeta == nil {
		return true
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return false
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	metaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
	if err != nil {
		return false
	}
	if !found || metaRaw == "" {
		return true
	}
	curMeta, parseErr := p.parseMetadata(ctx, metaRaw)
	if parseErr != nil {
		return true
	}
	expectedRevID := expectedMeta.MetaString(metaKeyRefreshTokenID)
	expectedHash := expectedMeta.MetaString(metaKeyRefreshTokenHash)
	sessionMatched := curMeta.SessionID == expectedMeta.SessionID
	if expectedMeta.LastLoginFlow != "" {
		sessionMatched = sameMetadataSession(expectedMeta, curMeta)
	}
	if !sessionMatched ||
		metaBool(curMeta, metaKeyNoRefreshToken) ||
		curMeta.MetaString(metaKeyRefreshTokenID) != expectedRevID ||
		curMeta.MetaString(metaKeyRefreshTokenHash) != expectedHash {
		return true
	}
	if expectedRevID == "" && expectedHash == "" && expectedRefreshToken != "" {
		legacyRT, legacyFound, legacyErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixRefreshToken))
		if legacyErr != nil {
			return false
		}
		if !legacyFound || legacyRT != expectedRefreshToken {
			return true
		}
	}

	cleanupCtx, cleanupCancel := p.newCleanupContext(ctx)
	defer cleanupCancel()
	p.logoutLocked(cleanupCtx, hostClient)
	return false
}

func (p *Plugin) logoutLocked(ctx context.Context, hostClient *sdkplugin.HostServiceClient) {
	lgr := logr.FromContextOrDiscard(ctx)

	// Clear all cached tokens for this profile
	cacheClearWithPrefix(ctx, lgr, hostClient, p.tokenCachePrefix(ctx))

	// Delete versioned refresh tokens and legacy refresh token for this profile
	refreshKey := p.secretKey(ctx, secretSuffixRefreshToken)
	cacheClearWithPrefix(ctx, lgr, hostClient, refreshKey+".")
	if err := hostClient.DeleteSecret(ctx, refreshKey); err != nil {
		lgr.V(1).Info("failed to delete refresh token (may not exist)", "error", err)
	}

	// Delete metadata for this profile
	if err := hostClient.DeleteSecret(ctx, p.secretKey(ctx, secretSuffixMetadata)); err != nil {
		lgr.V(1).Info("failed to delete metadata (may not exist)", "error", err)
	}
}

// GetStatus returns the current authentication status without deleting
// credentials or populating the access-token cache; if Google rotates the
// refresh grant during validation, the replacement refresh token is persisted.
func (p *Plugin) GetStatus(ctx context.Context, handlerName string, req sdkplugin.StatusRequest) (*auth.Status, error) {
	if handlerName != HandlerName {
		return nil, fmt.Errorf("unknown handler: %s", handlerName)
	}

	ctx = attachRequestSettings(ctx, req.Settings)
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	// 1. Workload identity credentials (highest priority; fail closed on invalid explicit/configured file)
	if extCfg, wiErr := p.getExternalAccountConfigForConfig(cfg); wiErr == nil {
		return p.workloadIdentityStatusFromParsed(cfg, extCfg), nil
	} else if !errors.Is(wiErr, ErrNoWorkloadIdentityConfigured) {
		return &auth.Status{
			Authenticated: false,
			Flow:          auth.FlowWorkloadIdentity,
			Reason:        wiErr.Error(),
		}, nil
	}

	// 2. Service account credentials (fail closed on invalid explicit/configured file)
	if saKey, saErr := p.getServiceAccountKeyForConfig(cfg); saErr == nil {
		return p.serviceAccountStatusFromKey(cfg, saKey), nil
	} else if !errors.Is(saErr, ErrNoServiceAccountConfigured) {
		return &auth.Status{
			Authenticated: false,
			Flow:          auth.FlowServicePrincipal,
			Reason:        saErr.Error(),
		}, nil
	}

	// 3. Stored credentials in this profile
	for attempt := range maxStatusSessionAttempts {
		metadata, _, hasRefresh, credErr := p.inspectStoredMetadataAndRefresh(ctx)
		if credErr != nil {
			if errors.Is(credErr, context.Canceled) || errors.Is(credErr, context.DeadlineExceeded) {
				return nil, credErr
			}
			if errors.Is(credErr, errMetadataNotFound) {
				// 4. Ambient GCE/GKE metadata server
				if p.isMetadataServerAvailable(ctx) {
					return &auth.Status{
						Authenticated: true,
						Flow:          auth.FlowMetadata,
						ClientID:      cfg.ImpersonateServiceAccount,
						Claims: &auth.Claims{
							Issuer: "https://accounts.google.com",
							Name:   "GCE/GKE metadata server",
						},
						IdentityType: auth.IdentityTypeServicePrincipal,
					}, nil
				}

				// 5. Ambient gcloud ADC fallback
				if tokenErr := p.validateGcloudADCCredentials(ctx); tokenErr == nil {
					return &auth.Status{
						Authenticated: true,
						Flow:          auth.FlowGcloudADC,
						ClientID:      cfg.ImpersonateServiceAccount,
						Claims: &auth.Claims{
							Issuer: "https://accounts.google.com",
							Name:   "gcloud ADC (application default credentials)",
						},
						IdentityType: auth.IdentityTypeUser,
					}, nil
				} else if !errors.Is(tokenErr, ErrNotAuthenticated) {
					lgr := logr.FromContextOrDiscard(ctx)
					lgr.V(1).Info("gcloud ADC credential validation failed", "error", tokenErr)
					reason := "failed to validate gcloud ADC credentials"
					var invalidErr *gcloudADCInvalidCredentialsError
					if errors.As(tokenErr, &invalidErr) {
						reason = "gcloud ADC credentials are invalid; run 'gcloud auth application-default login' to re-authenticate"
					}
					return &auth.Status{
						Authenticated: false,
						Flow:          auth.FlowGcloudADC,
						Reason:        reason,
					}, nil
				}

				return &auth.Status{Authenticated: false}, nil
			}

			var legacyErr *legacyMetadataError
			if errors.As(credErr, &legacyErr) {
				return &auth.Status{
					Authenticated: false,
					Reason:        legacyErr.StatusReason(),
				}, nil
			}
			if errors.Is(credErr, errLegacyMetadata) {
				return &auth.Status{
					Authenticated: false,
					Reason:        "session metadata uses legacy format; " + p.formatLegacyReauthHint(ctx, ""),
				}, nil
			}

			if errors.Is(credErr, errInconsistentSession) {
				return &auth.Status{
					Authenticated: false,
					Reason:        "stored session credentials are inconsistent",
				}, nil
			}
			return &auth.Status{Authenticated: false}, nil //nolint:nilerr // treat corrupted metadata as not authenticated
		}

		status := &auth.Status{
			Authenticated: true,
			Claims:        metadata.Claims,
			IdentityType:  auth.IdentityTypeUser,
			Scopes:        metadata.Scopes,
			Flow:          metadata.LastLoginFlow,
		}

		switch metadata.LastLoginFlow { //nolint:exhaustive // user flows default to IdentityTypeUser
		case auth.FlowServicePrincipal, auth.FlowMetadata:
			status.IdentityType = auth.IdentityTypeServicePrincipal
		case auth.FlowWorkloadIdentity:
			status.IdentityType = auth.IdentityTypeWorkloadIdentity
		}

		if !metadata.ExpiresAt.IsZero() {
			status.ExpiresAt = metadata.ExpiresAt
		}
		if !metadata.LastRefresh.IsZero() {
			status.LastRefresh = metadata.LastRefresh
		}

		if _, hasReqSettings := sdkplugin.RequestSettingsFromContext(ctx); hasReqSettings {
			status.ClientID = cfg.ImpersonateServiceAccount
		} else if cfg.ImpersonateServiceAccount != "" {
			status.ClientID = cfg.ImpersonateServiceAccount
		} else if sa := metadata.MetaString(MetaKeyImpersonateServiceAccount); sa != "" {
			status.ClientID = sa
		}

		// Validate refresh-token-backed user sessions (checking cache first, then
		// probing tokenEndpoint without deleting credentials or caching access tokens;
		// any rotated refresh token is persisted so the session stays valid).
		if hasRefresh {
			updatedMeta, tokenErr := p.validateStoredRefreshToken(ctx, cfg, metadata)
			if errors.Is(tokenErr, context.Canceled) || errors.Is(tokenErr, context.DeadlineExceeded) {
				return nil, tokenErr
			}
			if errors.Is(tokenErr, errSessionChanged) {
				if attempt+1 < maxStatusSessionAttempts {
					continue
				}
				return &auth.Status{
					Authenticated: false,
					Reason:        "stored session changed concurrently; retry status check",
				}, nil
			}
			if tokenErr != nil {
				status.Authenticated = false
				errMsg := tokenErr.Error()
				var legacyErr *legacyMetadataError
				switch {
				case errors.As(tokenErr, &legacyErr):
					status.Reason = legacyErr.StatusReason()
				case errors.Is(tokenErr, errLegacyMetadata):
					status.Reason = "session metadata uses legacy format; " + p.formatLegacyReauthHint(ctx, "")
				case errors.Is(tokenErr, errInconsistentSession):
					status.Reason = "stored session credentials are inconsistent"
				case strings.Contains(errMsg, "invalid_rapt"):
					status.Reason = "expired (RAPT policy)"
				case strings.Contains(errMsg, "invalid_grant"),
					errors.Is(tokenErr, ErrTokenExpired):
					status.Reason = "expired or revoked"
				default:
					status.Reason = "token refresh failed"
				}
			} else if updatedMeta != nil {
				if !updatedMeta.ExpiresAt.IsZero() {
					status.ExpiresAt = updatedMeta.ExpiresAt
				}
				if !updatedMeta.LastRefresh.IsZero() {
					status.LastRefresh = updatedMeta.LastRefresh
				}
			}
		} else if isRefreshTokenFlow(metadata.LastLoginFlow) {
			cached, tokenErr := p.findUsableCachedUserToken(ctx, metadata)
			if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
				if errors.Is(changedErr, errSessionChanged) {
					if attempt+1 < maxStatusSessionAttempts {
						continue
					}
					return &auth.Status{
						Authenticated: false,
						Reason:        "stored session changed concurrently; retry status check",
					}, nil
				}
				return nil, changedErr
			}
			if tokenErr != nil {
				status.Authenticated = false
				status.ExpiresAt = time.Time{}
				if errors.Is(tokenErr, ErrNotAuthenticated) {
					status.Reason = "expired or revoked"
				} else {
					status.Reason = "failed to inspect cached access token"
				}
			} else {
				status.ExpiresAt = cached.ExpiresAt
			}
		} else if metadata.LastLoginFlow == auth.FlowGcloudADC {
			creds, tokenErr := p.loadAndValidateGcloudADCCredentials(ctx)
			if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
				if errors.Is(changedErr, errSessionChanged) {
					if attempt+1 < maxStatusSessionAttempts {
						continue
					}
					return &auth.Status{
						Authenticated: false,
						Reason:        "stored session changed concurrently; retry status check",
					}, nil
				}
				return nil, changedErr
			}
			storedFP := metadata.MetaString(metaKeyCredentialFingerprint)
			fingerprintMatches := creds != nil && storedFP != "" && storedFP == gcloudADCFingerprint(creds)
			if tokenErr != nil {
				if errors.Is(tokenErr, context.Canceled) || errors.Is(tokenErr, context.DeadlineExceeded) {
					return nil, tokenErr
				}
				if !fingerprintMatches {
					status.Claims = nil
					status.Scopes = nil
					status.ClientID = cfg.ImpersonateServiceAccount
				}
				status.Authenticated = false
				status.Reason = "failed to validate gcloud ADC credentials"
				var invalidErr *gcloudADCInvalidCredentialsError
				if errors.As(tokenErr, &invalidErr) {
					status.Reason = "gcloud ADC credentials are invalid; run 'gcloud auth application-default login' to re-authenticate"
				}
			} else if !fingerprintMatches {
				return &auth.Status{
					Authenticated: true,
					Flow:          auth.FlowGcloudADC,
					ClientID:      cfg.ImpersonateServiceAccount,
					Claims: &auth.Claims{
						Issuer: "https://accounts.google.com",
						Name:   "gcloud ADC (application default credentials)",
					},
					IdentityType: auth.IdentityTypeUser,
				}, nil
			}
		}

		return status, nil
	}

	return &auth.Status{
		Authenticated: false,
		Reason:        "stored session changed concurrently; retry status check",
	}, nil
}

// GetToken returns a valid access token, refreshing if necessary.
func (p *Plugin) GetToken(ctx context.Context, handlerName string, req sdkplugin.TokenRequest) (*sdkplugin.TokenResponse, error) {
	if handlerName != HandlerName {
		return nil, fmt.Errorf("unknown handler: %s", handlerName)
	}

	ctx = attachRequestSettings(ctx, req.Settings)
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	scope := req.Scope
	if len(strings.Trim(scope, " \t")) == 0 {
		return nil, fmt.Errorf("scope is required")
	}
	if _, scopeErr := parseScopeString(scope); scopeErr != nil {
		return nil, fmt.Errorf("invalid scope: %w", scopeErr)
	}

	minValidFor := req.MinValidFor
	if minValidFor <= 0 {
		minValidFor = DefaultMinValidFor
	}

	token, err := p.resolveAndAcquireTokenWithMinValidFor(ctx, scope, req.ForceRefresh, minValidFor)
	if err != nil {
		return nil, err
	}

	return &sdkplugin.TokenResponse{
		AccessToken: token.AccessToken,
		TokenType:   token.TokenType,
		ExpiresAt:   token.ExpiresAt,
		Scope:       token.Scope,
		CachedAt:    token.CachedAt,
		Flow:        token.Flow,
		SessionID:   token.SessionID,
	}, nil
}

// resolveAndAcquireToken determines the appropriate token source and acquires a token.
func (p *Plugin) resolveAndAcquireToken(ctx context.Context, scope string, forceRefresh bool) (*auth.Token, error) {
	return p.resolveAndAcquireTokenWithMinValidFor(ctx, scope, forceRefresh, DefaultMinValidFor)
}

func (p *Plugin) resolveAndAcquireTokenWithMinValidFor(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, error) {
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	if cfg.ImpersonateServiceAccount == "" {
		sourceToken, _, _, srcErr := p.acquireSourceTokenWithMeta(ctx, scope, forceRefresh, minValidFor)
		return sourceToken, srcErr
	}

	for attempt := range maxStatusSessionAttempts {
		sourceToken, sourceIdentity, sourceMeta, srcErr := p.acquireSourceTokenWithMeta(ctx, scope, forceRefresh, minValidFor)
		if srcErr != nil {
			return nil, fmt.Errorf("acquiring source token for impersonation: %w", srcErr)
		}

		impToken, impErr := p.getImpersonatedTokenWithSource(ctx, sourceToken, sourceIdentity, scope, forceRefresh, minValidFor)
		if sourceMeta != nil {
			if changedErr := p.recheckSessionChanged(ctx, sourceMeta); changedErr != nil {
				if errors.Is(changedErr, errSessionChanged) {
					if attempt+1 < maxStatusSessionAttempts {
						continue
					}
					return nil, fmt.Errorf("acquiring source token for impersonation: %w: %w", ErrNotAuthenticated, errSessionChanged)
				}
				return nil, changedErr
			}
		}
		return impToken, impErr
	}

	return nil, fmt.Errorf("acquiring source token for impersonation: %w: %w", ErrNotAuthenticated, errSessionChanged)
}

// acquireSourceToken determines the appropriate credential source and acquires a token.
func (p *Plugin) acquireSourceToken(ctx context.Context, scope string, forceRefresh bool) (*auth.Token, error) {
	return p.acquireSourceTokenWithMinValidFor(ctx, scope, forceRefresh, DefaultMinValidFor)
}

func (p *Plugin) acquireSourceTokenWithMinValidFor(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, error) {
	token, _, err := p.acquireSourceTokenWithIdentity(ctx, scope, forceRefresh, minValidFor)
	return token, err
}

func (p *Plugin) acquireSourceTokenWithIdentity(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, string, error) {
	token, identity, _, err := p.acquireSourceTokenWithMeta(ctx, scope, forceRefresh, minValidFor)
	return token, identity, err
}

func (p *Plugin) acquireSourceTokenWithMeta(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, string, *auth.HandlerMetadata, error) {
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	// 1. Workload identity (highest priority; fail closed on invalid explicit/configured file)
	if extCfg, wiErr := p.getExternalAccountConfigForConfig(cfg); wiErr == nil {
		token, tokenErr := p.getWorkloadIdentityTokenForParsed(ctx, extCfg, scope, forceRefresh, minValidFor)
		if tokenErr != nil {
			return nil, "", nil, tokenErr
		}
		return token, workloadIdentityFingerprint(extCfg), nil, nil
	} else if !errors.Is(wiErr, ErrNoWorkloadIdentityConfigured) {
		return nil, "", nil, fmt.Errorf("workload identity credentials error: %w", wiErr)
	}

	// 2. Service account key (fail closed on invalid explicit/configured file)
	if saKey, saErr := p.getServiceAccountKeyForConfig(cfg); saErr == nil {
		token, tokenErr := p.getServiceAccountTokenForKey(ctx, saKey, scope, forceRefresh, minValidFor)
		if tokenErr != nil {
			return nil, "", nil, tokenErr
		}
		return token, saKey.ClientEmail, nil, nil
	} else if !errors.Is(saErr, ErrNoServiceAccountConfigured) {
		return nil, "", nil, fmt.Errorf("service account credentials error: %w", saErr)
	}

	// 3. Stored profile session (metadata, gcloud_adc, interactive, device_code).
	// When a host secret store is available, only fall through to ambient
	// GCE/gcloud credentials after confirming stored metadata is absent.
	if p.hostClient(ctx) != nil {
		for attempt := range maxStatusSessionAttempts {
			metadata, _, hasRefresh, credErr := p.inspectStoredMetadataAndRefresh(ctx)
			if credErr != nil {
				if !errors.Is(credErr, errMetadataNotFound) {
					return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, credErr)
				}
				break
			}
			if metadata == nil {
				break
			}

			switch {
			case metadata.LastLoginFlow == auth.FlowMetadata:
				token, tokenErr := p.getMetadataTokenWithMinValidFor(ctx, scope, forceRefresh, minValidFor)
				if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
					if errors.Is(changedErr, errSessionChanged) {
						if attempt+1 < maxStatusSessionAttempts {
							continue
						}
						return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, errSessionChanged)
					}
					return nil, "", nil, changedErr
				}
				return token, "", metadata, tokenErr
			case metadata.LastLoginFlow == auth.FlowGcloudADC:
				token, identity, tokenErr := p.getGcloudADCTokenWithIdentity(ctx, scope, forceRefresh, minValidFor)
				if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
					if errors.Is(changedErr, errSessionChanged) {
						if attempt+1 < maxStatusSessionAttempts {
							continue
						}
						return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, errSessionChanged)
					}
					return nil, "", nil, changedErr
				}
				return token, identity, metadata, tokenErr
			case hasRefresh || metadata.LastLoginFlow == auth.FlowInteractive || metadata.LastLoginFlow == auth.FlowDeviceCode:
				token, identity, tokenErr := p.getStoredRefreshTokenWithIdentity(ctx, scope, forceRefresh, minValidFor)
				if tokenErr != nil {
					if errors.Is(tokenErr, errSessionChanged) {
						if attempt+1 < maxStatusSessionAttempts {
							continue
						}
						return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, errSessionChanged)
					}
					if !errors.Is(tokenErr, ErrTokenExpired) {
						if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
							if errors.Is(changedErr, errSessionChanged) {
								if attempt+1 < maxStatusSessionAttempts {
									continue
								}
								return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, errSessionChanged)
							}
							return nil, "", nil, changedErr
						}
					}
					return nil, "", nil, tokenErr
				}
				expectedMeta := metadata
				if expectedMeta.SessionID == "" && token != nil && token.SessionID != "" {
					metaCopy := *expectedMeta
					metaCopy.SessionID = token.SessionID
					expectedMeta = &metaCopy
				}
				if changedErr := p.recheckSessionChanged(ctx, expectedMeta); changedErr != nil {
					if errors.Is(changedErr, errSessionChanged) {
						if attempt+1 < maxStatusSessionAttempts {
							continue
						}
						return nil, "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, errSessionChanged)
					}
					return nil, "", nil, changedErr
				}
				return token, identity, expectedMeta, nil
			default:
				return nil, "", nil, ErrNotAuthenticated
			}
		}
	}

	// 4. Ambient GCE/GKE metadata server
	if p.isMetadataServerAvailable(ctx) {
		token, tokenErr := p.getMetadataTokenWithMinValidFor(ctx, scope, forceRefresh, minValidFor)
		return token, "", nil, tokenErr
	}

	// 5. Ambient gcloud ADC fallback (load credentials once so source identity is fixed before network I/O)
	if creds, adcErr := LoadGcloudADCCredentials(); adcErr == nil {
		token, tokenErr := p.getGcloudADCTokenForCreds(ctx, creds, scope, forceRefresh, minValidFor)
		if tokenErr != nil {
			return nil, "", nil, tokenErr
		}
		return token, gcloudADCSourceIdentity(creds), nil, nil
	}

	return nil, "", nil, ErrNotAuthenticated
}

// ListCachedTokens returns information about cached tokens for ctx's profile.
func (p *Plugin) ListCachedTokens(ctx context.Context, handlerName string) ([]*auth.CachedTokenInfo, error) {
	if handlerName != HandlerName {
		return nil, fmt.Errorf("unknown handler: %s", handlerName)
	}

	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return nil, fmt.Errorf("host service not available")
	}

	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	var results []*auth.CachedTokenInfo

	// Refresh token (ADC browser / device code flow, including legacy or orphaned tokens)
	var unbackedUserMeta *auth.HandlerMetadata
	if metadata, _, hasRefresh, inspectErr := p.inspectStoredMetadataAndRefreshUnlocked(ctx); inspectErr == nil && hasRefresh {
		info := &auth.CachedTokenInfo{
			Handler:   HandlerName,
			TokenKind: "refresh",
		}
		if metadata != nil {
			info.ExpiresAt = metadata.ExpiresAt
			info.Flow = metadata.LastLoginFlow
			info.SessionID = metadata.SessionID
		}
		if !info.ExpiresAt.IsZero() {
			info.IsExpired = time.Now().After(info.ExpiresAt)
		}
		results = append(results, info)
	} else if inspectErr == nil && metadata != nil && isRefreshTokenFlow(metadata.LastLoginFlow) {
		unbackedUserMeta = metadata
	} else if errors.Is(inspectErr, errLegacyMetadata) {
		rawMeta, hasMeta, metaErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
		if errors.Is(metaErr, context.Canceled) || errors.Is(metaErr, context.DeadlineExceeded) {
			return nil, metaErr
		}
		legacyRT, hasLegacyRT, legacyErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixRefreshToken))
		if errors.Is(legacyErr, context.Canceled) || errors.Is(legacyErr, context.DeadlineExceeded) {
			return nil, legacyErr
		}
		if metaErr == nil && hasMeta {
			var info *auth.CachedTokenInfo
			if legacyErr == nil {
				info = p.inspectLegacyRefreshTokenForListing(ctx, hostClient, rawMeta, legacyRT, hasLegacyRT)
			}
			if info != nil {
				results = append(results, info)
			} else {
				results = append(results, &auth.CachedTokenInfo{
					Handler:   HandlerName,
					TokenKind: "refresh",
					IsExpired: true,
				})
			}
		} else if p.hasAnyStoredRefreshTokenUnlocked(ctx, hostClient) {
			results = append(results, &auth.CachedTokenInfo{
				Handler:   HandlerName,
				TokenKind: "refresh",
				IsExpired: true,
			})
		}
	} else if errors.Is(inspectErr, context.Canceled) || errors.Is(inspectErr, context.DeadlineExceeded) {
		return nil, fmt.Errorf("inspecting stored session: %w", inspectErr)
	} else if errors.Is(inspectErr, errCorruptMetadata) || errors.Is(inspectErr, errInconsistentSession) {
		results = append(results, &auth.CachedTokenInfo{
			Handler:   HandlerName,
			TokenKind: "refresh",
			IsExpired: true,
		})
	} else if errors.Is(inspectErr, errMetadataNotFound) {
		if p.hasAnyStoredRefreshTokenUnlocked(ctx, hostClient) {
			results = append(results, &auth.CachedTokenInfo{
				Handler:   HandlerName,
				TokenKind: "refresh",
				IsExpired: true,
			})
		}
	}

	// Minted access tokens for this profile
	entries, listErr := cacheListEntriesWithPrefix(ctx, hostClient, p.tokenCachePrefix(ctx))
	if listErr != nil {
		return nil, fmt.Errorf("listing cached tokens: %w", listErr)
	}
	if unbackedUserMeta != nil && len(entries) == 0 {
		results = append(results, &auth.CachedTokenInfo{
			Handler:   HandlerName,
			TokenKind: "refresh",
			Flow:      unbackedUserMeta.LastLoginFlow,
			SessionID: unbackedUserMeta.SessionID,
			IsExpired: true,
		})
	}
	results = append(results, entries...)

	return results, nil
}

func (p *Plugin) hasAnyStoredRefreshTokenUnlocked(ctx context.Context, hostClient *sdkplugin.HostServiceClient) bool {
	refreshKey := p.secretKey(ctx, secretSuffixRefreshToken)
	if legacyRT, hasLegacyRT, legacyErr := hostClient.GetSecret(ctx, refreshKey); legacyErr == nil && hasLegacyRT && legacyRT != "" {
		return true
	}
	names, listErr := hostClient.ListSecretsByPrefix(ctx, refreshKey+".")
	if listErr != nil {
		return false
	}
	for _, name := range names {
		if verRT, hasVerRT, verErr := hostClient.GetSecret(ctx, name); verErr == nil && hasVerRT && verRT != "" {
			return true
		}
	}
	return false
}

// PurgeExpiredTokens removes expired tokens from ctx's profile cache under the
// profile write lock so read/delete cannot race with concurrent token writes.
func (p *Plugin) PurgeExpiredTokens(ctx context.Context, handlerName string) (int, error) {
	if handlerName != HandlerName {
		return 0, fmt.Errorf("unknown handler: %s", handlerName)
	}

	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return 0, fmt.Errorf("host service not available")
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	return cachePurgeExpiredWithPrefix(ctx, hostClient, p.tokenCachePrefix(ctx))
}

// DetectAvailableFlows reports available authentication flows ordered to match
// Login auto-detection precedence so no-flag CLI logins select explicit machine
// credentials first, then interactive browser OAuth on workstations ahead of
// ambient gcloud ADC credentials. Authoritative errors on explicitly configured
// credential files are returned directly so the host fails closed rather than
// auto-selecting a lower-priority flow.
func (p *Plugin) DetectAvailableFlows(ctx context.Context, handlerName string) ([]sdkplugin.FlowAvailability, error) {
	if handlerName != HandlerName {
		return nil, fmt.Errorf("unknown handler: %s", handlerName)
	}

	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	ctx = withResolvedConfig(ctx, cfg)

	var flows []sdkplugin.FlowAvailability

	// 1. Workload identity
	if _, wiErr := p.getExternalAccountConfigForConfig(cfg); wiErr == nil {
		reason := "GOOGLE_EXTERNAL_ACCOUNT is set"
		if cfg.profileOrEnv(cfg.ExternalAccountFile, "externalAccountFile", "") != "" {
			reason = "externalAccountFile is configured"
		}
		flows = append(flows, sdkplugin.FlowAvailability{
			Flow:      auth.FlowWorkloadIdentity,
			Available: true,
			Reason:    reason,
		})
	} else if !errors.Is(wiErr, ErrNoWorkloadIdentityConfigured) {
		return nil, fmt.Errorf("workload identity credentials error: %w", wiErr)
	}

	// 2. Service account
	if _, saErr := p.getServiceAccountKeyForConfig(cfg); saErr == nil {
		reason := "GOOGLE_APPLICATION_CREDENTIALS is set with service_account type"
		if cfg.profileOrEnv(cfg.ServiceAccountKeyFile, "serviceAccountKeyFile", "") != "" {
			reason = "serviceAccountKeyFile is configured with service_account type"
		}
		flows = append(flows, sdkplugin.FlowAvailability{
			Flow:      auth.FlowServicePrincipal,
			Available: true,
			Reason:    reason,
		})
	} else if !errors.Is(saErr, ErrNoServiceAccountConfigured) {
		return nil, fmt.Errorf("service account credentials error: %w", saErr)
	}

	// 3. Metadata server -- short timeout probe
	if p.isMetadataServerAvailable(ctx) {
		flows = append(flows, sdkplugin.FlowAvailability{
			Flow:      auth.FlowMetadata,
			Available: true,
			Reason:    "GCE/GKE metadata server is reachable",
		})
	}

	// 4. Interactive browser OAuth
	flows = append(flows, sdkplugin.FlowAvailability{
		Flow:      auth.FlowInteractive,
		Available: true,
		Reason:    "interactive browser OAuth flow is always available",
	})

	// 5. gcloud ADC: validate credentials are actually usable before advertising the flow.
	adcCtx, adcCancel := context.WithTimeout(ctx, 5*time.Second)
	defer adcCancel()
	if err := p.validateGcloudADCCredentials(adcCtx); err == nil {
		flows = append(flows, sdkplugin.FlowAvailability{
			Flow:      auth.FlowGcloudADC,
			Available: true,
			Reason:    "gcloud application default credentials found",
		})
	}

	// 6. Device code OAuth
	flows = append(flows, sdkplugin.FlowAvailability{
		Flow:      auth.FlowDeviceCode,
		Available: true,
		Reason:    "device code flow is available",
	})

	return flows, nil
}

// StopAuthHandler performs cleanup for the named handler.
func (p *Plugin) StopAuthHandler(_ context.Context, handlerName string) error {
	if handlerName != "" && handlerName != HandlerName {
		return fmt.Errorf("unknown handler: %s", handlerName)
	}
	p.closeHTTPClients()
	return nil
}

// hostClient returns the HostServiceClient, preferring the one from context.
func (p *Plugin) hostClient(ctx context.Context) *sdkplugin.HostServiceClient {
	if hc := sdkplugin.HostClientFromContext(ctx); hc != nil {
		return hc
	}
	p.mu.RLock()
	hc := p.cachedHostClient
	p.mu.RUnlock()
	return hc
}

// binaryName returns the binary name from config or a default.
func (p *Plugin) binaryName() string {
	p.mu.RLock()
	name := p.cfg.BinaryName
	p.mu.RUnlock()
	if name != "" {
		return name
	}
	return "scafctl"
}

func (p *Plugin) callbackPages() *sdkplugin.AuthCallbackPages {
	p.mu.RLock()
	pages := p.cfg.AuthCallbackPages
	p.mu.RUnlock()
	return pages
}

func (p *Plugin) browserOpener() BrowserOpenFunc {
	p.mu.RLock()
	opener := p.openBrowser
	p.mu.RUnlock()
	if opener != nil {
		return opener
	}
	return defaultBrowserOpener
}

func (p *Plugin) getClock() clock.Clock {
	p.mu.RLock()
	clk := p.clock
	p.mu.RUnlock()
	if clk != nil {
		return clk
	}
	return clock.Real{}
}

// secretKey returns a profile-scoped secret key. An empty context profile
// always maps to the default (unscoped) key format -- never back-filled from
// ConfigureAuthHandler's p.cfg.Profile -- because the host resolves the active
// profile before the gRPC call when the active session is intended. Profile
// names are hex-encoded to prevent dot-delimited namespace collisions.
func (p *Plugin) secretKey(ctx context.Context, suffix string) string {
	profile := auth.ProfileFromContext(ctx)
	if profile == "" {
		return secretKeyBase + "." + suffix
	}
	return secretKeyBase + "." + hex.EncodeToString([]byte(profile)) + "." + suffix
}

// tokenCachePrefix returns the profile-scoped prefix for cached access tokens.
func (p *Plugin) tokenCachePrefix(ctx context.Context) string {
	return p.secretKey(ctx, secretSuffixTokenPrefix)
}

// findUsableCachedUserToken inspects the profile's token cache without minting
// and returns a usable, session-matching access token for refresh-token-less
// interactive or device-code sessions.
func (p *Plugin) findUsableCachedUserToken(ctx context.Context, metadata *auth.HandlerMetadata) (*auth.Token, error) {
	if metadata == nil || metadata.SessionID == "" {
		return nil, ErrNotAuthenticated
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return nil, ErrNotAuthenticated
	}
	userFlow := metadata.LastLoginFlow
	if userFlow == "" {
		userFlow = auth.FlowInteractive
	}
	storedClientID := metadata.ClientID
	if storedClientID == "" {
		storedClientID = DefaultADCClientID
	}
	cacheKey := buildCacheKey(userFlow, fingerprintHash(storedClientID), "")
	cached, err := cacheGetWithPrefix(ctx, hostClient, p.tokenCachePrefix(ctx), cacheKey)
	if err != nil {
		return nil, err
	}
	if cached == nil || !cached.IsValidFor(DefaultMinValidFor) {
		return nil, ErrNotAuthenticated
	}
	if cached.SessionID != metadata.SessionID {
		return nil, ErrNotAuthenticated
	}
	return cached, nil
}

func (p *Plugin) hasValidCachedSessionToken(ctx context.Context, metadata *auth.HandlerMetadata) bool {
	if metadata == nil || metadata.SessionID == "" {
		return false
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return false
	}
	userFlow := metadata.LastLoginFlow
	if userFlow == "" {
		userFlow = auth.FlowInteractive
	}
	storedClientID := metadata.ClientID
	if storedClientID == "" {
		storedClientID = DefaultADCClientID
	}
	cacheKey := buildCacheKey(userFlow, fingerprintHash(storedClientID), "")

	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	curMeta, _, _, curErr := p.inspectStoredMetadataAndRefreshUnlocked(ctx)
	if curErr != nil || !sameMetadataSession(metadata, curMeta) {
		return false
	}

	cached, _, entryVersion, cacheErr := cacheGetEntryWithPrefix(ctx, hostClient, p.tokenCachePrefix(ctx), cacheKey)
	if cacheErr != nil || cached == nil || !cached.IsValidFor(DefaultMinValidFor) || entryVersion < currentTokenCacheVersion {
		return false
	}
	return cached.SessionID == metadata.SessionID
}

func sameMetadataSession(a, b *auth.HandlerMetadata) bool {
	if a == nil || b == nil {
		return false
	}
	if a.SessionID != "" || b.SessionID != "" {
		return a.SessionID == b.SessionID
	}
	if a.MetaString(metaKeyRefreshTokenID) != b.MetaString(metaKeyRefreshTokenID) ||
		a.MetaString(metaKeyRefreshTokenHash) != b.MetaString(metaKeyRefreshTokenHash) ||
		metaBool(a, metaKeyNoRefreshToken) != metaBool(b, metaKeyNoRefreshToken) ||
		a.MetaString(metaKeyCredentialFingerprint) != b.MetaString(metaKeyCredentialFingerprint) {
		return false
	}
	if a.LastLoginFlow != b.LastLoginFlow ||
		a.ClientID != b.ClientID ||
		a.MetaString(MetaKeyImpersonateServiceAccount) != b.MetaString(MetaKeyImpersonateServiceAccount) ||
		!slices.Equal(a.Scopes, b.Scopes) {
		return false
	}
	switch {
	case a.Claims == nil && b.Claims == nil:
		return true
	case a.Claims == nil || b.Claims == nil:
		return false
	default:
		return a.Claims.Issuer == b.Claims.Issuer &&
			a.Claims.Subject == b.Claims.Subject &&
			a.Claims.Email == b.Claims.Email
	}
}

func (p *Plugin) recheckSessionChanged(ctx context.Context, expected *auth.HandlerMetadata) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	latestMeta, _, _, err := p.inspectStoredMetadataAndRefresh(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errSessionChanged
	}
	if !sameMetadataSession(expected, latestMeta) {
		return errSessionChanged
	}
	return nil
}

// validateStoredRefreshToken checks whether a stored refresh-token session is
// valid without deleting credentials or populating the access-token cache,
// while serializing refresh-grant consumption with mintToken and safely
// persisting any rotated refresh token returned by Google.
func (p *Plugin) validateStoredRefreshToken(ctx context.Context, cfg *Config, metadata *auth.HandlerMetadata) (*auth.HandlerMetadata, error) {
	if p.hasValidCachedSessionToken(ctx, metadata) {
		return metadata, nil
	}

	unlock, err := p.acquireRefreshLock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Re-load stored credentials under refreshLock so any rotation or invalidation
	// completed by a concurrent refresh is observed before probing Google.
	curMeta, curRT, curHasRefresh, credErr := p.inspectStoredMetadataAndRefresh(ctx)
	if credErr != nil {
		if isSessionReplacedInspectErr(credErr) {
			return nil, errSessionChanged
		}
		return nil, credErr
	}
	if !sameMetadataSession(metadata, curMeta) {
		return nil, errSessionChanged
	}
	if !curHasRefresh || curRT == "" {
		if curMeta != nil && isRefreshTokenFlow(curMeta.LastLoginFlow) {
			if _, cacheErr := p.findUsableCachedUserToken(ctx, curMeta); cacheErr != nil {
				return nil, ErrTokenExpired
			}
		}
		return curMeta, nil
	}
	metadata = curMeta
	refreshToken := curRT

	if p.hasValidCachedSessionToken(ctx, metadata) {
		return metadata, nil
	}

	storedClientID := metadata.ClientID
	if storedClientID == "" {
		storedClientID = DefaultADCClientID
	}

	httpClient, err := p.httpClientForConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}

	var clientSecret string
	if storedClientID == DefaultADCClientID {
		clientSecret = DefaultADCClientSecret
	} else {
		clientSecret = cfg.ClientSecret
	}

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", storedClientID)
	if clientSecret != "" {
		data.Set("client_secret", clientSecret)
	}
	data.Set("refresh_token", refreshToken)

	resp, err := httpClient.PostForm(ctx, tokenEndpoint, data)
	if err != nil {
		if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
			return nil, changedErr
		}
		return nil, fmt.Errorf("token refresh failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		var errResp TokenErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&errResp)
		if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
			return nil, changedErr
		}
		if errResp.Error == "invalid_grant" {
			return nil, fmt.Errorf("credentials expired or revoked (%s): %w", sanitizeControlChars(errResp.ErrorDescription), ErrTokenExpired)
		}
		return nil, fmt.Errorf("token refresh failed: %s - %s", sanitizeControlChars(errResp.Error), sanitizeControlChars(errResp.ErrorDescription))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&tokenResp); err != nil {
		if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
			return nil, changedErr
		}
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
			return nil, changedErr
		}
		return nil, fmt.Errorf("token refresh returned empty access_token")
	}
	if tokenResp.RefreshToken != "" && tokenResp.RefreshToken != refreshToken {
		persistCtx, persistCancel := p.newCleanupContext(ctx)
		committedSessionID, rotChanged, storeErr := p.storeRotatedCredentialsWithSession(persistCtx, cfg, &tokenResp, metadata, refreshToken, storedClientID)
		persistCancel()
		if storeErr != nil {
			if changedErr := p.recheckSessionChanged(ctx, metadata); changedErr != nil {
				return nil, changedErr
			}
			return nil, fmt.Errorf("persisting rotated refresh token: %w", storeErr)
		}
		if rotChanged {
			return nil, errSessionChanged
		}
		if metadata.SessionID == "" && committedSessionID != "" {
			metaCopy := *metadata
			metaCopy.SessionID = committedSessionID
			metadata = &metaCopy
		}
	}

	afterMeta, _, afterHasRefresh, afterErr := p.inspectStoredMetadataAndRefresh(ctx)
	if afterErr != nil {
		if isSessionReplacedInspectErr(afterErr) {
			return nil, errSessionChanged
		}
		return nil, afterErr
	}
	if !sameMetadataSession(metadata, afterMeta) {
		return nil, errSessionChanged
	}
	if !afterHasRefresh {
		if isRefreshTokenFlow(afterMeta.LastLoginFlow) {
			if _, cacheErr := p.findUsableCachedUserToken(ctx, afterMeta); cacheErr != nil {
				return nil, ErrTokenExpired
			}
			return afterMeta, nil
		}
		return nil, errSessionChanged
	}
	return afterMeta, nil
}

// fetchUserinfoClaims fetches claims from Google's userinfo endpoint.
func (p *Plugin) fetchUserinfoClaims(ctx context.Context, accessToken string) (*auth.Claims, error) {
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	httpClient, err := p.httpClientForConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return p.fetchUserinfoClaimsWithClient(ctx, httpClient, accessToken)
}

func (p *Plugin) fetchUserinfoClaimsWithClient(ctx context.Context, httpClient HTTPClient, accessToken string) (*auth.Claims, error) {
	lgr := logr.FromContextOrDiscard(ctx)
	lgr.V(1).Info("fetching user claims from Google userinfo API")

	headers := map[string]string{
		"Authorization": fmt.Sprintf("Bearer %s", accessToken),
	}

	resp, err := httpClient.Get(ctx, "https://openidconnect.googleapis.com/v1/userinfo", headers)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch userinfo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo API returned status %d", resp.StatusCode)
	}

	var userinfo struct {
		Subject string `json:"sub"`
		Email   string `json:"email"`
		Name    string `json:"name"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&userinfo); err != nil {
		return nil, fmt.Errorf("failed to parse userinfo response: %w", err)
	}
	if strings.TrimSpace(userinfo.Subject) == "" {
		return nil, fmt.Errorf("userinfo response missing sub claim")
	}

	username := ""
	if userinfo.Email != "" {
		if idx := strings.Index(userinfo.Email, "@"); idx > 0 {
			username = userinfo.Email[:idx]
		}
	}

	return &auth.Claims{
		Issuer:   "https://accounts.google.com",
		Subject:  userinfo.Subject,
		Email:    userinfo.Email,
		Name:     userinfo.Name,
		Username: username,
	}, nil
}
