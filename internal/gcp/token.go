// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/google/uuid"
	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
)

// defaultCredentialCleanupTimeout bounds detached rollback/cleanup RPCs on the
// host secret store so a stalled host never blocks Login or callback settlement
// indefinitely.
const defaultCredentialCleanupTimeout = 5 * time.Second

// errInconsistentSession indicates stored session metadata and its bound
// refresh token do not match (e.g. partial external edit or corrupted store).
var errInconsistentSession = errors.New("stored session credentials are inconsistent")

// errMetadataNotFound indicates no stored session metadata exists for the profile.
var errMetadataNotFound = errors.New("stored session metadata not found")

// errLegacyMetadata indicates stored session metadata uses the pre-canonical
// schema and requires re-authentication.
var errLegacyMetadata = errors.New("stored session metadata uses legacy format")

// errSessionChanged indicates the active profile session changed concurrently
// while an unlocked check or probe was in flight.
var errSessionChanged = errors.New("stored session changed concurrently")

// errCorruptMetadata indicates stored session metadata cannot be parsed as JSON.
var errCorruptMetadata = errors.New("stored session metadata is corrupt")

type legacyMetadataError struct {
	hint string
}

func (e *legacyMetadataError) Error() string {
	return fmt.Sprintf("%s: %s", errLegacyMetadata.Error(), e.hint)
}

func (e *legacyMetadataError) Unwrap() error {
	return errLegacyMetadata
}

func (e *legacyMetadataError) StatusReason() string {
	return "session metadata uses legacy format; " + e.hint
}

// MetaKeyProject and MetaKeyImpersonateServiceAccount are the Metadata map keys
// under which the gcp handler persists handler-specific configuration on
// auth.HandlerMetadata. Exported so call sites and tests share one source of truth.
const (
	MetaKeyProject                   = "project"
	MetaKeyImpersonateServiceAccount = "impersonateServiceAccount"
)

const (
	metaKeyScopesVerified        = "scopesVerified"
	metaKeyCredentialFingerprint = "credentialFingerprint"
	metaKeyRefreshTokenID        = "refreshTokenId"
	metaKeyRefreshTokenHash      = "refreshTokenSha256"
	metaKeyNoRefreshToken        = "noRefreshToken"
)

func metaBool(md *auth.HandlerMetadata, key string) bool {
	if md == nil {
		return false
	}
	b, _ := md.Metadata[key].(bool)
	return b
}

func setMetaString(md *auth.HandlerMetadata, key, val string) {
	if val == "" {
		return
	}
	md.SetMeta(key, val)
}

func setMetaBool(md *auth.HandlerMetadata, key string, val bool) {
	if !val {
		return
	}
	md.SetMeta(key, true)
}

func validateMetadataTypes(md *auth.HandlerMetadata) error {
	if md == nil || len(md.Metadata) == 0 {
		return nil
	}
	for _, key := range []string{
		MetaKeyProject,
		MetaKeyImpersonateServiceAccount,
		metaKeyCredentialFingerprint,
		metaKeyRefreshTokenID,
		metaKeyRefreshTokenHash,
	} {
		if val, ok := md.Metadata[key]; ok {
			if _, isStr := val.(string); !isStr {
				return fmt.Errorf("%w: invalid type for metadata.%s", errInconsistentSession, key)
			}
		}
	}
	for _, key := range []string{
		metaKeyScopesVerified,
		metaKeyNoRefreshToken,
	} {
		if val, ok := md.Metadata[key]; ok {
			if _, isBool := val.(bool); !isBool {
				return fmt.Errorf("%w: invalid type for metadata.%s", errInconsistentSession, key)
			}
		}
	}
	return nil
}

func extractRefreshTokenID(raw string) string {
	var md auth.HandlerMetadata
	if err := json.Unmarshal([]byte(raw), &md); err == nil {
		if revID := md.MetaString(metaKeyRefreshTokenID); revID != "" {
			return revID
		}
	}
	var legacy struct {
		RefreshTokenID string `json:"refreshTokenId"`
	}
	if err := json.Unmarshal([]byte(raw), &legacy); err == nil {
		return legacy.RefreshTokenID
	}
	return ""
}

func cliFlowFlagValue(rawFlow string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(rawFlow)) {
	case "interactive":
		return "interactive", true
	case "device_code", "device-code":
		return "device-code", true
	case "service_principal", "service-principal":
		return "service-principal", true
	case "workload_identity", "workload-identity":
		return "workload-identity", true
	case "metadata":
		return "metadata", true
	case "gcloud_adc", "gcloud-adc":
		return "gcloud-adc", true
	default:
		return "", false
	}
}

func extractLegacyFlowFlag(raw string) string {
	var legacy struct {
		Flow      string `json:"flow"`
		LoginFlow string `json:"loginFlow"`
	}
	if err := json.Unmarshal([]byte(raw), &legacy); err != nil {
		return ""
	}
	for _, candidate := range []string{legacy.Flow, legacy.LoginFlow} {
		if flag, ok := cliFlowFlagValue(candidate); ok {
			return flag
		}
	}
	return ""
}

func (p *Plugin) formatLegacyReauthHint(ctx context.Context, raw string) string {
	binaryName := p.binaryName()
	profile := auth.ProfileFromContext(ctx)
	flowFlag := extractLegacyFlowFlag(raw)

	cliProfile := profile
	if cliProfile == "" {
		cliProfile = "default"
	}
	if isPlainCommandToken(binaryName) && isPlainCommandToken(cliProfile) {
		cmdParts := []string{binaryName, "auth", "login", HandlerName, "--profile", cliProfile}
		if flowFlag != "" {
			cmdParts = append(cmdParts, "--flow", flowFlag)
			return fmt.Sprintf("run '%s' to re-authenticate", strings.Join(cmdParts, " "))
		}
		return fmt.Sprintf("run '%s' with the desired --flow to re-authenticate", strings.Join(cmdParts, " "))
	}

	displayProfile := `"default"`
	if profile != "" {
		displayProfile = strconv.Quote(sanitizeControlChars(profile))
	}
	if flowFlag != "" {
		return fmt.Sprintf("re-authenticate profile %s using flow %q", displayProfile, flowFlag)
	}
	return fmt.Sprintf("re-authenticate profile %s using the previous login flow", displayProfile)
}

var canonicalMetadataMarkerKeys = []string{
	"metadata",
	"lastLoginFlow",
	"lastRefresh",
	"expiresAt",
}

func hasCanonicalMetadataMarker(rawMap map[string]any) bool {
	for rawKey := range rawMap {
		for _, marker := range canonicalMetadataMarkerKeys {
			if strings.EqualFold(rawKey, marker) {
				return true
			}
		}
	}
	return false
}

func isSessionReplacedInspectErr(err error) bool {
	return errors.Is(err, errMetadataNotFound) ||
		errors.Is(err, errLegacyMetadata) ||
		errors.Is(err, errInconsistentSession) ||
		errors.Is(err, errCorruptMetadata)
}

func caseInsensitiveStringField(rawMap map[string]any, key string) (string, bool) {
	var result string
	seen := false
	for k, val := range rawMap {
		if !strings.EqualFold(k, key) {
			continue
		}
		s, ok := val.(string)
		if !ok {
			return "", false
		}
		if seen && s != result {
			return "", false
		}
		result = s
		seen = true
	}
	return result, true
}

func (p *Plugin) inspectLegacyRefreshTokenForLogout(ctx context.Context, hostClient *sdkplugin.HostServiceClient, raw, fallbackLegacyRT string, hasFallbackLegacyRT bool) string {
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(raw), &rawMap); err != nil || rawMap == nil {
		return ""
	}
	if hasCanonicalMetadataMarker(rawMap) {
		return ""
	}

	rawFlow, ok := caseInsensitiveStringField(rawMap, "flow")
	if !ok {
		return ""
	}
	rawLoginFlow, ok := caseInsensitiveStringField(rawMap, "loginFlow")
	if !ok {
		return ""
	}
	revID, ok := caseInsensitiveStringField(rawMap, "refreshTokenId")
	if !ok {
		return ""
	}
	expectedHash, ok := caseInsensitiveStringField(rawMap, "refreshTokenSha256")
	if !ok {
		return ""
	}
	for k, val := range rawMap {
		if !strings.EqualFold(k, "noRefreshToken") {
			continue
		}
		noRT, isBool := val.(bool)
		if !isBool || noRT {
			return ""
		}
	}

	effectiveFlow := auth.Flow(rawFlow)
	if effectiveFlow == "" {
		effectiveFlow = auth.Flow(rawLoginFlow)
	}
	if effectiveFlow != auth.FlowInteractive && effectiveFlow != auth.FlowDeviceCode {
		return ""
	}

	var rt string
	if revID != "" {
		verRT, verFound, verErr := hostClient.GetSecret(ctx, p.versionedRefreshKey(ctx, revID))
		if verErr != nil || !verFound || verRT == "" {
			return ""
		}
		rt = verRT
	} else if hasFallbackLegacyRT && fallbackLegacyRT != "" {
		rt = fallbackLegacyRT
	}
	if expectedHash != "" {
		if rt == "" || fingerprintHash(rt) != expectedHash {
			return ""
		}
	}
	return rt
}

func (p *Plugin) inspectLegacyRefreshTokenForListing(ctx context.Context, hostClient *sdkplugin.HostServiceClient, raw, fallbackLegacyRT string, hasFallbackLegacyRT bool) *auth.CachedTokenInfo {
	if rt := p.inspectLegacyRefreshTokenForLogout(ctx, hostClient, raw, fallbackLegacyRT, hasFallbackLegacyRT); rt == "" {
		return nil
	}
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(raw), &rawMap); err != nil || rawMap == nil {
		return nil
	}
	rawFlow, ok := caseInsensitiveStringField(rawMap, "flow")
	if !ok {
		return nil
	}
	rawLoginFlow, ok := caseInsensitiveStringField(rawMap, "loginFlow")
	if !ok {
		return nil
	}
	sessionID, ok := caseInsensitiveStringField(rawMap, "sessionId")
	if !ok {
		sessionID = ""
	}
	flow := auth.Flow(rawFlow)
	if flow == "" {
		flow = auth.Flow(rawLoginFlow)
	}
	var expiresAt time.Time
	for _, expKey := range []string{"refreshTokenExpiresAt", "expiresAt"} {
		if rawExp, expOK := caseInsensitiveStringField(rawMap, expKey); expOK && rawExp != "" {
			if parsed, parseErr := time.Parse(time.RFC3339Nano, rawExp); parseErr == nil {
				expiresAt = parsed
				break
			}
		}
	}
	return &auth.CachedTokenInfo{
		Handler:   HandlerName,
		TokenKind: "refresh",
		Flow:      flow,
		SessionID: sessionID,
		ExpiresAt: expiresAt,
		IsExpired: true,
	}
}

func isSupportedGCPFlow(flow auth.Flow) bool {
	switch flow {
	case auth.FlowInteractive,
		auth.FlowDeviceCode,
		auth.FlowServicePrincipal,
		auth.FlowWorkloadIdentity,
		auth.FlowMetadata,
		auth.FlowGcloudADC:
		return true
	default:
		return false
	}
}

func (p *Plugin) parseMetadata(ctx context.Context, raw string) (*auth.HandlerMetadata, error) {
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(raw), &rawMap); err != nil {
		return nil, fmt.Errorf("%w: %w", errCorruptMetadata, err)
	}
	if rawMap == nil {
		return nil, fmt.Errorf("%w: metadata is null", errCorruptMetadata)
	}
	var metadata auth.HandlerMetadata
	if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
		return nil, fmt.Errorf("%w: %w", errCorruptMetadata, err)
	}
	if metadata.LastLoginFlow == "" {
		if hasCanonicalMetadataMarker(rawMap) {
			return nil, fmt.Errorf("%w: missing lastLoginFlow", errInconsistentSession)
		}
		return nil, &legacyMetadataError{hint: p.formatLegacyReauthHint(ctx, raw)}
	}
	if !isSupportedGCPFlow(metadata.LastLoginFlow) {
		return nil, fmt.Errorf("%w: unsupported flow %q", errInconsistentSession, metadata.LastLoginFlow)
	}
	if err := validateMetadataTypes(&metadata); err != nil {
		return nil, err
	}
	return &metadata, nil
}

// TokenResponse represents the response from GCP token endpoints.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`  //nolint:gosec // G117: not a hardcoded credential, stores runtime token data
	RefreshToken string `json:"refresh_token"` //nolint:gosec // G117: not a hardcoded credential, stores runtime token data
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token,omitempty"`
}

// TokenErrorResponse represents an error from GCP token endpoint.
type TokenErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	Interval         int    `json:"interval,omitempty"`
}

// currentTokenCacheVersion identifies cache entries whose scope fields follow
// verified-grant semantics rather than pre-verification requested-scope labels.
const currentTokenCacheVersion = 2

// tokenCacheEntry is the JSON representation stored in the host secret store.
type tokenCacheEntry struct {
	AccessToken    string    `json:"accessToken"` //nolint:gosec // Not a credential, JSON field name
	TokenType      string    `json:"tokenType"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Scope          string    `json:"scope,omitempty"`
	ScopesVerified bool      `json:"scopesVerified,omitempty"`
	CacheVersion   int       `json:"cacheVersion,omitempty"`
	CachedAt       time.Time `json:"cachedAt"`
	Flow           auth.Flow `json:"flow,omitempty"`
	SessionID      string    `json:"sessionId,omitempty"`
}

// fingerprintHash produces a stable hash for cache key partitioning.
func fingerprintHash(value string) string {
	h := sha256.Sum256([]byte(value))
	return hex.EncodeToString(h[:8])
}

func (p *Plugin) cleanupTimeoutDuration() time.Duration {
	p.mu.RLock()
	timeout := p.cleanupTimeout
	p.mu.RUnlock()
	if timeout <= 0 {
		return defaultCredentialCleanupTimeout
	}
	return timeout
}

func (p *Plugin) newCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), p.cleanupTimeoutDuration())
}

func (p *Plugin) versionedRefreshKey(ctx context.Context, revID string) string {
	return p.secretKey(ctx, secretSuffixRefreshToken+"."+revID)
}

// storeCredentials securely stores the refresh token and metadata via HostService.
// clientID is the effective OAuth client ID used for the login.
func (p *Plugin) storeCredentials(ctx context.Context, tokenResp *TokenResponse, flow auth.Flow, scopes []string, sessionID string, clientID string) error {
	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return err
	}
	_, err = p.storeCredentialsWithClaims(ctx, cfg, tokenResp, flow, scopes, sessionID, clientID, nil)
	return err
}

// storeCredentialsWithClaims stores the refresh token and metadata under the
// profile write lock and returns the committed SessionID.
func (p *Plugin) storeCredentialsWithClaims(ctx context.Context, cfg *Config, tokenResp *TokenResponse, flow auth.Flow, scopes []string, sessionID string, clientID string, preExtractedClaims *auth.Claims) (string, error) {
	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	return p.storeCredentialsLockedWithSeedAndHook(ctx, cfg, tokenResp, flow, scopes, len(scopes) > 0, sessionID, clientID, preExtractedClaims, false, false, "", nil, nil)
}

// storeCredentialsAndSeedToken atomically commits session credentials, clears
// stale cached access tokens for the profile, and seeds initialToken (stamped
// with the committed SessionID) inside one profile write-lock critical section.
func (p *Plugin) storeCredentialsAndSeedToken(ctx context.Context, cfg *Config, tokenResp *TokenResponse, flow auth.Flow, scopes []string, sessionID string, clientID string, preExtractedClaims *auth.Claims, initialCacheKey string, initialToken *auth.Token) (string, error) {
	return p.storeCredentialsAndSeedTokenWithHook(ctx, cfg, tokenResp, flow, scopes, sessionID, clientID, preExtractedClaims, initialCacheKey, initialToken, nil)
}

// storeCredentialsAndSeedTokenWithHook atomically stages session credentials
// and any initial access-token seed under the profile write lock, invokes
// commitHook (when non-nil) to coordinate external outcome settlement such as
// localhost OAuth callback completion, and rolls back all staged writes to the
// pre-login snapshot if commitHook returns an error.
func (p *Plugin) storeCredentialsAndSeedTokenWithHook(ctx context.Context, cfg *Config, tokenResp *TokenResponse, flow auth.Flow, scopes []string, sessionID string, clientID string, preExtractedClaims *auth.Claims, initialCacheKey string, initialToken *auth.Token, commitHook func(context.Context) error) (string, error) {
	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	return p.storeCredentialsLockedWithSeedAndHook(ctx, cfg, tokenResp, flow, scopes, len(scopes) > 0, sessionID, clientID, preExtractedClaims, false, true, initialCacheKey, initialToken, commitHook)
}

func (p *Plugin) matchesSessionRevisionLocked(ctx context.Context, hostClient *sdkplugin.HostServiceClient, curMeta, expectedMeta *auth.HandlerMetadata, expectedRefreshToken string) (bool, error) {
	expectedRevID := expectedMeta.MetaString(metaKeyRefreshTokenID)
	expectedHash := expectedMeta.MetaString(metaKeyRefreshTokenHash)
	if curMeta.SessionID != expectedMeta.SessionID ||
		curMeta.MetaString(metaKeyRefreshTokenID) != expectedRevID ||
		curMeta.MetaString(metaKeyRefreshTokenHash) != expectedHash ||
		metaBool(curMeta, metaKeyNoRefreshToken) != metaBool(expectedMeta, metaKeyNoRefreshToken) {
		return false, nil
	}
	if expectedRevID == "" && expectedHash == "" && expectedRefreshToken != "" {
		legacyRT, legacyFound, legacyErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixRefreshToken))
		if legacyErr != nil {
			return false, fmt.Errorf("failed to inspect current refresh token: %w", legacyErr)
		}
		if !legacyFound || legacyRT != expectedRefreshToken {
			return false, nil
		}
	}
	return true, nil
}

// storeRotatedCredentials updates stored credentials for a refresh-token
// rotation only if expectedMeta.SessionID and its refresh-token revision/hash
// (or legacy stored refresh token) still match the active session, preserving
// the session's Project and ImpersonateServiceAccount metadata fields.
func (p *Plugin) storeRotatedCredentials(ctx context.Context, cfg *Config, tokenResp *TokenResponse, expectedMeta *auth.HandlerMetadata, expectedRefreshToken string, clientID string) error {
	_, _, err := p.storeRotatedCredentialsWithSession(ctx, cfg, tokenResp, expectedMeta, expectedRefreshToken, clientID)
	return err
}

func (p *Plugin) storeRotatedCredentialsWithSession(ctx context.Context, cfg *Config, tokenResp *TokenResponse, expectedMeta *auth.HandlerMetadata, expectedRefreshToken string, clientID string) (string, bool, error) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return "", false, fmt.Errorf("host service not available")
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	curMetaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
	if err != nil {
		return "", false, fmt.Errorf("failed to inspect current session metadata: %w", err)
	}
	if !found {
		return "", true, nil
	}
	curMeta, parseErr := p.parseMetadata(ctx, curMetaRaw)
	if parseErr != nil {
		if isSessionReplacedInspectErr(parseErr) {
			return "", true, nil
		}
		return "", false, fmt.Errorf("failed to parse current session metadata: %w", parseErr)
	}
	matches, matchErr := p.matchesSessionRevisionLocked(ctx, hostClient, curMeta, expectedMeta, expectedRefreshToken)
	if matchErr != nil {
		return "", false, matchErr
	}
	if !matches {
		return "", true, nil
	}

	preservedCfg := DefaultConfig()
	if cfg != nil {
		*preservedCfg = *cfg
	}
	preservedCfg.Project = expectedMeta.MetaString(MetaKeyProject)
	preservedCfg.ImpersonateServiceAccount = expectedMeta.MetaString(MetaKeyImpersonateServiceAccount)

	committedSessionID, err := p.storeCredentialsLockedWithSeedAndHook(ctx, preservedCfg, tokenResp, expectedMeta.LastLoginFlow, expectedMeta.Scopes, metaBool(expectedMeta, metaKeyScopesVerified), expectedMeta.SessionID, clientID, expectedMeta.Claims, true, false, "", nil, nil)
	return committedSessionID, false, err
}

// touchSessionLastRefresh records refreshedAt on the active session's metadata
// after a non-rotating token mint when the session and refresh-token revision
// still match expectedMeta.
func (p *Plugin) touchSessionLastRefresh(ctx context.Context, expectedMeta *auth.HandlerMetadata, expectedRefreshToken string, refreshedAt time.Time) {
	if ctx.Err() != nil || expectedMeta == nil {
		return
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()
	if ctx.Err() != nil {
		return
	}

	touchCtx, touchCancel := context.WithTimeout(ctx, p.cleanupTimeoutDuration())
	defer touchCancel()

	metadataKey := p.secretKey(touchCtx, secretSuffixMetadata)
	curMetaRaw, found, err := hostClient.GetSecret(touchCtx, metadataKey)
	if err != nil || !found {
		return
	}
	curMeta, parseErr := p.parseMetadata(touchCtx, curMetaRaw)
	if parseErr != nil {
		return
	}
	matches, matchErr := p.matchesSessionRevisionLocked(touchCtx, hostClient, curMeta, expectedMeta, expectedRefreshToken)
	if matchErr != nil || !matches {
		return
	}
	if curMeta.LastRefresh.After(refreshedAt) {
		return
	}
	curMeta.LastRefresh = refreshedAt
	rawBytes, marshalErr := json.Marshal(curMeta)
	if marshalErr != nil {
		return
	}
	if setErr := hostClient.SetSecret(touchCtx, metadataKey, string(rawBytes)); setErr != nil {
		logr.FromContextOrDiscard(ctx).V(1).Info("warning: failed to update session lastRefresh", "error", setErr)
	}
}

func restoreSecretSnapshot(ctx context.Context, hostClient *sdkplugin.HostServiceClient, key string, hadPrev bool, prevRaw string) {
	if hadPrev {
		_ = hostClient.SetSecret(ctx, key, prevRaw)
	} else {
		_ = hostClient.DeleteSecret(ctx, key)
	}
}

func (p *Plugin) storeCredentialsLockedWithSeedAndHook(
	ctx context.Context,
	cfg *Config,
	tokenResp *TokenResponse,
	flow auth.Flow,
	scopes []string,
	scopesVerified bool,
	sessionID string,
	clientID string,
	preExtractedClaims *auth.Claims,
	isRotation bool,
	clearCache bool,
	initialCacheKey string,
	initialToken *auth.Token,
	commitHook func(context.Context) error,
) (string, error) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return "", fmt.Errorf("host service not available")
	}

	if cfg == nil {
		cfg = p.baseConfig()
	}

	claims := preExtractedClaims
	if claims == nil {
		var err error
		claims, err = extractClaims(tokenResp)
		if err != nil {
			claims = &auth.Claims{
				Issuer: "https://accounts.google.com",
			}
		}
	}

	if sessionID == "" {
		sessionID = uuid.New().String()
	}

	hasInitialSeed := clearCache && initialToken != nil && initialCacheKey != "" && initialToken.AccessToken != ""
	requireSeed := clearCache && !isRotation && tokenResp.RefreshToken == "" && isRefreshTokenFlow(flow)
	if requireSeed {
		if !hasInitialSeed {
			return "", fmt.Errorf("cannot commit %s session without a refresh token or initial access token", flow)
		}
		if !initialToken.IsValidFor(DefaultMinValidFor) {
			return "", fmt.Errorf("cannot commit %s session without a refresh token: initial access token lifetime does not satisfy minimum validity (%s)", flow, DefaultMinValidFor)
		}
	}

	var seedFullKey string
	var seedRaw string
	prefix := p.tokenCachePrefix(ctx)
	if hasInitialSeed {
		seeded := *initialToken
		seeded.SessionID = sessionID
		marshaledSeed, seedMarshalErr := marshalTokenCacheEntryWithVerification(&seeded, scopesVerified)
		if seedMarshalErr != nil {
			return "", seedMarshalErr
		}
		seedFullKey = prefix + initialCacheKey
		seedRaw = marshaledSeed
	}

	metadata := &auth.HandlerMetadata{
		Claims:        claims,
		LastLoginFlow: flow,
		ClientID:      clientID,
		Scopes:        scopes,
		SessionID:     sessionID,
	}
	setMetaString(metadata, MetaKeyProject, cfg.Project)
	setMetaString(metadata, MetaKeyImpersonateServiceAccount, cfg.ImpersonateServiceAccount)
	setMetaBool(metadata, metaKeyScopesVerified, scopesVerified)

	var revID string
	if tokenResp.RefreshToken != "" {
		revID = uuid.New().String()
		now := time.Now()
		metadata.ExpiresAt = now.Add(180 * 24 * time.Hour)
		metadata.LastRefresh = now
		setMetaString(metadata, metaKeyRefreshTokenID, revID)
		setMetaString(metadata, metaKeyRefreshTokenHash, fingerprintHash(tokenResp.RefreshToken))
	} else {
		setMetaBool(metadata, metaKeyNoRefreshToken, true)
	}

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return "", fmt.Errorf("failed to marshal metadata: %w", err)
	}
	metadataRaw := string(metadataBytes)

	legacyRefreshKey := p.secretKey(ctx, secretSuffixRefreshToken)
	metadataKey := p.secretKey(ctx, secretSuffixMetadata)

	// Snapshot prior state before writing any secrets so a failed snapshot read
	// never proceeds into an unrecoverable partial write or lost-ack commit.
	prevMetaRaw, hadPrevMeta, prevMetaErr := hostClient.GetSecret(ctx, metadataKey)
	if prevMetaErr != nil {
		return "", fmt.Errorf("reading previous session metadata: %w", prevMetaErr)
	}
	var prevRevID string
	if hadPrevMeta {
		prevRevID = extractRefreshTokenID(prevMetaRaw)
	}

	var prevLegacyRaw string
	var hadPrevLegacy bool
	if !isRotation && tokenResp.RefreshToken != "" {
		var prevLegacyErr error
		prevLegacyRaw, hadPrevLegacy, prevLegacyErr = hostClient.GetSecret(ctx, legacyRefreshKey)
		if prevLegacyErr != nil {
			return "", fmt.Errorf("reading previous refresh token: %w", prevLegacyErr)
		}
	}

	var prevSeedRaw string
	var hadPrevSeed bool
	if hasInitialSeed {
		var prevSeedErr error
		prevSeedRaw, hadPrevSeed, prevSeedErr = hostClient.GetSecret(ctx, seedFullKey)
		if prevSeedErr != nil {
			return "", fmt.Errorf("reading previous cached access token: %w", prevSeedErr)
		}
	}

	var verRefreshKey string
	if revID != "" {
		verRefreshKey = p.versionedRefreshKey(ctx, revID)
	}

	// Guard initial/replacement logins against panics during multi-secret staging
	// or callback settlement so stored session state rolls back to the pre-login
	// snapshot before re-raising the panic. Disarmed once staging and any
	// callback settlement hook succeed.
	committed := isRotation
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if !committed {
			func() {
				defer func() { _ = recover() }()
				reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
				defer reconcileCancel()

				restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
				if tokenResp.RefreshToken != "" {
					restoreSecretSnapshot(reconcileCtx, hostClient, legacyRefreshKey, hadPrevLegacy, prevLegacyRaw)
					if hasInitialSeed {
						restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
					}
					if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
						var verifyMeta auth.HandlerMetadata
						stillReferenced := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.MetaString(metaKeyRefreshTokenID) == revID
						if !stillReferenced {
							_ = hostClient.DeleteSecret(reconcileCtx, verRefreshKey)
						}
					}
				} else if hasInitialSeed {
					if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
						var verifyMeta auth.HandlerMetadata
						stillActive := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.SessionID == sessionID
						if !stillActive {
							restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
						}
					}
				}
			}()
		}
		panic(r)
	}()

	lgr := logr.FromContextOrDiscard(ctx)
	var seededKey string

	if tokenResp.RefreshToken != "" {
		// 1. Write the new refresh token under a unique revision key first so no
		// existing or concurrent login's refresh token is overwritten before
		// metadata commits.
		if err := hostClient.SetSecret(ctx, verRefreshKey, tokenResp.RefreshToken); err != nil {
			reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
			_ = hostClient.DeleteSecret(reconcileCtx, verRefreshKey)
			reconcileCancel()
			return "", fmt.Errorf("failed to store refresh token: %w", err)
		}

		// 2. Write metadata pointing at verRefreshKey and its SHA-256 fingerprint.
		// Reconcile SetSecret errors via bounded read-back: restore prior metadata
		// on failed logins, and delete verRefreshKey only after confirming
		// metadataKey does not reference revID.
		if err := hostClient.SetSecret(ctx, metadataKey, metadataRaw); err != nil {
			reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
			curMetaRaw, curFound, readErr := hostClient.GetSecret(reconcileCtx, metadataKey)
			if readErr != nil {
				reconcileCancel()
				return "", fmt.Errorf("failed to store metadata: %w", err)
			}

			var curMeta auth.HandlerMetadata
			committedOurRev := curFound && json.Unmarshal([]byte(curMetaRaw), &curMeta) == nil && curMeta.MetaString(metaKeyRefreshTokenID) == revID
			if !committedOurRev {
				_ = hostClient.DeleteSecret(reconcileCtx, verRefreshKey)
				reconcileCancel()
				return "", fmt.Errorf("failed to store metadata: %w", err)
			}

			// During refresh-token rotation the previous grant was already consumed
			// by Google, so keep the committed rotation rather than rolling back.
			if !isRotation {
				restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
				if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
					var verifyMeta auth.HandlerMetadata
					stillReferenced := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.MetaString(metaKeyRefreshTokenID) == revID
					if !stillReferenced {
						_ = hostClient.DeleteSecret(reconcileCtx, verRefreshKey)
					}
				}
				reconcileCancel()
				return "", fmt.Errorf("failed to store metadata: %w", err)
			}
			reconcileCancel()
		}

		// 3. Mirror refresh token to legacyRefreshKey. Consumed refresh-token
		// rotations detach from caller cancellation so persistence completes
		// cleanly; initial/replacement logins honor caller cancellation and roll back.
		var mirrorCtx context.Context
		var mirrorCancel context.CancelFunc
		if isRotation {
			mirrorCtx, mirrorCancel = p.newCleanupContext(ctx)
		} else {
			mirrorCtx, mirrorCancel = context.WithTimeout(ctx, p.cleanupTimeoutDuration())
		}
		if err := hostClient.SetSecret(mirrorCtx, legacyRefreshKey, tokenResp.RefreshToken); err != nil {
			lgr.V(1).Info("warning: failed to mirror refresh token to legacy secret key", "error", err)
		}
		mirrorCancel()

		// 4. Stage initial access token before commitHook so cancellation during
		// any write rolls back cleanly before stale cache entries or prior
		// refresh-token revisions are deleted.
		if hasInitialSeed {
			var seedCtx context.Context
			var seedCancel context.CancelFunc
			if isRotation {
				seedCtx, seedCancel = p.newCleanupContext(ctx)
			} else {
				seedCtx, seedCancel = context.WithTimeout(ctx, p.cleanupTimeoutDuration())
			}
			if seedErr := hostClient.SetSecret(seedCtx, seedFullKey, seedRaw); seedErr != nil {
				lgr.V(1).Info("failed to seed initial access token", "error", seedErr)
			} else {
				seededKey = seedFullKey
			}
			seedCancel()
		}

		rollbackStagedRefreshWrite := func() {
			reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
			defer reconcileCancel()
			restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
			restoreSecretSnapshot(reconcileCtx, hostClient, legacyRefreshKey, hadPrevLegacy, prevLegacyRaw)
			if hasInitialSeed {
				restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
			}
			if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
				var verifyMeta auth.HandlerMetadata
				stillReferenced := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.MetaString(metaKeyRefreshTokenID) == revID
				if !stillReferenced {
					_ = hostClient.DeleteSecret(reconcileCtx, verRefreshKey)
				}
			}
		}

		if commitHook != nil {
			if hookErr := commitHook(ctx); hookErr != nil {
				rollbackStagedRefreshWrite()
				return "", hookErr
			}
		} else if !isRotation && ctx.Err() != nil {
			rollbackStagedRefreshWrite()
			return "", ctx.Err()
		}
		committed = true
	} else {
		// For refresh-token-less user sessions, stage the initial access token
		// BEFORE mutating metadata or clearing prior credentials/cache so a seed
		// failure preserves the previous session and cache intact.
		if hasInitialSeed {
			if seedErr := hostClient.SetSecret(ctx, seedFullKey, seedRaw); seedErr != nil {
				reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
				restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
				reconcileCancel()
				if requireSeed {
					return "", fmt.Errorf("failed to seed initial access token: %w", seedErr)
				}
				lgr.V(1).Info("failed to seed initial access token", "error", seedErr)
			} else {
				seededKey = seedFullKey
			}
		}

		if err := hostClient.SetSecret(ctx, metadataKey, metadataRaw); err != nil {
			reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
			curMetaRaw, curFound, readErr := hostClient.GetSecret(reconcileCtx, metadataKey)
			if readErr == nil {
				var curMeta auth.HandlerMetadata
				committedOurSession := curFound && json.Unmarshal([]byte(curMetaRaw), &curMeta) == nil && curMeta.SessionID == sessionID
				if !committedOurSession {
					if seededKey != "" {
						restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
					}
				} else {
					restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
					if seededKey != "" {
						if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
							var verifyMeta auth.HandlerMetadata
							stillActive := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.SessionID == sessionID
							if !stillActive {
								restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
							}
						}
					}
				}
			}
			reconcileCancel()
			return "", fmt.Errorf("failed to store metadata: %w", err)
		}

		rollbackStagedNoRefreshWrite := func() {
			reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
			defer reconcileCancel()
			restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
			if hasInitialSeed {
				if verifyRaw, verifyFound, verifyErr := hostClient.GetSecret(reconcileCtx, metadataKey); verifyErr == nil {
					var verifyMeta auth.HandlerMetadata
					stillActive := verifyFound && json.Unmarshal([]byte(verifyRaw), &verifyMeta) == nil && verifyMeta.SessionID == sessionID
					if !stillActive {
						restoreSecretSnapshot(reconcileCtx, hostClient, seedFullKey, hadPrevSeed, prevSeedRaw)
					}
				}
			}
		}

		if commitHook != nil {
			if hookErr := commitHook(ctx); hookErr != nil {
				rollbackStagedNoRefreshWrite()
				return "", hookErr
			}
		} else if !isRotation && ctx.Err() != nil {
			rollbackStagedNoRefreshWrite()
			return "", ctx.Err()
		}
		committed = true

		cleanupCtx, cleanupCancel := p.newCleanupContext(ctx)
		_ = hostClient.DeleteSecret(cleanupCtx, legacyRefreshKey)
		cleanupCancel()
	}

	// 5. Clear stale cached tokens (preserving seededKey) and garbage-collect
	// the superseded refresh-token revision now that commit has succeeded.
	if clearCache {
		cleanupCtx, cleanupCancel := p.newCleanupContext(ctx)
		cacheClearExceptWithPrefix(cleanupCtx, lgr, hostClient, prefix, seededKey)
		cleanupCancel()
	}

	if prevRevID != "" && prevRevID != revID {
		cleanupCtx, cleanupCancel := p.newCleanupContext(ctx)
		if curMetaRaw, curFound, curErr := hostClient.GetSecret(cleanupCtx, metadataKey); curErr == nil && curFound {
			if extractRefreshTokenID(curMetaRaw) != prevRevID {
				_ = hostClient.DeleteSecret(cleanupCtx, p.versionedRefreshKey(ctx, prevRevID))
			}
		}
		cleanupCancel()
	}

	return sessionID, nil
}

// storeMetadataOnly stores metadata without a refresh token (for SA/WI/metadata/gcloud_adc flows).
func (p *Plugin) storeMetadataOnly(ctx context.Context, claims *auth.Claims, flow auth.Flow, scopes []string) error {
	_, err := p.storeMetadataWithInitialToken(ctx, claims, flow, scopes, false, "", false, "", nil)
	return err
}

// storeMetadataAndSeedToken atomically commits metadata, clears stale cached
// tokens for the profile, and seeds initialToken (stamped with the committed
// SessionID) inside one profile write-lock critical section.
func (p *Plugin) storeMetadataAndSeedToken(ctx context.Context, claims *auth.Claims, flow auth.Flow, scopes []string, initialCacheKey string, initialToken *auth.Token) (string, error) {
	return p.storeMetadataWithInitialToken(ctx, claims, flow, scopes, false, "", true, initialCacheKey, initialToken)
}

// storeGcloudADCMetadataAndSeedToken atomically commits gcloud_adc metadata
// bound to credentialFingerprint and seeds initialToken with matching scope
// verification state under the profile write lock.
func (p *Plugin) storeGcloudADCMetadataAndSeedToken(ctx context.Context, claims *auth.Claims, scopes []string, scopesVerified bool, credentialFingerprint, initialCacheKey string, initialToken *auth.Token) (string, error) {
	return p.storeMetadataWithInitialToken(ctx, claims, auth.FlowGcloudADC, scopes, scopesVerified, credentialFingerprint, true, initialCacheKey, initialToken)
}

func (p *Plugin) storeMetadataWithInitialToken(ctx context.Context, claims *auth.Claims, flow auth.Flow, scopes []string, scopesVerified bool, credentialFingerprint string, clearCache bool, initialCacheKey string, initialToken *auth.Token) (string, error) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return "", fmt.Errorf("host service not available")
	}

	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return "", err
	}

	mu := p.profileLock(ctx)
	mu.Lock()
	defer mu.Unlock()

	metadataKey := p.secretKey(ctx, secretSuffixMetadata)
	prevMetaRaw, hadPrevMeta, prevMetaErr := hostClient.GetSecret(ctx, metadataKey)
	if prevMetaErr != nil {
		return "", fmt.Errorf("reading previous session metadata: %w", prevMetaErr)
	}
	var prevRevID string
	if hadPrevMeta {
		prevRevID = extractRefreshTokenID(prevMetaRaw)
	}

	sessionID := uuid.New().String()
	metadata := &auth.HandlerMetadata{
		Claims:        claims,
		LastLoginFlow: flow,
		Scopes:        scopes,
		SessionID:     sessionID,
	}
	setMetaString(metadata, MetaKeyProject, cfg.Project)
	setMetaString(metadata, MetaKeyImpersonateServiceAccount, cfg.ImpersonateServiceAccount)
	setMetaBool(metadata, metaKeyScopesVerified, scopesVerified)
	setMetaString(metadata, metaKeyCredentialFingerprint, credentialFingerprint)
	setMetaBool(metadata, metaKeyNoRefreshToken, true)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return "", fmt.Errorf("failed to marshal metadata: %w", err)
	}

	if err := hostClient.SetSecret(ctx, metadataKey, string(metadataBytes)); err != nil {
		reconcileCtx, reconcileCancel := p.newCleanupContext(ctx)
		if curMetaRaw, curFound, readErr := hostClient.GetSecret(reconcileCtx, metadataKey); readErr == nil && curFound {
			var curMeta auth.HandlerMetadata
			if json.Unmarshal([]byte(curMetaRaw), &curMeta) == nil && curMeta.SessionID == sessionID {
				restoreSecretSnapshot(reconcileCtx, hostClient, metadataKey, hadPrevMeta, prevMetaRaw)
			}
		}
		reconcileCancel()
		return "", fmt.Errorf("failed to store metadata: %w", err)
	}

	// Clean up any stale refresh tokens from an earlier interactive/device_code
	// session in this profile so GetStatus/GetToken do not treat this profile as
	// refresh-token-backed.
	cleanupCtx, cleanupCancel := p.newCleanupContext(ctx)
	_ = hostClient.DeleteSecret(cleanupCtx, p.secretKey(ctx, secretSuffixRefreshToken))
	if prevRevID != "" {
		_ = hostClient.DeleteSecret(cleanupCtx, p.versionedRefreshKey(ctx, prevRevID))
	}
	cleanupCancel()

	if clearCache {
		lgr := logr.FromContextOrDiscard(ctx)
		prefix := p.tokenCachePrefix(ctx)
		var seededKey string
		if initialToken != nil && initialCacheKey != "" && initialToken.AccessToken != "" {
			seeded := *initialToken
			seeded.SessionID = sessionID
			if err := cacheSetWithPrefixVerified(ctx, hostClient, prefix, initialCacheKey, &seeded, scopesVerified); err != nil {
				lgr.V(1).Info("failed to seed initial access token", "error", err)
			} else {
				seededKey = prefix + initialCacheKey
			}
		}
		clearCtx, clearCancel := p.newCleanupContext(ctx)
		cacheClearExceptWithPrefix(clearCtx, lgr, hostClient, prefix, seededKey)
		clearCancel()
	}

	return sessionID, nil
}

// inspectStoredMetadataAndRefresh reads metadata and any associated refresh
// token atomically under the profile read lock.
func (p *Plugin) inspectStoredMetadataAndRefresh(ctx context.Context) (*auth.HandlerMetadata, string, bool, error) {
	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	return p.inspectStoredMetadataAndRefreshUnlocked(ctx)
}

func isRefreshTokenFlow(flow auth.Flow) bool {
	return flow == auth.FlowInteractive || flow == auth.FlowDeviceCode
}

func (p *Plugin) inspectStoredMetadataAndRefreshUnlocked(ctx context.Context) (*auth.HandlerMetadata, string, bool, error) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return nil, "", false, fmt.Errorf("host service not available")
	}

	metaRaw, metaFound, metaErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
	if metaErr != nil {
		return nil, "", false, metaErr
	}
	if !metaFound {
		return nil, "", false, fmt.Errorf("%w: %s", errMetadataNotFound, p.secretKey(ctx, secretSuffixMetadata))
	}

	metadata, err := p.parseMetadata(ctx, metaRaw)
	if err != nil {
		return nil, "", false, err
	}

	if !isRefreshTokenFlow(metadata.LastLoginFlow) || metaBool(metadata, metaKeyNoRefreshToken) {
		return metadata, "", false, nil
	}

	revID := metadata.MetaString(metaKeyRefreshTokenID)
	expectedHash := metadata.MetaString(metaKeyRefreshTokenHash)
	if revID == "" && expectedHash == "" {
		return nil, "", false, fmt.Errorf("%w: missing refresh token binding", errInconsistentSession)
	}

	var refreshToken string
	if revID != "" {
		verRT, verFound, verErr := hostClient.GetSecret(ctx, p.versionedRefreshKey(ctx, revID))
		if verErr != nil {
			return nil, "", false, verErr
		}
		if !verFound || verRT == "" {
			return nil, "", false, errInconsistentSession
		}
		refreshToken = verRT
	} else {
		legacyRT, legacyFound, legacyErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixRefreshToken))
		if legacyErr != nil {
			return nil, "", false, legacyErr
		}
		if !legacyFound || legacyRT == "" || fingerprintHash(legacyRT) != expectedHash {
			return nil, "", false, errInconsistentSession
		}
		refreshToken = legacyRT
	}

	// When metadata bound a specific refresh token hash, require a matching token.
	if expectedHash != "" && fingerprintHash(refreshToken) != expectedHash {
		return nil, "", false, errInconsistentSession
	}

	return metadata, refreshToken, true, nil
}

// loadSessionCredentials atomically loads a refresh-token-backed session
// (refresh token + metadata) for mintToken.
func (p *Plugin) loadSessionCredentials(ctx context.Context) (string, *auth.HandlerMetadata, error) {
	metadata, refreshToken, hasRefresh, err := p.inspectStoredMetadataAndRefresh(ctx)
	if err != nil {
		if errors.Is(err, errInconsistentSession) || errors.Is(err, errLegacyMetadata) {
			return "", nil, fmt.Errorf("%w: %w", ErrNotAuthenticated, err)
		}
		return "", nil, ErrNotAuthenticated
	}
	if !hasRefresh || refreshToken == "" {
		return "", nil, ErrNotAuthenticated
	}
	return refreshToken, metadata, nil
}

// readFlowSessionID returns the stored SessionID when the profile's stored
// metadata matches expectedFlow and (when expectedPrincipal is non-empty)
// matches the stored principal claim, or "" otherwise.
func (p *Plugin) readFlowSessionID(ctx context.Context, expectedFlow auth.Flow, expectedPrincipal string) string {
	metadata, err := p.loadMetadata(ctx)
	if err != nil || metadata == nil || metadata.LastLoginFlow != expectedFlow {
		return ""
	}
	if expectedPrincipal != "" {
		if metadata.Claims == nil {
			return ""
		}
		switch expectedFlow { //nolint:exhaustive // only principal-bound non-interactive flows pass expectedPrincipal
		case auth.FlowServicePrincipal:
			if metadata.Claims.Email != expectedPrincipal && metadata.Claims.Subject != expectedPrincipal {
				return ""
			}
		case auth.FlowWorkloadIdentity:
			if metadata.Claims.Subject != expectedPrincipal {
				return ""
			}
		}
	}
	return metadata.SessionID
}

// cacheTokenForSession writes token into the profile's token cache under the
// profile read lock after verifying that any non-empty token.SessionID still
// matches the profile's active SessionID (preventing stale mints from
// resurrecting tokens after Logout or overwriting a replacement Login).
func (p *Plugin) cacheTokenForSession(ctx context.Context, cacheKey string, token *auth.Token) {
	p.cacheUserTokenForSession(ctx, cacheKey, token, false)
}

func (p *Plugin) cacheUserTokenForSession(ctx context.Context, cacheKey string, token *auth.Token, scopesVerified bool) {
	p.cacheUserTokenWithFingerprint(ctx, cacheKey, token, scopesVerified, "")
}

func (p *Plugin) cacheUserTokenWithFingerprint(ctx context.Context, cacheKey string, token *auth.Token, scopesVerified bool, credentialFingerprint string) {
	if token == nil || token.AccessToken == "" {
		return
	}
	if token.SessionID == "" && isRefreshTokenFlow(token.Flow) {
		return
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return
	}

	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	if token.SessionID != "" {
		metaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
		if err != nil || !found || metaRaw == "" {
			return
		}
		curMeta, parseErr := p.parseMetadata(ctx, metaRaw)
		if parseErr != nil || curMeta.SessionID != token.SessionID {
			return
		}
	} else if credentialFingerprint != "" {
		metaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
		if err != nil {
			return
		}
		if found && metaRaw != "" {
			curMeta, parseErr := p.parseMetadata(ctx, metaRaw)
			if parseErr != nil {
				return
			}
			storedFP := curMeta.MetaString(metaKeyCredentialFingerprint)
			if curMeta.SessionID != "" && (curMeta.LastLoginFlow != auth.FlowGcloudADC || (storedFP != "" && storedFP == credentialFingerprint)) {
				return
			}
		}
	} else if token.Flow == auth.FlowMetadata {
		metaRaw, found, err := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
		if err != nil {
			return
		}
		if found && metaRaw != "" {
			curMeta, parseErr := p.parseMetadata(ctx, metaRaw)
			if parseErr != nil || curMeta.SessionID != "" || curMeta.LastLoginFlow != auth.FlowMetadata {
				return
			}
		}
	}

	if cacheSetErr := cacheSetWithPrefixVerified(ctx, hostClient, p.tokenCachePrefix(ctx), cacheKey, token, scopesVerified); cacheSetErr != nil {
		logr.FromContextOrDiscard(ctx).V(1).Info("failed to cache token", "error", cacheSetErr)
	}
}

// loadRefreshToken loads the stored refresh token from the host secret store,
// preferring the metadata-bound versioned secret when session metadata exists.
func (p *Plugin) loadRefreshToken(ctx context.Context) (string, error) {
	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	if _, rt, hasRefresh, err := p.inspectStoredMetadataAndRefreshUnlocked(ctx); err == nil && hasRefresh {
		return rt, nil
	}
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return "", fmt.Errorf("host service not available")
	}
	if _, metaFound, metaErr := hostClient.GetSecret(ctx, p.secretKey(ctx, secretSuffixMetadata)); metaErr == nil && !metaFound {
		return p.getSecret(ctx, p.secretKey(ctx, secretSuffixRefreshToken))
	}
	return "", fmt.Errorf("stored session credentials are missing or inconsistent")
}

// loadMetadata loads the stored token metadata from the host secret store.
func (p *Plugin) loadMetadata(ctx context.Context) (*auth.HandlerMetadata, error) {
	mu := p.profileLock(ctx)
	mu.RLock()
	defer mu.RUnlock()

	raw, err := p.getSecret(ctx, p.secretKey(ctx, secretSuffixMetadata))
	if err != nil {
		return nil, err
	}

	return p.parseMetadata(ctx, raw)
}

// getSecret retrieves a secret value from the host secret store.
func (p *Plugin) getSecret(ctx context.Context, key string) (string, error) {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return "", fmt.Errorf("host service not available")
	}

	value, found, err := hostClient.GetSecret(ctx, key)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("secret not found: %s", key)
	}
	return value, nil
}

// secretExists checks if a secret exists in the host secret store.
func (p *Plugin) secretExists(ctx context.Context, key string) bool {
	hostClient := p.hostClient(ctx)
	if hostClient == nil {
		return false
	}

	_, found, err := hostClient.GetSecret(ctx, key)
	return err == nil && found
}

// extractClaims extracts normalized claims from a GCP token response.
// Uses the ID token (JWT) if available.
func extractClaims(tokenResp *TokenResponse) (*auth.Claims, error) {
	if tokenResp.IDToken == "" {
		return &auth.Claims{
			Issuer: "https://accounts.google.com",
		}, nil
	}

	return extractClaimsFromIDToken(tokenResp.IDToken)
}

// extractClaimsFromIDToken extracts claims from a GCP ID token JWT.
func extractClaimsFromIDToken(idToken string) (*auth.Claims, error) {
	parts := strings.SplitN(idToken, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid ID token format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode ID token payload: %w", err)
	}

	var idTokenClaims struct {
		Issuer    string `json:"iss"`
		Subject   string `json:"sub"`
		Email     string `json:"email"`
		Name      string `json:"name"`
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
	}

	if err := json.Unmarshal(payload, &idTokenClaims); err != nil {
		return nil, fmt.Errorf("failed to parse ID token claims: %w", err)
	}

	username := ""
	if idTokenClaims.Email != "" {
		if idx := strings.Index(idTokenClaims.Email, "@"); idx > 0 {
			username = idTokenClaims.Email[:idx]
		}
	}

	issuer := idTokenClaims.Issuer
	if issuer == "" {
		issuer = "https://accounts.google.com"
	}

	return &auth.Claims{
		Issuer:   issuer,
		Subject:  idTokenClaims.Subject,
		Email:    idTokenClaims.Email,
		Name:     idTokenClaims.Name,
		Username: username,
		IssuedAt: time.Unix(idTokenClaims.IssuedAt, 0),
	}, nil
}

const idTokenClockSkewLeeway = 30 * time.Second

type jwtAudience []string

func (a *jwtAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*a = list
		return nil
	}
	return fmt.Errorf("invalid aud claim format")
}

// validateAndExtractIDTokenClaims decodes and validates an OIDC ID token
// returned directly over TLS from Google's token endpoint against JWS
// structure, Google's issuer, the effective OAuth client ID audience (and azp
// when present), non-empty subject, and token lifetime before credentials are
// committed.
func validateAndExtractIDTokenClaims(idToken, expectedClientID string, now time.Time) (*auth.Claims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("invalid ID token format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("failed to decode ID token header: %w", err)
	}
	var rawHeader struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil {
		return nil, fmt.Errorf("failed to parse ID token header: %w", err)
	}
	if strings.TrimSpace(rawHeader.Alg) == "" || strings.EqualFold(strings.TrimSpace(rawHeader.Alg), "none") {
		return nil, fmt.Errorf("invalid ID token: unsupported alg %q", sanitizeControlChars(rawHeader.Alg))
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode ID token payload: %w", err)
	}

	var rawClaims struct {
		Issuer          string      `json:"iss"`
		Subject         string      `json:"sub"`
		Audience        jwtAudience `json:"aud"`
		AuthorizedParty string      `json:"azp"`
		Email           string      `json:"email"`
		Name            string      `json:"name"`
		IssuedAt        int64       `json:"iat"`
		ExpiresAt       int64       `json:"exp"`
		NotBefore       int64       `json:"nbf"`
	}
	if err := json.Unmarshal(payload, &rawClaims); err != nil {
		return nil, fmt.Errorf("failed to parse ID token claims: %w", err)
	}

	if rawClaims.Issuer != "https://accounts.google.com" && rawClaims.Issuer != "accounts.google.com" {
		return nil, fmt.Errorf("invalid ID token issuer %q", sanitizeControlChars(rawClaims.Issuer))
	}
	if strings.TrimSpace(rawClaims.Subject) == "" {
		return nil, fmt.Errorf("invalid ID token: missing sub claim")
	}
	if expectedClientID == "" || !slices.Contains([]string(rawClaims.Audience), expectedClientID) {
		return nil, fmt.Errorf("invalid ID token: aud claim does not match client ID")
	}
	if rawClaims.AuthorizedParty != "" && rawClaims.AuthorizedParty != expectedClientID {
		return nil, fmt.Errorf("invalid ID token: azp claim does not match client ID")
	}
	if rawClaims.ExpiresAt <= 0 || !time.Unix(rawClaims.ExpiresAt, 0).Add(idTokenClockSkewLeeway).After(now) {
		return nil, fmt.Errorf("invalid ID token: token is expired or missing exp claim")
	}
	if rawClaims.NotBefore > 0 && now.Add(idTokenClockSkewLeeway).Before(time.Unix(rawClaims.NotBefore, 0)) {
		return nil, fmt.Errorf("invalid ID token: token is not yet valid (nbf)")
	}

	username := ""
	if rawClaims.Email != "" {
		if idx := strings.Index(rawClaims.Email, "@"); idx > 0 {
			username = rawClaims.Email[:idx]
		}
	}

	return &auth.Claims{
		Issuer:   rawClaims.Issuer,
		Subject:  rawClaims.Subject,
		Email:    rawClaims.Email,
		Name:     rawClaims.Name,
		Username: username,
		IssuedAt: time.Unix(rawClaims.IssuedAt, 0),
	}, nil
}

func tokenPrefixFromContext(ctx context.Context) string {
	profile := auth.ProfileFromContext(ctx)
	if profile == "" {
		return SecretKeyTokenPrefix
	}
	return secretKeyBase + "." + hex.EncodeToString([]byte(profile)) + "." + secretSuffixTokenPrefix
}

// cacheGet retrieves a cached token from the host secret store for ctx's profile.
func cacheGet(ctx context.Context, hostClient *sdkplugin.HostServiceClient, cacheKey string) (*auth.Token, error) {
	return cacheGetWithPrefix(ctx, hostClient, tokenPrefixFromContext(ctx), cacheKey)
}

func cacheGetWithPrefix(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix, cacheKey string) (*auth.Token, error) {
	tok, _, _, err := cacheGetEntryWithPrefix(ctx, hostClient, prefix, cacheKey)
	return tok, err
}

func cacheGetEntryWithPrefix(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix, cacheKey string) (*auth.Token, bool, int, error) {
	fullKey := prefix + cacheKey
	value, found, err := hostClient.GetSecret(ctx, fullKey)
	if err != nil {
		return nil, false, 0, err
	}
	if !found {
		return nil, false, 0, nil
	}

	var entry tokenCacheEntry
	if err := json.Unmarshal([]byte(value), &entry); err != nil {
		return nil, false, 0, fmt.Errorf("failed to unmarshal cached token: %w", err)
	}

	return &auth.Token{
		AccessToken: entry.AccessToken,
		TokenType:   entry.TokenType,
		ExpiresAt:   entry.ExpiresAt,
		Scope:       entry.Scope,
		CachedAt:    entry.CachedAt,
		Flow:        entry.Flow,
		SessionID:   entry.SessionID,
	}, entry.ScopesVerified, entry.CacheVersion, nil
}

// cacheSet stores a token in the host secret store cache for ctx's profile.
func cacheSet(ctx context.Context, hostClient *sdkplugin.HostServiceClient, cacheKey string, token *auth.Token) error {
	return cacheSetWithPrefix(ctx, hostClient, tokenPrefixFromContext(ctx), cacheKey, token)
}

func marshalTokenCacheEntryWithVerification(token *auth.Token, scopesVerified bool) (string, error) {
	entry := tokenCacheEntry{
		AccessToken:    token.AccessToken,
		TokenType:      token.TokenType,
		ExpiresAt:      token.ExpiresAt,
		Scope:          token.Scope,
		ScopesVerified: scopesVerified,
		CacheVersion:   currentTokenCacheVersion,
		CachedAt:       time.Now(),
		Flow:           token.Flow,
		SessionID:      token.SessionID,
	}

	data, err := json.Marshal(entry) //nolint:gosec // intentional: caching token data in host secret store
	if err != nil {
		return "", fmt.Errorf("failed to marshal token for caching: %w", err)
	}
	return string(data), nil
}

func cacheSetWithPrefix(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix, cacheKey string, token *auth.Token) error {
	return cacheSetWithPrefixVerified(ctx, hostClient, prefix, cacheKey, token, false)
}

func cacheSetWithPrefixVerified(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix, cacheKey string, token *auth.Token, scopesVerified bool) error {
	raw, err := marshalTokenCacheEntryWithVerification(token, scopesVerified)
	if err != nil {
		return err
	}
	return hostClient.SetSecret(ctx, prefix+cacheKey, raw)
}

// cacheClear removes all cached tokens from the host secret store for ctx's profile.
func cacheClear(ctx context.Context, lgr logr.Logger, hostClient *sdkplugin.HostServiceClient) {
	cacheClearWithPrefix(ctx, lgr, hostClient, tokenPrefixFromContext(ctx))
}

func cacheClearWithPrefix(ctx context.Context, lgr logr.Logger, hostClient *sdkplugin.HostServiceClient, prefix string) {
	cacheClearExceptWithPrefix(ctx, lgr, hostClient, prefix, "")
}

func cacheClearExceptWithPrefix(ctx context.Context, lgr logr.Logger, hostClient *sdkplugin.HostServiceClient, prefix, keepFullKey string) {
	keys, err := hostClient.ListSecretsByPrefix(ctx, prefix)
	if err != nil {
		lgr.V(1).Info("failed to list cached tokens", "error", err)
		return
	}
	for _, key := range keys {
		if keepFullKey != "" && key == keepFullKey {
			continue
		}
		if err := hostClient.DeleteSecret(ctx, key); err != nil {
			lgr.V(1).Info("failed to delete cached token", "key", key, "error", err)
		}
	}
}

// cacheListEntries lists all cached token entries for ctx's profile.
func cacheListEntries(ctx context.Context, hostClient *sdkplugin.HostServiceClient) ([]*auth.CachedTokenInfo, error) {
	return cacheListEntriesWithPrefix(ctx, hostClient, tokenPrefixFromContext(ctx))
}

func cacheListEntriesWithPrefix(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix string) ([]*auth.CachedTokenInfo, error) {
	keys, err := hostClient.ListSecretsByPrefix(ctx, prefix)
	if err != nil {
		return nil, err
	}

	var results []*auth.CachedTokenInfo
	for _, key := range keys {
		value, found, err := hostClient.GetSecret(ctx, key)
		if err != nil || !found {
			continue
		}

		var entry tokenCacheEntry
		if err := json.Unmarshal([]byte(value), &entry); err != nil {
			continue
		}

		scope := entry.Scope
		if scope == "" {
			scope = strings.TrimPrefix(key, prefix)
		}
		results = append(results, &auth.CachedTokenInfo{
			Handler:   HandlerName,
			TokenKind: "access",
			TokenType: entry.TokenType,
			Scope:     scope,
			Flow:      entry.Flow,
			ExpiresAt: entry.ExpiresAt,
			CachedAt:  entry.CachedAt,
			IsExpired: !entry.ExpiresAt.IsZero() && time.Now().After(entry.ExpiresAt),
			SessionID: entry.SessionID,
		})
	}

	return results, nil
}

// cachePurgeExpired removes expired tokens for ctx's profile and returns the count removed.
func cachePurgeExpired(ctx context.Context, hostClient *sdkplugin.HostServiceClient) (int, error) {
	return cachePurgeExpiredWithPrefix(ctx, hostClient, tokenPrefixFromContext(ctx))
}

func cachePurgeExpiredWithPrefix(ctx context.Context, hostClient *sdkplugin.HostServiceClient, prefix string) (int, error) {
	keys, err := hostClient.ListSecretsByPrefix(ctx, prefix)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, key := range keys {
		value, found, err := hostClient.GetSecret(ctx, key)
		if err != nil || !found {
			continue
		}

		var entry tokenCacheEntry
		if err := json.Unmarshal([]byte(value), &entry); err != nil {
			continue
		}

		if !entry.ExpiresAt.IsZero() && time.Now().After(entry.ExpiresAt) {
			if err := hostClient.DeleteSecret(ctx, key); err == nil {
				count++
			}
		}
	}

	return count, nil
}

// buildCacheKey constructs a cache key from flow, fingerprint, and scope.
// Scopes are normalized (canonicalized and sorted) so that equivalent scope sets
// always produce the same cache key regardless of input ordering or alias form.
func buildCacheKey(flow auth.Flow, fingerprint, scope string) string {
	raw := string(flow) + ":" + fingerprint + ":" + normalizeScope(scope)
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// googleScopeAliases maps short OpenID Connect scope aliases to their canonical
// long-form Google URLs. Google's token endpoint returns long forms regardless
// of which form was requested.
var googleScopeAliases = map[string]string{
	"email":   "https://www.googleapis.com/auth/userinfo.email",
	"profile": "https://www.googleapis.com/auth/userinfo.profile",
}

const (
	scopeCloudPlatform         = "https://www.googleapis.com/auth/cloud-platform"
	scopeCloudPlatformReadOnly = "https://www.googleapis.com/auth/cloud-platform.read-only"
)

// googleInternalNonRequestableScopes lists internal scope URIs that Google's
// token endpoint may include in responses (such as RAPT reauth markers) that
// cannot be passed back on an authorization request URL.
var googleInternalNonRequestableScopes = map[string]struct{}{
	"https://www.googleapis.com/auth/accounts.reauth": {},
	"https://accounts.google.com/o/oauth2/revoke":     {},
}

// canonicalizeGoogleScope maps short OpenID Connect scope aliases ("email",
// "profile") to their canonical Google OAuth URLs so short and canonical forms
// compare equal in both directions.
func canonicalizeGoogleScope(scope string) string {
	if canonical, ok := googleScopeAliases[scope]; ok {
		return canonical
	}
	return scope
}

// preferredCLIRequestScope maps canonical Google userinfo URLs back to their
// concise OIDC aliases for human-facing CLI login remediation hints.
func preferredCLIRequestScope(scope string) string {
	switch scope {
	case "https://www.googleapis.com/auth/userinfo.email":
		return "email"
	case "https://www.googleapis.com/auth/userinfo.profile":
		return "profile"
	default:
		return scope
	}
}

// isScopeSatisfied reports whether canonicalized requested scope canon is
// satisfied by grantedSet, accounting for Google Cloud's one-way superset rule
// where full cloud-platform access covers cloud-platform.read-only (never the reverse).
func isScopeSatisfied(canon string, grantedSet map[string]struct{}) bool {
	if _, ok := grantedSet[canon]; ok {
		return true
	}
	if canon == scopeCloudPlatformReadOnly {
		_, ok := grantedSet[scopeCloudPlatform]
		return ok
	}
	return false
}

// isValidOAuthScopeToken reports whether tok satisfies RFC 6749 Section 3.3
// scope-token syntax (non-empty printable ASCII 0x21..0x7e excluding '"' and '\\').
func isValidOAuthScopeToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

// splitASCIIScopeEntry splits a single scope string on horizontal ASCII
// whitespace (' ' and '\t') while preserving exact token bytes without length
// truncation or control-character stripping.
func splitASCIIScopeEntry(entry string) []string {
	var out []string
	start := -1
	for i := 0; i < len(entry); i++ {
		if entry[i] == ' ' || entry[i] == '\t' {
			if start >= 0 {
				out = append(out, entry[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, entry[start:])
	}
	return out
}

// splitScopes splits space/tab-delimited scope entries and deduplicates exact
// scope tokens while preserving order without mutating or truncating values.
func splitScopes(scopes []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(scopes))
	for _, entry := range scopes {
		for _, tok := range splitASCIIScopeEntry(entry) {
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out
}

// parseScopeList splits and validates OAuth 2.0 scope entries, rejecting any
// non-whitespace token that violates RFC 6749 Section 3.3 scope-token syntax.
func parseScopeList(entries []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		for _, tok := range splitASCIIScopeEntry(entry) {
			if !isValidOAuthScopeToken(tok) {
				return nil, fmt.Errorf("malformed OAuth scope token %q", sanitizeControlChars(tok))
			}
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out, nil
}

// parseScopeString splits and validates a CLI/request OAuth 2.0 scope string.
func parseScopeString(raw string) ([]string, error) {
	return parseScopeList([]string{raw})
}

// parseResponseScopeString validates a token-endpoint `scope` field per
// RFC 6749 section 3.3 (`scope = scope-token *( SP scope-token )`), treating
// only `""` as omitted and rejecting whitespace-only or improperly delimited values.
func parseResponseScopeString(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, " ")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, tok := range parts {
		if !isValidOAuthScopeToken(tok) {
			return nil, fmt.Errorf("malformed OAuth scope token %q", sanitizeControlChars(tok))
		}
		if _, dup := seen[tok]; !dup {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}
	return out, nil
}

// sanitizeScopeListForDisplay formats scope tokens strictly for human-readable
// error output without affecting OAuth scope comparisons.
func sanitizeScopeListForDisplay(scopes []string, sep string) string {
	parts := make([]string, 0, len(scopes))
	for _, s := range scopes {
		parts = append(parts, sanitizeControlChars(s))
	}
	return strings.Join(parts, sep)
}

// formatQuotedScopesForDisplay formats scope values as quoted inert data.
func formatQuotedScopesForDisplay(scopes []string) string {
	parts := make([]string, 0, len(scopes))
	for _, s := range scopes {
		parts = append(parts, strconv.Quote(sanitizeControlChars(s)))
	}
	return strings.Join(parts, ", ")
}

// isPlainCommandToken reports whether s can be emitted unquoted as a binary or
// profile identifier in a CLI remediation command without shell interpretation
// or option injection.
func isPlainCommandToken(s string) bool {
	if s == "" || len(s) > 256 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// isPlainScopeToken reports whether s can be emitted unquoted after `--scope`
// in a CLI remediation command without shell interpretation or option injection.
func isPlainScopeToken(s string) bool {
	if s == "" || len(s) > 512 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '.' && b != '_' && b != ':' && b != '/' && b != '+' && b != '-' {
			return false
		}
	}
	return true
}

// missingScopes returns the requested scopes (deduplicated in request order)
// that are not covered by grantedScopes after Google OIDC alias normalization
// and one-way cloud-platform superset evaluation.
func missingScopes(requestedScopes, grantedScopes []string) []string {
	grantedSet := make(map[string]struct{}, len(grantedScopes))
	for _, tok := range splitScopes(grantedScopes) {
		grantedSet[canonicalizeGoogleScope(tok)] = struct{}{}
	}

	var missing []string
	seenMissing := make(map[string]struct{})
	for _, tok := range splitScopes(requestedScopes) {
		canon := canonicalizeGoogleScope(tok)
		if !isScopeSatisfied(canon, grantedSet) {
			if _, dup := seenMissing[canon]; !dup {
				seenMissing[canon] = struct{}{}
				missing = append(missing, tok)
			}
		}
	}
	return missing
}

// resolveLoginGrantedScopes validates a token endpoint's granted scope string
// against the scopes requested during login. When rawResponseScope is empty
// (`""`), all requested scopes are treated as granted per RFC 6749 section 5.1.
// Non-empty malformed scope values (including whitespace-only strings) and
// partial consent responses fail closed before credentials are stored.
func resolveLoginGrantedScopes(requestedScopes []string, rawResponseScope string) ([]string, string, error) {
	reqTokens, err := parseScopeList(requestedScopes)
	if err != nil {
		return nil, "", fmt.Errorf("invalid requested scope: %w", err)
	}
	grantedTokens, err := parseResponseScopeString(rawResponseScope)
	if err != nil {
		return nil, "", fmt.Errorf("token endpoint returned malformed scope value: %w", err)
	}
	if len(grantedTokens) == 0 {
		return reqTokens, strings.Join(reqTokens, " "), nil
	}

	if missing := missingScopes(reqTokens, grantedTokens); len(missing) > 0 {
		return nil, "", fmt.Errorf(
			"token endpoint did not grant requested scope(s): %s. "+
				"Ensure all requested permissions were selected on the consent screen: %w",
			sanitizeScopeListForDisplay(missing, ", "),
			ErrInsufficientScopes,
		)
	}
	return grantedTokens, strings.Join(grantedTokens, " "), nil
}

// suggestedLoginScopeTokens returns deduplicated scope values for a re-login
// session, including baseline OIDC identity scopes (`openid`, `email`,
// `profile`), requestable scopes already granted on the session, and missing scopes.
func suggestedLoginScopeTokens(granted, missing []string) []string {
	var ordered []string
	seenCanon := make(map[string]struct{})
	appendScope := func(raw string, preferShortAlias bool) {
		for _, tok := range splitScopes([]string{raw}) {
			if _, internal := googleInternalNonRequestableScopes[tok]; internal {
				continue
			}
			canon := canonicalizeGoogleScope(tok)
			if _, dup := seenCanon[canon]; dup {
				continue
			}
			seenCanon[canon] = struct{}{}
			display := tok
			if preferShortAlias {
				display = preferredCLIRequestScope(tok)
			}
			ordered = append(ordered, display)
		}
	}

	for _, base := range []string{"openid", "email", "profile"} {
		appendScope(base, true)
	}
	for _, g := range granted {
		appendScope(g, true)
	}
	for _, m := range missing {
		appendScope(m, false)
	}
	return ordered
}

func areSuggestedScopesPlain(granted, missing, suggested []string) bool {
	for _, g := range splitScopes(granted) {
		if _, internal := googleInternalNonRequestableScopes[g]; internal {
			continue
		}
		if !isPlainScopeToken(g) {
			return false
		}
	}
	for _, m := range splitScopes(missing) {
		if !isPlainScopeToken(m) {
			return false
		}
	}
	for _, s := range suggested {
		if !isPlainScopeToken(s) {
			return false
		}
	}
	return true
}

// formatInsufficientTokenScopesError builds an actionable error instructing the
// caller how to re-authenticate when a cached or refreshed user token does not
// cover all requested scopes. Validation and `(granted: ...)` diagnostics
// reflect the access token's `granted` scopes, while `sessionVerifiedScopes`
// preserves permissions authorized on the active refresh grant in `--force`
// re-login commands.
func formatInsufficientTokenScopesError(ctx context.Context, binaryName string, missing, granted, sessionVerifiedScopes []string) error {
	if binaryName == "" {
		binaryName = "scafctl"
	}
	profile := auth.ProfileFromContext(ctx)
	preserveScopes := make([]string, 0, len(granted)+len(sessionVerifiedScopes))
	preserveScopes = append(preserveScopes, granted...)
	preserveScopes = append(preserveScopes, sessionVerifiedScopes...)
	suggested := suggestedLoginScopeTokens(preserveScopes, missing)

	allPlain := isPlainCommandToken(binaryName) &&
		(profile == "" || isPlainCommandToken(profile)) &&
		areSuggestedScopesPlain(preserveScopes, missing, suggested)

	if !allPlain {
		grantedDesc := "none"
		if len(granted) > 0 {
			grantedDesc = formatQuotedScopesForDisplay(granted)
		}
		return fmt.Errorf(
			"stored GCP credentials were not granted requested scope(s) [%s] (granted: %s): %w. "+
				"Re-authenticate with --force and required scopes [%s]",
			formatQuotedScopesForDisplay(missing),
			grantedDesc,
			ErrInsufficientScopes,
			formatQuotedScopesForDisplay(suggested),
		)
	}

	grantedDesc := "none"
	if len(granted) > 0 {
		grantedDesc = sanitizeScopeListForDisplay(granted, " ")
	}

	cmdParts := []string{binaryName, "auth", "login", HandlerName}
	if profile != "" {
		cmdParts = append(cmdParts, "--profile", profile)
	}
	cmdParts = append(cmdParts, "--force")
	for _, s := range suggested {
		cmdParts = append(cmdParts, "--scope", s)
	}

	return fmt.Errorf(
		"stored GCP credentials were not granted requested scope(s): %s (granted: %s): %w. "+
			"Re-authenticate with: %s",
		sanitizeScopeListForDisplay(missing, ", "),
		grantedDesc,
		ErrInsufficientScopes,
		strings.Join(cmdParts, " "),
	)
}

// validateDirectUserTokenScopes verifies that a cached or refreshed user token
// has verified granted scopes covering all requested scopes when service account
// impersonation is not active. When impersonateServiceAccount is configured,
// the user token serves only as a source credential for IAM Credentials
// generateAccessToken and does not need to hold the target scope itself.
func (p *Plugin) validateDirectUserTokenScopes(ctx context.Context, cfg *Config, requestedScope string, token *auth.Token, scopesVerified bool, sessionVerifiedScopes []string) error {
	if cfg != nil && cfg.ImpersonateServiceAccount != "" {
		return nil
	}
	if token == nil {
		return nil
	}
	var granted []string
	if scopesVerified {
		granted = splitScopes([]string{token.Scope})
	}
	if missing := missingScopes([]string{requestedScope}, granted); len(missing) > 0 {
		return formatInsufficientTokenScopesError(ctx, p.binaryName(), missing, granted, sessionVerifiedScopes)
	}
	return nil
}

// normalizeScope canonicalizes, de-duplicates, and sorts a space-separated scope
// string so that equivalent sets (differing only in order, alias form, or
// repeated entries) always produce identical output.
func normalizeScope(scope string) string {
	parts := splitScopes([]string{scope})
	seen := make(map[string]struct{}, len(parts))
	uniq := parts[:0]
	for _, s := range parts {
		s = canonicalizeGoogleScope(s)
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			uniq = append(uniq, s)
		}
	}
	slices.Sort(uniq)
	return strings.Join(uniq, " ")
}
