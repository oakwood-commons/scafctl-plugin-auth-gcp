// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

// Package gcp implements the GCP auth handler plugin for scafctl.
// This file implements the gcloud ADC (Application Default Credentials) fallback
// for users who have already run `gcloud auth application-default login`.
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
)

const (
	// EnvCloudSDKConfig is the environment variable for custom gcloud config directory.
	EnvCloudSDKConfig = "CLOUDSDK_CONFIG"

	// defaultGcloudADCScope is the standard Google Cloud Platform OAuth scope
	// typically authorized on `gcloud auth application-default login` grants.
	defaultGcloudADCScope = "https://www.googleapis.com/auth/cloud-platform"
)

// ErrNoGcloudADCConfigured is returned when no gcloud ADC credentials are configured.
var ErrNoGcloudADCConfigured = errors.New("no gcloud ADC credentials configured")

// gcloudADCInvalidCredentialsError represents a definitive authentication failure (e.g.,
// expired or revoked credentials) as opposed to a transient network or server error.
type gcloudADCInvalidCredentialsError struct {
	msg string
}

func (e *gcloudADCInvalidCredentialsError) Error() string { return e.msg }

// formatGcloudTokenError converts a raw OAuth error response into a clear, actionable error.
func formatGcloudTokenError(errResp TokenErrorResponse, binaryName string) error {
	errCode := sanitizeControlChars(errResp.Error)
	errDesc := sanitizeControlChars(errResp.ErrorDescription)
	if errCode == "invalid_grant" {
		if strings.Contains(errDesc, "invalid_rapt") {
			return &gcloudADCInvalidCredentialsError{msg: fmt.Sprintf(
				"gcloud ADC credentials require re-authentication (invalid_rapt): "+
					"a security policy requires you to reauthenticate. "+
					"Run: gcloud auth application-default login OR %s auth login %s --flow interactive",
				binaryName, HandlerName,
			)}
		}
		return &gcloudADCInvalidCredentialsError{msg: fmt.Sprintf(
			"gcloud ADC credentials have expired or been revoked (%s). "+
				"Run: gcloud auth application-default login OR %s auth login %s --flow interactive",
			errDesc,
			binaryName, HandlerName,
		)}
	}
	return fmt.Errorf("gcloud ADC token refresh failed: %s - %s", errCode, errDesc)
}

// GcloudADCCredentials represents the structure of the gcloud ADC JSON file.
type GcloudADCCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"` //nolint:gosec // This is a field name, not a credential
	RefreshToken string `json:"refresh_token"` //nolint:gosec // This is a field name, not a credential
	Type         string `json:"type"`
}

// getGcloudADCPath returns the path to the gcloud ADC credentials file.
func getGcloudADCPath() string {
	// Check GOOGLE_APPLICATION_CREDENTIALS first (when type is authorized_user)
	if path := os.Getenv(EnvGoogleApplicationCredentials); path != "" {
		// This is checked by LoadGcloudADCCredentials which validates type
		return path
	}

	// Check CLOUDSDK_CONFIG
	if dir := os.Getenv(EnvCloudSDKConfig); dir != "" {
		return filepath.Join(dir, "application_default_credentials.json")
	}

	// Platform-specific defaults
	switch runtime.GOOS {
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "gcloud", "application_default_credentials.json")
		}
	default:
		// Linux and macOS
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
		}
	}

	return ""
}

// LoadGcloudADCCredentials loads gcloud ADC credentials from the well-known location.
func LoadGcloudADCCredentials() (*GcloudADCCredentials, error) {
	path := getGcloudADCPath()
	if path == "" {
		return nil, ErrNoGcloudADCConfigured
	}

	data, err := readCredentialFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoGcloudADCConfigured
		}
		return nil, fmt.Errorf("reading gcloud ADC file: %w", err)
	}

	var creds GcloudADCCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parsing gcloud ADC file: %w", err)
	}

	if creds.Type != "authorized_user" {
		return nil, ErrNoGcloudADCConfigured
	}

	if creds.RefreshToken == "" {
		return nil, ErrNoGcloudADCConfigured
	}

	return &creds, nil
}

// HasGcloudADCCredentials checks if gcloud ADC credentials exist.
func HasGcloudADCCredentials() bool {
	_, err := LoadGcloudADCCredentials()
	return err == nil
}

func gcloudADCSourceIdentity(creds *GcloudADCCredentials) string {
	if creds == nil {
		return ""
	}
	return creds.ClientID + "|" + fingerprintHash(creds.RefreshToken)
}

// gcloudADCFingerprint partitions gcloud ADC token cache entries by both OAuth
// client ID and refresh-token fingerprint so switching accounts in gcloud's
// ADC file never reuses a previous account's cached access token.
func gcloudADCFingerprint(creds *GcloudADCCredentials) string {
	return fingerprintHash(gcloudADCSourceIdentity(creds))
}

// gcloudADCLogin uses existing gcloud ADC credentials to authenticate.
func (p *Plugin) gcloudADCLogin(ctx context.Context, req sdkplugin.LoginRequest) (*sdkplugin.LoginResponse, error) {
	lgr := logr.FromContextOrDiscard(ctx)
	lgr.V(1).Info("attempting gcloud ADC fallback login")

	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	httpClient, err := p.httpClientForConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}

	creds, err := LoadGcloudADCCredentials()
	if err != nil {
		if errors.Is(err, ErrNoGcloudADCConfigured) {
			return nil, fmt.Errorf("no gcloud ADC credentials found; run 'gcloud auth application-default login' or configure a client ID for %s", p.binaryName())
		}
		return nil, fmt.Errorf("loading gcloud ADC credentials: %w", err)
	}

	// Use gcloud's refresh token to get an access token
	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", creds.ClientID)
	data.Set("client_secret", creds.ClientSecret)
	data.Set("refresh_token", creds.RefreshToken)

	resp, err := httpClient.PostForm(ctx, tokenEndpoint, data)
	if err != nil {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		var errResp TokenErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&errResp)
		return nil, formatGcloudTokenError(errResp, p.binaryName())
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: token endpoint returned empty access_token")
	}

	reqScopes, reqScopeErr := parseScopeList(req.Scopes)
	if reqScopeErr != nil {
		return nil, fmt.Errorf("invalid requested scope: %w", reqScopeErr)
	}
	respScopes, respScopeErr := parseResponseScopeString(tokenResp.Scope)
	if respScopeErr != nil {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: token endpoint returned malformed scope value: %w", respScopeErr)
	}
	if len(reqScopes) > 0 {
		if len(respScopes) == 0 {
			return nil, fmt.Errorf(
				"gcloud ADC token response did not report granted scopes; cannot verify requested scope(s): %s: %w",
				sanitizeScopeListForDisplay(reqScopes, ", "),
				ErrInsufficientScopes,
			)
		}
		if _, _, scopeErr := resolveLoginGrantedScopes(reqScopes, tokenResp.Scope); scopeErr != nil {
			return nil, scopeErr
		}
	}

	// Validate ID token when present, falling back to userinfo when IDToken is
	// absent or omits email.
	var claims *auth.Claims
	if tokenResp.IDToken != "" {
		claims, err = validateAndExtractIDTokenClaims(tokenResp.IDToken, creds.ClientID, time.Now())
		if err != nil {
			return nil, fmt.Errorf("failed to extract claims from ID token: %w", err)
		}
	}
	if claims == nil || claims.Email == "" {
		fetchedClaims, fetchErr := p.fetchUserinfoClaimsWithClient(ctx, httpClient, tokenResp.AccessToken)
		if fetchErr != nil {
			if ctx.Err() != nil {
				if ctx.Err() == context.DeadlineExceeded {
					return nil, fmt.Errorf("authentication timed out: %w", ErrTimeout)
				}
				return nil, fmt.Errorf("authentication cancelled: %w", ErrUserCancelled)
			}
			if claims == nil {
				claims = &auth.Claims{Issuer: "https://accounts.google.com"}
			}
		} else {
			claims = fetchedClaims
		}
	}

	// Record only scopes actually reported by Google; when the ADC refresh
	// response omits `scope`, leave granted scopes unknown rather than inferring
	// permissions the ADC refresh grant may never have authorized.
	grantedScopes := respScopes
	scopesVerified := len(grantedScopes) > 0
	scopeStr := strings.Join(grantedScopes, " ")

	expiresAt := time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	adcFingerprint := gcloudADCFingerprint(creds)
	// Use empty scope in key because gcloud_adc refresh never sends scope to
	// Google -- one token covers all scopes authorized on the gcloud refresh grant.
	cacheKey := buildCacheKey(auth.FlowGcloudADC, adcFingerprint, "")
	initialToken := &auth.Token{
		AccessToken: tokenResp.AccessToken,
		TokenType:   tokenResp.TokenType,
		ExpiresAt:   expiresAt,
		Scope:       scopeStr,
		Flow:        auth.FlowGcloudADC,
	}

	// Store metadata bound to adcFingerprint (leaving the refresh token in
	// gcloud's file) and atomically seed the cached access token under ctx's profile.
	if _, err := p.storeGcloudADCMetadataAndSeedToken(ctx, claims, grantedScopes, scopesVerified, adcFingerprint, cacheKey, initialToken); err != nil {
		return nil, fmt.Errorf("failed to store metadata: %w", err)
	}

	lgr.V(1).Info("gcloud ADC fallback login successful", "email", claims.Email)

	return &sdkplugin.LoginResponse{
		Claims:    claims,
		ExpiresAt: expiresAt,
	}, nil
}

// getGcloudADCToken refreshes a token using gcloud ADC credentials, with caching.
func (p *Plugin) getGcloudADCToken(ctx context.Context, scope string, forceRefresh bool) (*auth.Token, error) {
	return p.getGcloudADCTokenWithMinValidFor(ctx, scope, forceRefresh, DefaultMinValidFor)
}

func (p *Plugin) getGcloudADCTokenWithMinValidFor(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, error) {
	token, _, err := p.getGcloudADCTokenWithIdentity(ctx, scope, forceRefresh, minValidFor)
	return token, err
}

func (p *Plugin) getGcloudADCTokenWithIdentity(ctx context.Context, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, string, error) {
	creds, err := LoadGcloudADCCredentials()
	if err != nil {
		return nil, "", ErrNotAuthenticated
	}
	token, err := p.getGcloudADCTokenForCreds(ctx, creds, scope, forceRefresh, minValidFor)
	if err != nil {
		return nil, "", err
	}
	return token, gcloudADCSourceIdentity(creds), nil
}

func (p *Plugin) getGcloudADCTokenForCreds(ctx context.Context, creds *GcloudADCCredentials, scope string, forceRefresh bool, minValidFor time.Duration) (*auth.Token, error) {
	lgr := logr.FromContextOrDiscard(ctx)

	if minValidFor <= 0 {
		minValidFor = DefaultMinValidFor
	}

	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return nil, err
	}
	httpClient, err := p.httpClientForConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}

	fingerprint := gcloudADCFingerprint(creds)
	prefix := p.tokenCachePrefix(ctx)
	var sessionID string
	var metadataScopes []string
	var metadataVerified bool
	if meta, metaErr := p.loadMetadata(ctx); metaErr == nil && meta != nil && meta.LastLoginFlow == auth.FlowGcloudADC && meta.MetaString(metaKeyCredentialFingerprint) == fingerprint {
		sessionID = meta.SessionID
		if metaBool(meta, metaKeyScopesVerified) && len(meta.Scopes) > 0 {
			metadataScopes = splitScopes(meta.Scopes)
			metadataVerified = true
		}
	}
	cacheKey := buildCacheKey(auth.FlowGcloudADC, fingerprint, "")

	// Check cache first
	if !forceRefresh {
		if hostClient := p.hostClient(ctx); hostClient != nil {
			cached, entryVerified, entryVersion, cacheErr := cacheGetEntryWithPrefix(ctx, hostClient, prefix, cacheKey)
			if cacheErr == nil && cached != nil && cached.IsValidFor(minValidFor) && entryVersion >= currentTokenCacheVersion {
				if cached.SessionID == "" || sessionID == "" || cached.SessionID == sessionID {
					if cached.Flow == "" {
						cached.Flow = auth.FlowGcloudADC
					}
					if cached.SessionID == "" && sessionID != "" {
						cached.SessionID = sessionID
					}
					scopesVerified := entryVerified
					if !scopesVerified {
						cached.Scope = ""
						if metadataVerified {
							cached.Scope = strings.Join(metadataScopes, " ")
							scopesVerified = true
						}
					} else if len(splitScopes([]string{cached.Scope})) == 0 && metadataVerified {
						cached.Scope = strings.Join(metadataScopes, " ")
					}
					if scopeErr := p.validateDirectUserTokenScopes(ctx, cfg, scope, cached, scopesVerified, metadataScopes); scopeErr != nil {
						return nil, scopeErr
					}
					lgr.V(1).Info("using cached gcloud ADC token", "scope", scope)
					return cached, nil
				}
			}
		}
	}

	// Refresh token using gcloud's credentials
	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", creds.ClientID)
	data.Set("client_secret", creds.ClientSecret)
	data.Set("refresh_token", creds.RefreshToken)

	resp, err := httpClient.PostForm(ctx, tokenEndpoint, data)
	if err != nil {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		var errResp TokenErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&errResp)
		return nil, formatGcloudTokenError(errResp, p.binaryName())
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: token endpoint returned empty access_token")
	}

	respScopes, respScopeErr := parseResponseScopeString(tokenResp.Scope)
	if respScopeErr != nil {
		return nil, fmt.Errorf("gcloud ADC token refresh failed: token endpoint returned malformed scope value: %w", respScopeErr)
	}

	expiresAt := time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	var effectiveScope string
	var scopesVerified bool
	if len(respScopes) > 0 {
		effectiveScope = strings.Join(respScopes, " ")
		scopesVerified = true
	} else if metadataVerified {
		effectiveScope = strings.Join(metadataScopes, " ")
		scopesVerified = true
	}

	token := &auth.Token{
		AccessToken: tokenResp.AccessToken,
		TokenType:   tokenResp.TokenType,
		ExpiresAt:   expiresAt,
		Scope:       effectiveScope,
		Flow:        auth.FlowGcloudADC,
		SessionID:   sessionID,
	}

	p.cacheUserTokenWithFingerprint(ctx, cacheKey, token, scopesVerified, fingerprint)

	if scopeErr := p.validateDirectUserTokenScopes(ctx, cfg, scope, token, scopesVerified, metadataScopes); scopeErr != nil {
		return nil, scopeErr
	}

	binaryName := p.binaryName()
	lgr.V(1).Info("acquired token via gcloud ADC fallback",
		"hint", fmt.Sprintf("to use %s-managed credentials run: %s auth login %s", binaryName, binaryName, HandlerName))

	return token, nil
}

// validateGcloudADCCredentials checks whether gcloud ADC credentials can produce a valid token.
// It reads from the token cache when available (no side effect), and probes the token endpoint
// on a cache miss without persisting the result -- making it safe to call from GetStatus.
func (p *Plugin) validateGcloudADCCredentials(ctx context.Context) error {
	_, err := p.loadAndValidateGcloudADCCredentials(ctx)
	return err
}

func (p *Plugin) loadAndValidateGcloudADCCredentials(ctx context.Context) (*GcloudADCCredentials, error) {
	creds, err := LoadGcloudADCCredentials()
	if err != nil {
		if errors.Is(err, ErrNoGcloudADCConfigured) {
			return nil, ErrNotAuthenticated
		}
		return nil, fmt.Errorf("loading gcloud ADC credentials: %w", err)
	}

	// Check cache first (read-only, no side effect).
	if hostClient := p.hostClient(ctx); hostClient != nil {
		cacheKey := buildCacheKey(auth.FlowGcloudADC, gcloudADCFingerprint(creds), "")
		cached, cacheErr := cacheGetWithPrefix(ctx, hostClient, p.tokenCachePrefix(ctx), cacheKey)
		if cacheErr == nil && cached != nil && cached.IsValidFor(DefaultMinValidFor) {
			return creds, nil
		}
	}

	cfg, err := p.effectiveConfig(ctx)
	if err != nil {
		return creds, err
	}
	httpClient, err := p.httpClientForConfig(ctx, cfg)
	if err != nil {
		return creds, err
	}

	// No valid cached token -- probe the token endpoint without persisting the result.
	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", creds.ClientID)
	data.Set("client_secret", creds.ClientSecret)
	data.Set("refresh_token", creds.RefreshToken)

	resp, err := httpClient.PostForm(ctx, tokenEndpoint, data)
	if err != nil {
		return creds, fmt.Errorf("gcloud ADC token refresh failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		var errResp TokenErrorResponse
		if decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&errResp); decodeErr != nil || errResp.Error == "" {
			return creds, fmt.Errorf("gcloud ADC token refresh failed: HTTP %d %s", resp.StatusCode, sanitizeControlChars(resp.Status))
		}
		return creds, formatGcloudTokenError(errResp, p.binaryName())
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponseBytes)).Decode(&tokenResp); err != nil {
		return creds, fmt.Errorf("gcloud ADC validation: unexpected token response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return creds, fmt.Errorf("gcloud ADC validation: token endpoint returned 200 but access_token is empty")
	}
	if _, err := parseResponseScopeString(tokenResp.Scope); err != nil {
		return creds, fmt.Errorf("gcloud ADC validation: %w", err)
	}
	return creds, nil
}
