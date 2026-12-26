// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveLoginGrantedScopes_AndMissingScopes(t *testing.T) {
	tests := []struct {
		name             string
		requested        []string
		rawResponseScope string
		wantScopes       []string
		wantScopeStr     string
		wantMissing      []string
	}{
		{
			name:             "empty response scope treats requested scopes as granted per RFC 6749",
			requested:        []string{"openid  email", "profile", "https://www.googleapis.com/auth/drive"},
			rawResponseScope: "",
			wantScopes:       []string{"openid", "email", "profile", "https://www.googleapis.com/auth/drive"},
			wantScopeStr:     "openid email profile https://www.googleapis.com/auth/drive",
		},
		{
			name:      "canonical Google OIDC URLs satisfy short email and profile aliases",
			requested: []string{"openid", "email", "profile", "https://www.googleapis.com/auth/drive"},
			rawResponseScope: "https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile openid https://www.googleapis.com/auth/drive",
			wantScopes: []string{
				"https://www.googleapis.com/auth/userinfo.email",
				"https://www.googleapis.com/auth/userinfo.profile",
				"openid",
				"https://www.googleapis.com/auth/drive",
			},
			wantScopeStr: "https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile openid https://www.googleapis.com/auth/drive",
		},
		{
			name:             "short email and profile aliases in response satisfy canonical URL requests",
			requested:        []string{"openid", "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/userinfo.profile"},
			rawResponseScope: "openid email profile",
			wantScopes:       []string{"openid", "email", "profile"},
			wantScopeStr:     "openid email profile",
		},
		{
			name:             "full cloud-platform satisfies cloud-platform.read-only one way",
			requested:        []string{"https://www.googleapis.com/auth/cloud-platform.read-only"},
			rawResponseScope: "openid https://www.googleapis.com/auth/cloud-platform",
			wantScopes:       []string{"openid", "https://www.googleapis.com/auth/cloud-platform"},
			wantScopeStr:     "openid https://www.googleapis.com/auth/cloud-platform",
		},
		{
			name:             "cloud-platform.read-only does not satisfy full cloud-platform",
			requested:        []string{"https://www.googleapis.com/auth/cloud-platform"},
			rawResponseScope: "openid https://www.googleapis.com/auth/cloud-platform.read-only",
			wantMissing:      []string{"https://www.googleapis.com/auth/cloud-platform"},
		},
		{
			name:      "partial consent omitting drive scope fails closed listing missing scope",
			requested: []string{"openid", "email", "profile", "https://www.googleapis.com/auth/drive"},
			rawResponseScope: "email profile https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile openid",
			wantMissing: []string{"https://www.googleapis.com/auth/drive"},
		},
		{
			name:             "multiple missing scopes are deduplicated across alias forms in request order",
			requested:        []string{"openid", "email", "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/drive"},
			rawResponseScope: "openid",
			wantMissing:      []string{"email", "https://www.googleapis.com/auth/drive"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotScopes, gotStr, err := resolveLoginGrantedScopes(tc.requested, tc.rawResponseScope)
			if len(tc.wantMissing) > 0 {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrInsufficientScopes)
				assert.Contains(t, err.Error(), "did not grant requested scope(s)")
				for _, m := range tc.wantMissing {
					assert.Contains(t, err.Error(), m)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantScopes, gotScopes)
			assert.Equal(t, tc.wantScopeStr, gotStr)
		})
	}

	t.Run("normalizeScope keeps cloud-platform and cloud-platform.read-only distinct for cache keys", func(t *testing.T) {
		rwKey := buildCacheKey(auth.FlowServicePrincipal, "fp", scopeCloudPlatform)
		roKey := buildCacheKey(auth.FlowServicePrincipal, "fp", scopeCloudPlatformReadOnly)
		assert.NotEqual(t, rwKey, roKey)
	})
}

func TestLogin_PartialConsentFailsClosedAndPreservesPriorSession(t *testing.T) {
	clearAmbientGCPEnv(t)

	aliceJWT := makeTestIDToken(map[string]any{"sub": "alice-sub", "email": "alice@example.com"})
	bobJWT := makeTestIDToken(map[string]any{"sub": "bob-sub", "email": "bob@example.com"})

	t.Run("interactive partial consent serves FailureHTML and keeps prior session intact", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)
		_, wantFailure := configureCustomCallbackPages(t, p)

		// Establish Alice's valid session with cloud-platform granted.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "alice-at",
			RefreshToken: "alice-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope: "openid https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cloud-platform",
			IDToken: aliceJWT,
		})
		p.openBrowser = func(_ context.Context, authURL string) error {
			completeLoopbackCallback(t, authURL, "ALICE-INIT")
			return nil
		}
		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowInteractive,
			Scopes: []string{"   "}, // whitespace-only falls back to DefaultScopes
		}, nil)
		require.NoError(t, err)

		// Default cloud-platform login satisfies cloud-platform.read-only (matching examples/solution.yaml).
		roTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: scopeCloudPlatformReadOnly,
		})
		require.NoError(t, err)
		assert.Equal(t, "alice-at", roTok.AccessToken)

		// Replacement login requests Drive scope, but Google's granular consent omits it.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "bob-underscoped-at",
			RefreshToken: "bob-underscoped-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope: "email profile https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile openid",
			IDToken: bobJWT,
		})

		statusCh := make(chan int, 1)
		bodyCh := make(chan string, 1)
		p.openBrowser = func(_ context.Context, authURL string) error {
			u, parseErr := url.Parse(authURL)
			require.NoError(t, parseErr)
			go func() {
				resp, getErr := http.Get(u.Query().Get("redirect_uri") + "/?code=BOB-PARTIAL&state=" + url.QueryEscape(u.Query().Get("state"))) //nolint:noctx
				if getErr != nil {
					statusCh <- 0
					bodyCh <- ""
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				statusCh <- resp.StatusCode
				bodyCh <- string(b)
			}()
			return nil
		}

		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow: auth.FlowInteractive,
			Scopes: []string{
				"openid",
				"email",
				"profile",
				"https://www.googleapis.com/auth/drive",
			},
		}, nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Contains(t, err.Error(), "https://www.googleapis.com/auth/drive")
		assert.Contains(t, err.Error(), "consent screen")
		assert.Equal(t, http.StatusServiceUnavailable, <-statusCh)
		assert.Equal(t, wantFailure, <-bodyCh)

		// Alice's session, metadata, and cached access token must remain active.
		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		require.True(t, st.Authenticated)
		assert.Equal(t, "alice@example.com", st.Claims.Email)

		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/cloud-platform",
		})
		require.NoError(t, err)
		assert.Equal(t, "alice-at", tok.AccessToken)
	})

	t.Run("device code partial consent fails closed without overwriting prior session", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "alice-at",
			RefreshToken: "alice-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform",
			IDToken:      aliceJWT,
		})
		p.openBrowser = func(_ context.Context, authURL string) error {
			completeLoopbackCallback(t, authURL, "ALICE-DC-BASE")
			return nil
		}
		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowInteractive,
			Scopes: []string{"openid", "email", "https://www.googleapis.com/auth/cloud-platform"},
		}, nil)
		require.NoError(t, err)

		mockHTTP.AddResponse(http.StatusOK, DeviceCodeResponse{
			DeviceCode:      "dc-partial",
			UserCode:        "PART-1234",
			VerificationURL: "https://accounts.google.com/device",
			ExpiresIn:       300,
			Interval:        1,
		})
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "bob-dc-at",
			RefreshToken: "bob-dc-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "openid https://www.googleapis.com/auth/userinfo.email",
			IDToken:      bobJWT,
		})

		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowDeviceCode,
			Scopes: []string{"openid", "email", "https://www.googleapis.com/auth/drive"},
		}, nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Contains(t, err.Error(), "https://www.googleapis.com/auth/drive")

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		require.True(t, st.Authenticated)
		assert.Equal(t, "alice@example.com", st.Claims.Email)
	})
}

func TestLogin_StoresActualGrantedScopesInMetadataAndCache(t *testing.T) {
	clearAmbientGCPEnv(t)

	p, _, mockHTTP := newTestPlugin(t)
	grantedFromGoogle := "https://www.googleapis.com/auth/userinfo.email " +
		"https://www.googleapis.com/auth/userinfo.profile openid https://www.googleapis.com/auth/cloud-platform"

	mockHTTP.AddResponse(http.StatusOK, TokenResponse{
		AccessToken:  "granted-at",
		RefreshToken: "granted-rt",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		Scope:        grantedFromGoogle,
		IDToken:      makeTestIDToken(map[string]any{"sub": "u-granted", "email": "granted@example.com"}),
	})
	p.openBrowser = func(_ context.Context, authURL string) error {
		completeLoopbackCallback(t, authURL, "GRANTED-CODE")
		return nil
	}

	_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
		Flow:   auth.FlowInteractive,
		Scopes: []string{"openid", "email", "profile"},
	}, nil)
	require.NoError(t, err)

	// Metadata stores the actual granted scopes returned by Google.
	st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"https://www.googleapis.com/auth/userinfo.email",
		"https://www.googleapis.com/auth/userinfo.profile",
		"openid",
		"https://www.googleapis.com/auth/cloud-platform",
	}, st.Scopes)

	// ListCachedTokens reports the actual granted scopes on the cached access token.
	cachedList, err := p.ListCachedTokens(context.Background(), HandlerName)
	require.NoError(t, err)
	var accessEntry *auth.CachedTokenInfo
	for _, entry := range cachedList {
		if entry.TokenKind == "access" {
			accessEntry = entry
			break
		}
	}
	require.NotNil(t, accessEntry)
	assert.Equal(t, grantedFromGoogle, accessEntry.Scope)

	// Short OIDC aliases ("email", "profile") succeed against canonical cached scopes.
	tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
		Scope: "openid email profile",
	})
	require.NoError(t, err)
	assert.Equal(t, "granted-at", tok.AccessToken)
	assert.Equal(t, grantedFromGoogle, tok.Scope)
}

func TestGetToken_ValidatesGrantedScopesAndPreservesImpersonation(t *testing.T) {
	clearAmbientGCPEnv(t)

	t.Run("direct user GetToken rejects ungranted scope with clean runnable login command and preserves original refresh grant on rotation", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "login-at",
			RefreshToken: "login-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope: "openid https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/userinfo.profile " +
				"https://www.googleapis.com/auth/cloud-platform.read-only " +
				"https://www.googleapis.com/auth/accounts.reauth",
			IDToken: makeTestIDToken(map[string]any{"sub": "u-narrow", "email": "narrow@example.com"}),
		})
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "refreshed-rotated-at",
			RefreshToken: "login-rt-rotated",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
		})
		// Subsequent RFC 6749 refresh response omitting scope falls back to the preserved original refresh grant.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "refreshed-omitted-scope-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})

		p.openBrowser = func(_ context.Context, authURL string) error {
			completeLoopbackCallback(t, authURL, "NARROW-LOGIN")
			return nil
		}
		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowInteractive,
			Scopes: []string{"openid", "email", "profile", scopeCloudPlatformReadOnly},
		}, nil)
		require.NoError(t, err)

		// 1. Read-only cloud-platform must NOT satisfy full cloud-platform, and suggested
		// command sits cleanly at end-of-line after the wrapped sentinel while filtering accounts.reauth.
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: scopeCloudPlatform,
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInsufficientScopes)
		wantCmd := "scafctl auth login gcp --force --scope openid --scope email --scope profile --scope https://www.googleapis.com/auth/cloud-platform.read-only --scope https://www.googleapis.com/auth/cloud-platform"
		assert.True(t, strings.HasSuffix(err.Error(), "Re-authenticate with: "+wantCmd), "got error: %s", err.Error())
		assert.NotContains(t, err.Error(), "--scope https://www.googleapis.com/auth/accounts.reauth")
		assert.Len(t, mockHTTP.GetRequests(), 1, "cache-hit rejection must not issue an HTTP refresh")

		// 2. ForceRefresh rotates refresh token while returning a narrower access-token scope:
		// the narrower access token rejects cloud-platform.read-only and missing scopes, while
		// stored metadata and the suggested --force re-login command preserve the original refresh grant.
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:        "openid https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/spreadsheets",
			ForceRefresh: true,
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Contains(t, err.Error(), "(granted: openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile)")
		assert.True(t, strings.HasSuffix(err.Error(), "scafctl auth login gcp --force --scope openid --scope email --scope profile --scope https://www.googleapis.com/auth/cloud-platform.read-only --scope https://www.googleapis.com/auth/drive --scope https://www.googleapis.com/auth/spreadsheets"))

		// Cached narrower access token from rotation also rejects cloud-platform.read-only.
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: scopeCloudPlatformReadOnly,
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)

		// Stored metadata retains the original verified refresh grant (including cloud-platform.read-only).
		metaAfterRot, err := p.loadMetadata(context.Background())
		require.NoError(t, err)
		assert.True(t, metaBool(metaAfterRot, metaKeyScopesVerified))
		assert.Equal(t, []string{
			"openid",
			"https://www.googleapis.com/auth/userinfo.email",
			"https://www.googleapis.com/auth/userinfo.profile",
			"https://www.googleapis.com/auth/cloud-platform.read-only",
			"https://www.googleapis.com/auth/accounts.reauth",
		}, metaAfterRot.Scopes)

		// 3. Later ForceRefresh with omitted response scope falls back to the preserved original
		// refresh grant: cloud-platform.read-only succeeds again while ungranted Drive still fails.
		roTokAfterOmit, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:        scopeCloudPlatformReadOnly,
			ForceRefresh: true,
		})
		require.NoError(t, err)
		assert.Equal(t, "refreshed-omitted-scope-at", roTokAfterOmit.AccessToken)

		reqsBefore := len(mockHTTP.GetRequests())
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Len(t, mockHTTP.GetRequests(), reqsBefore)
	})

	t.Run("whitespace-only and malformed token request scopes are rejected", func(t *testing.T) {
		p, _, _ := newTestPlugin(t)
		_, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "   \t  ",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "scope is required")

		for _, badScope := range []string{"\x00\x1f\n", "openid\x00", "openid \"quoted\"", "openid\\slash", "\u0085"} {
			_, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
				Scope: badScope,
			})
			require.Error(t, err, "badScope=%q", badScope)
			assert.Contains(t, err.Error(), "invalid scope")
		}
	})

	t.Run("service account impersonation succeeds when source user token only has cloud-platform and target scope is drive", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)
		targetSA := "drive-reader@proj.iam.gserviceaccount.com"

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "user-cp-at",
			RefreshToken: "user-cp-rt",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope: "openid https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/cloud-platform",
			IDToken: makeTestIDToken(map[string]any{"sub": "u-imp", "email": "imp@example.com"}),
		})
		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "impersonated-drive-at",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "user-cp-refreshed-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope: "openid https://www.googleapis.com/auth/userinfo.email " +
				"https://www.googleapis.com/auth/cloud-platform",
		})
		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "impersonated-drive-refreshed-at",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})

		p.openBrowser = func(_ context.Context, authURL string) error {
			completeLoopbackCallback(t, authURL, "IMP-DRIVE-LOGIN")
			return nil
		}
		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowInteractive,
			Scopes: []string{"openid", "email", "https://www.googleapis.com/auth/cloud-platform"},
		}, nil)
		require.NoError(t, err)

		impSettings := map[string]json.RawMessage{
			"impersonateServiceAccount": json.RawMessage(`"` + targetSA + `"`),
		}

		// Cached user source token + per-RPC impersonateServiceAccount succeeds for Drive scope.
		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:    "https://www.googleapis.com/auth/drive.readonly",
			Settings: impSettings,
		})
		require.NoError(t, err)
		assert.Equal(t, "impersonated-drive-at", tok.AccessToken)
		assert.Equal(t, "https://www.googleapis.com/auth/drive.readonly", tok.Scope)

		// ForceRefresh with impersonation also succeeds without rejecting the source user token.
		tokRefreshed, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:        "https://www.googleapis.com/auth/drive.readonly",
			ForceRefresh: true,
			Settings:     impSettings,
		})
		require.NoError(t, err)
		assert.Equal(t, "impersonated-drive-refreshed-at", tokRefreshed.AccessToken)

		// Direct user GetToken (without impersonateServiceAccount) on the same session STILL rejects Drive scope!
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive.readonly",
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInsufficientScopes)
	})

	t.Run("gcloud_adc shares empty-scope cache key across login status and token requests while enforcing metadata scopes", func(t *testing.T) {
		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		adcBytes, err := json.Marshal(GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "gcloud-rt",
			Type:         "authorized_user",
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		p, _, mockHTTP := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"

		// 1. Explicit gcloud_adc login with ungranted --scope fails closed.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "gcloud-cp-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid https://www.googleapis.com/auth/cloud-platform",
		})
		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowGcloudADC,
			Scopes: []string{"https://www.googleapis.com/auth/drive"},
		}, nil)
		require.ErrorIs(t, err, ErrInsufficientScopes)

		// 2. Explicit gcloud_adc login with default scopes seeds cache; GetStatus and GetToken
		// for cloud-platform.read-only hit cache without additional HTTP calls!
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "gcloud-seeded-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid https://www.googleapis.com/auth/cloud-platform",
			IDToken:     makeTestIDToken(map[string]any{"sub": "u-gc", "email": "gc@example.com"}),
		})
		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow: auth.FlowGcloudADC,
		}, nil)
		require.NoError(t, err)
		reqsAfterLogin := len(mockHTTP.GetRequests())

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, st.Authenticated)
		assert.Len(t, mockHTTP.GetRequests(), reqsAfterLogin, "GetStatus must hit seeded gcloud_adc cache")

		roTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: scopeCloudPlatformReadOnly,
		})
		require.NoError(t, err)
		assert.Equal(t, "gcloud-seeded-at", roTok.AccessToken)
		assert.Len(t, mockHTTP.GetRequests(), reqsAfterLogin, "GetToken must hit seeded gcloud_adc cache")

		// Ungranted Drive scope fails from cache with zero additional HTTP calls.
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Len(t, mockHTTP.GetRequests(), reqsAfterLogin)

		// 3. ForceRefresh with omitted tokenResp.Scope falls back to stored gcloud_adc metadata.Scopes,
		// allowing SA impersonation for Drive while rejecting direct user Drive GetToken!
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "gcloud-omitted-scope-src-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "gcloud-imp-drive-at",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		impTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:        "https://www.googleapis.com/auth/drive",
			ForceRefresh: true,
			Settings: map[string]json.RawMessage{
				"impersonateServiceAccount": json.RawMessage(`"sa@proj.iam.gserviceaccount.com"`),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "gcloud-imp-drive-at", impTok.AccessToken)

		// Subsequent direct user GetToken hits cache and rejects Drive using metadata.Scopes fallback!
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.True(t, strings.HasSuffix(err.Error(), "scafctl auth login gcp --force --scope openid --scope email --scope profile --scope https://www.googleapis.com/auth/cloud-platform --scope https://www.googleapis.com/auth/drive"))
	})
}

func TestLegacyUnverifiedCacheAndMetadataAreNotTrusted(t *testing.T) {
	clearAmbientGCPEnv(t)

	t.Run("legacy unversioned cache entry with refresh token refreshes against Google instead of trusting requested scope label", func(t *testing.T) {
		p, fake, mockHTTP := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"

		legacyMeta, err := json.Marshal(auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "legacy@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			Scopes:        []string{"openid", "https://www.googleapis.com/auth/drive"},
			SessionID:     "legacy-session-1",
			Metadata:      map[string]any{metaKeyRefreshTokenHash: fingerprintHash("legacy-rt")},
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(legacyMeta)
		fake.secrets[SecretKeyRefreshToken] = "legacy-rt"

		cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
		legacyEntry, err := json.Marshal(map[string]any{
			"accessToken": "legacy-underscoped-at",
			"tokenType":   "Bearer",
			"expiresAt":   time.Now().Add(time.Hour),
			"scope":       "openid https://www.googleapis.com/auth/drive",
			"cachedAt":    time.Now(),
			"flow":        auth.FlowInteractive,
			"sessionId":   "legacy-session-1",
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(legacyEntry)

		// Refresh reveals Google only granted openid, not drive.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "refreshed-verified-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid",
		})

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Len(t, mockHTTP.GetRequests(), 1, "legacy cache entry must trigger refresh verification")

		// Subsequent call for openid hits the newly versioned/verified cache entry without another refresh.
		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "openid",
		})
		require.NoError(t, err)
		assert.Equal(t, "refreshed-verified-at", tok.AccessToken)
		assert.Len(t, mockHTTP.GetRequests(), 1)
	})

	t.Run("legacy unverified metadata with omitted refresh scope rejects direct requests while preserving impersonation", func(t *testing.T) {
		p, fake, mockHTTP := newTestPlugin(t)

		legacyMeta, err := json.Marshal(auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "legacy2@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			Scopes:        []string{"openid", "https://www.googleapis.com/auth/drive"},
			SessionID:     "legacy-session-2",
			Metadata:      map[string]any{metaKeyRefreshTokenHash: fingerprintHash("legacy-rt-2")},
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(legacyMeta)
		fake.secrets[SecretKeyRefreshToken] = "legacy-rt-2"

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "omitted-scope-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Contains(t, err.Error(), "(granted: none)")

		// Service account impersonation still succeeds using the cached refresh-minted source token.
		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "imp-from-unverified-src",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		impTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
			Settings: map[string]json.RawMessage{
				"impersonateServiceAccount": json.RawMessage(`"sa@proj.iam.gserviceaccount.com"`),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "imp-from-unverified-src", impTok.AccessToken)
	})

	t.Run("legacy refresh-token-less session requires re-login on direct request while keeping impersonation", func(t *testing.T) {
		p, fake, mockHTTP := newTestPlugin(t)

		legacyMD := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "nort@example.com"},
			LastLoginFlow: auth.FlowDeviceCode,
			Scopes:        []string{"openid", "https://www.googleapis.com/auth/drive"},
			SessionID:     "legacy-nort",
		}
		setMetaBool(&legacyMD, metaKeyNoRefreshToken, true)
		legacyMeta, err := json.Marshal(legacyMD)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(legacyMeta)

		cacheKey := buildCacheKey(auth.FlowDeviceCode, fingerprintHash(DefaultADCClientID), "")
		legacyEntry, err := json.Marshal(map[string]any{
			"accessToken": "legacy-nort-at",
			"tokenType":   "Bearer",
			"expiresAt":   time.Now().Add(time.Hour),
			"scope":       "openid https://www.googleapis.com/auth/drive",
			"cachedAt":    time.Now(),
			"flow":        auth.FlowDeviceCode,
			"sessionId":   "legacy-nort",
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(legacyEntry)

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)

		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "imp-from-legacy-nort",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		impTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
			Settings: map[string]json.RawMessage{
				"impersonateServiceAccount": json.RawMessage(`"sa@proj.iam.gserviceaccount.com"`),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "imp-from-legacy-nort", impTok.AccessToken)
	})
}

func TestGcloudADC_UnreportedScopesAndCredentialFingerprintIsolation(t *testing.T) {
	clearAmbientGCPEnv(t)

	adcDir := t.TempDir()
	t.Setenv(EnvCloudSDKConfig, adcDir)
	writeADC := func(rt string) {
		adcBytes, err := json.Marshal(GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: rt,
			Type:         "authorized_user",
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))
	}

	t.Run("explicit-scope gcloud_adc login fails before saving when Google omits scope", func(t *testing.T) {
		writeADC("adc-rt-omit")
		p, fake, mockHTTP := newTestPlugin(t)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-omit-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})

		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowGcloudADC,
			Scopes: []string{"https://www.googleapis.com/auth/drive"},
		}, nil)
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Empty(t, fake.secrets, "rejected explicit-scope ADC login must not persist metadata or cache entries")
	})

	t.Run("default gcloud_adc login leaves omitted scopes unknown and rejects direct token requests while allowing impersonation", func(t *testing.T) {
		writeADC("adc-rt-unknown")
		p, _, mockHTTP := newTestPlugin(t)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-unknown-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			IDToken:     makeTestIDToken(map[string]any{"sub": "u-unk", "email": "unk@example.com"}),
		})

		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow: auth.FlowGcloudADC,
		}, nil)
		require.NoError(t, err)

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, st.Authenticated)
		assert.Empty(t, st.Scopes, "unreported ADC scopes must remain unknown rather than fabricated")

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: scopeCloudPlatform,
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)

		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{
			AccessToken: "imp-from-unknown-adc",
			ExpireTime:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		impTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
			Settings: map[string]json.RawMessage{
				"impersonateServiceAccount": json.RawMessage(`"sa@proj.iam.gserviceaccount.com"`),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "imp-from-unknown-adc", impTok.AccessToken)
	})

	t.Run("switching gcloud ADC credentials does not inherit previous account scope metadata when refresh omits scope", func(t *testing.T) {
		writeADC("adc-rt-account-A")
		p, _, mockHTTP := newTestPlugin(t)

		// Account A logs in with verified Drive + Cloud Platform scopes.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-account-A-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/drive",
			IDToken:     makeTestIDToken(map[string]any{"sub": "sub-A", "email": "a@example.com"}),
		})
		_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow: auth.FlowGcloudADC,
		}, nil)
		require.NoError(t, err)

		// Switch ADC file to Account B whose refresh omits scope: neither GetStatus nor GetToken may reuse Account A's claims/scopes.
		writeADC("adc-rt-account-B")
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-account-B-status-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		stB, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, stB.Authenticated)
		assert.Equal(t, auth.FlowGcloudADC, stB.Flow)
		assert.Empty(t, stB.Scopes, "GetStatus must not report Account A's scopes after ADC file switches to Account B")
		require.NotNil(t, stB.Claims)
		assert.Empty(t, stB.Claims.Email, "GetStatus must report Account B as ambient ADC rather than Account A's identity")

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-account-B-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.ErrorIs(t, err, ErrInsufficientScopes)
		assert.Contains(t, err.Error(), "(granted: none)")

		// Concurrent sessionless ADC refresh that started before a matching login committed must not overwrite login's seed.
		writeADC("adc-rt-race")
		raceCreds := &GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-rt-race",
			Type:         "authorized_user",
		}
		raceFP := gcloudADCFingerprint(raceCreds)
		raceCacheKey := buildCacheKey(auth.FlowGcloudADC, raceFP, "")
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "adc-race-login-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/drive",
			IDToken:     makeTestIDToken(map[string]any{"sub": "sub-race", "email": "race@example.com"}),
		})
		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{Flow: auth.FlowGcloudADC}, nil)
		require.NoError(t, err)

		p.cacheUserTokenWithFingerprint(context.Background(), raceCacheKey, &auth.Token{
			AccessToken: "stale-sessionless-at",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(time.Hour),
			Scope:       "openid",
			Flow:        auth.FlowGcloudADC,
		}, true, raceFP)

		driveTok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/drive",
		})
		require.NoError(t, err)
		assert.Equal(t, "adc-race-login-at", driveTok.AccessToken)
	})
}

func TestExactScopeComparisonAndMalformedResponsesAndRemediationFormatting(t *testing.T) {
	clearAmbientGCPEnv(t)

	t.Run("over-512-rune scope values remain distinct and malformed or whitespace-only responses fail closed while rotation persists replacement refresh token", func(t *testing.T) {
		longPrefix := "https://example.com/oauth/scopes/" + strings.Repeat("a", 520)
		scopeA := longPrefix + "-alpha"
		scopeB := longPrefix + "-bravo"

		_, _, err := resolveLoginGrantedScopes([]string{scopeA}, scopeB)
		require.ErrorIs(t, err, ErrInsufficientScopes)

		gotScopes, _, err := resolveLoginGrantedScopes([]string{scopeA}, scopeA)
		require.NoError(t, err)
		assert.Equal(t, []string{scopeA}, gotScopes)

		for _, malformedResp := range []string{"   \t  ", " ", " openid", "openid ", "openid  email", "openid\temail", "\x00", "\x1b[31m", "\u0085", "openid\nemail", "openid \"bad\"", "openid\\bad"} {
			_, _, err := resolveLoginGrantedScopes([]string{"openid"}, malformedResp)
			require.Error(t, err, "malformedResp=%q", malformedResp)
			assert.Contains(t, err.Error(), "malformed")
		}

		// Refresh response with rotated refresh token AND malformed scope persists the rotated refresh token before rejecting the access token.
		p, _, mockHTTP := newTestPlugin(t)
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "init-rot-mal-at",
			RefreshToken: "rt-v1",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "openid https://www.googleapis.com/auth/userinfo.email",
			IDToken:      makeTestIDToken(map[string]any{"sub": "u-rot-mal", "email": "rotmal@example.com"}),
		})
		p.openBrowser = func(_ context.Context, authURL string) error {
			completeLoopbackCallback(t, authURL, "ROT-MAL-INIT")
			return nil
		}
		_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow:   auth.FlowInteractive,
			Scopes: []string{"openid", "email"},
		}, nil)
		require.NoError(t, err)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken:  "bad-scope-at",
			RefreshToken: "rt-v2-saved",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "   \t  ",
		})
		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope:        "openid",
			ForceRefresh: true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "malformed")

		storedRT, err := p.loadRefreshToken(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "rt-v2-saved", storedRT)
	})

	t.Run("named RPC profile is preserved in runnable re-login command and unsafe arguments render as quoted data", func(t *testing.T) {
		workCtx := auth.WithProfile(context.Background(), "work")
		err := formatInsufficientTokenScopesError(
			workCtx,
			"scafctl",
			[]string{"https://www.googleapis.com/auth/drive"},
			[]string{"openid", "https://www.googleapis.com/auth/userinfo.email"},
			[]string{"https://www.googleapis.com/auth/cloud-platform.read-only"},
		)
		require.ErrorIs(t, err, ErrInsufficientScopes)
		wantSuffix := "Re-authenticate with: scafctl auth login gcp --profile work --force --scope openid --scope email --scope profile --scope https://www.googleapis.com/auth/cloud-platform.read-only --scope https://www.googleapis.com/auth/drive"
		assert.True(t, strings.HasSuffix(err.Error(), wantSuffix), "got: %s", err.Error())

		// Shell metacharacters or option-like tokens in missing/granted scopes or profile must never produce a shell command.
		for _, unsafeMissing := range []string{"https://example.com/s;id", "$(whoami)", "`id`", "--callback-port=9999", "https://example.com/a&b"} {
			unsafeErr := formatInsufficientTokenScopesError(workCtx, "scafctl", []string{unsafeMissing}, []string{"openid"}, nil)
			require.ErrorIs(t, unsafeErr, ErrInsufficientScopes)
			assert.NotContains(t, unsafeErr.Error(), "auth login gcp")
			assert.Contains(t, unsafeErr.Error(), "Re-authenticate with --force and required scopes")
		}

		unsafeProfileCtx := auth.WithProfile(context.Background(), "work;id")
		unsafeProfErr := formatInsufficientTokenScopesError(unsafeProfileCtx, "scafctl", []string{"openid"}, nil, nil)
		require.ErrorIs(t, unsafeProfErr, ErrInsufficientScopes)
		assert.NotContains(t, unsafeProfErr.Error(), "auth login gcp")
	})

	t.Run("gcloud_adc validation probe rejects malformed response scope while allowing omitted scope", func(t *testing.T) {
		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		adcBytes, err := json.Marshal(GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-probe-rt",
			Type:         "authorized_user",
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		p, _, mockHTTP := newTestPlugin(t)

		// Malformed scope in probe response causes GetStatus to report unauthenticated and DetectAvailableFlows to omit gcloud_adc.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "probe-bad-scope-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "   \t  ",
		})
		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "probe-bad-scope-at-2",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid  email",
		})
		flows, err := p.DetectAvailableFlows(context.Background(), HandlerName)
		require.NoError(t, err)
		for _, f := range flows {
			assert.NotEqual(t, auth.FlowGcloudADC, f.Flow)
		}

		// Omitted scope ("") remains valid on the probe.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "probe-omitted-scope-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		stOK, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, stOK.Authenticated)
	})

	t.Run("legacy gcloud_adc metadata without credential fingerprint caches verified refreshed token on first GetToken", func(t *testing.T) {
		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		adcBytes, err := json.Marshal(GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-legacy-meta-rt",
			Type:         "authorized_user",
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		p, fake, mockHTTP := newTestPlugin(t)
		legacyMD := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "legacy@example.com"},
			LastLoginFlow: auth.FlowGcloudADC,
			Scopes:        []string{defaultGcloudADCScope},
			SessionID:     "legacy-adc-session",
		}
		setMetaBool(&legacyMD, metaKeyNoRefreshToken, true)
		legacyMeta, err := json.Marshal(legacyMD)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(legacyMeta)

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "legacy-upgraded-adc-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid https://www.googleapis.com/auth/cloud-platform",
		})

		tok1, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: defaultGcloudADCScope,
		})
		require.NoError(t, err)
		assert.Equal(t, "legacy-upgraded-adc-at", tok1.AccessToken)
		assert.Len(t, mockHTTP.GetRequests(), 1)

		// Second GetToken hits the newly populated fingerprint-keyed cache without another HTTP refresh.
		tok2, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: defaultGcloudADCScope,
		})
		require.NoError(t, err)
		assert.Equal(t, "legacy-upgraded-adc-at", tok2.AccessToken)
		assert.Len(t, mockHTTP.GetRequests(), 1)
	})
}
