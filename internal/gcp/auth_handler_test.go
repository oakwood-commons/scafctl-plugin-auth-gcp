package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/oakwood-commons/scafctl-plugin-sdk/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oakwood-commons/scafctl-plugin-auth-gcp/internal/clock"
)

// newTestPlugin creates a Plugin with fake host service and mock HTTP client.
func newTestPlugin(t *testing.T) (*Plugin, *fakeHostService, *MockHTTPClient) {
	t.Helper()
	fake := newFakeHostService()
	hostClient := newFakeHostClient(fake)
	mockHTTP := NewMockHTTPClient()

	p := &Plugin{
		config:           DefaultConfig(),
		httpClient:       mockHTTP,
		clock:            clock.Mock{},
		cachedHostClient: hostClient,
		openBrowser:      func(_ context.Context, _ string) error { return nil },
		cfg:              sdkplugin.ProviderConfig{BinaryName: "testcli"},
	}

	return p, fake, mockHTTP
}

func TestGetAuthHandlers(t *testing.T) {
	p := &Plugin{}
	handlers, err := p.GetAuthHandlers(context.Background())
	require.NoError(t, err)
	require.Len(t, handlers, 1)
	assert.Equal(t, HandlerName, handlers[0].Name)
	assert.Equal(t, HandlerDisplayName, handlers[0].DisplayName)
	assert.Len(t, handlers[0].Flows, 6)
	assert.Equal(t, []auth.Capability{
		auth.CapScopesOnLogin,
		auth.CapScopesOnTokenRequest,
		auth.CapFederatedToken,
		auth.CapCallbackPort,
		auth.CapFlowOverride,
	}, handlers[0].Capabilities)
}

func TestConfigureAuthHandler(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		p := &Plugin{}
		err := p.ConfigureAuthHandler(context.Background(), HandlerName, sdkplugin.ProviderConfig{
			BinaryName: "mycli",
			Settings: map[string]json.RawMessage{
				HandlerName: json.RawMessage(`{"project": "my-project", "impersonateServiceAccount": "sa@project.iam.gserviceaccount.com"}`),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "my-project", p.config.Project)
		assert.Equal(t, "sa@project.iam.gserviceaccount.com", p.config.ImpersonateServiceAccount)
		assert.Equal(t, "mycli", p.cfg.BinaryName)
	})

	t.Run("unknown handler", func(t *testing.T) {
		p := &Plugin{}
		err := p.ConfigureAuthHandler(context.Background(), "unknown", sdkplugin.ProviderConfig{})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unknown handler")
	})

	t.Run("invalid config JSON", func(t *testing.T) {
		p := &Plugin{}
		err := p.ConfigureAuthHandler(context.Background(), HandlerName, sdkplugin.ProviderConfig{
			Settings: map[string]json.RawMessage{
				HandlerName: json.RawMessage(`{invalid}`),
			},
		})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse")
	})

	t.Run("invalid impersonation config", func(t *testing.T) {
		p := &Plugin{}
		err := p.ConfigureAuthHandler(context.Background(), HandlerName, sdkplugin.ProviderConfig{
			Settings: map[string]json.RawMessage{
				HandlerName: json.RawMessage(`{"impersonateServiceAccount": "ab"}`),
			},
		})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "impersonateServiceAccount")
	})

	t.Run("default scopes when no config", func(t *testing.T) {
		p := &Plugin{}
		err := p.ConfigureAuthHandler(context.Background(), HandlerName, sdkplugin.ProviderConfig{})
		require.NoError(t, err)
		assert.Equal(t, DefaultConfig().DefaultScopes, p.config.DefaultScopes)
	})
}

func TestLogin_UnknownHandler(t *testing.T) {
	p := &Plugin{}
	_, err := p.Login(context.Background(), "unknown", sdkplugin.LoginRequest{}, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown handler")
}

func TestLogout(t *testing.T) {
	t.Run("known handler", func(t *testing.T) {
		p, _, _ := newTestPlugin(t)
		err := p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{})
		require.NoError(t, err)
	})

	t.Run("unknown handler", func(t *testing.T) {
		p := &Plugin{}
		err := p.Logout(context.Background(), "unknown", sdkplugin.LogoutRequest{})
		assert.Error(t, err)
	})
}

func TestGetStatus_NotAuthenticated(t *testing.T) {
	p, _, _ := newTestPlugin(t)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GOOGLE_EXTERNAL_ACCOUNT", "")
	t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	status, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.False(t, status.Authenticated)
}

func TestGetStatus_WithMetadata(t *testing.T) {
	p, fake, _ := newTestPlugin(t)

	metadata := &auth.HandlerMetadata{
		Claims: &auth.Claims{
			Issuer:  "https://accounts.google.com",
			Subject: "user@example.com",
			Email:   "user@example.com",
		},
		LastLoginFlow: auth.FlowInteractive,
		Scopes:        []string{"openid"},
		SessionID:     "test-session-id",
	}
	setMetaBool(metadata, metaKeyNoRefreshToken, true)
	metaBytes, _ := json.Marshal(metadata)
	fake.secrets[SecretKeyMetadata] = string(metaBytes)

	wantExpiry := time.Now().Add(time.Hour).Truncate(time.Second)
	cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
	entryBytes, _ := json.Marshal(tokenCacheEntry{
		AccessToken: "cached-session-token",
		TokenType:   "Bearer",
		ExpiresAt:   wantExpiry,
		Scope:       "openid",
		CachedAt:    time.Now(),
		Flow:        auth.FlowInteractive,
		SessionID:   "test-session-id",
	})
	fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(entryBytes)

	status, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.True(t, status.Authenticated)
	assert.Equal(t, "user@example.com", status.Claims.Email)
	assert.Equal(t, auth.IdentityTypeUser, status.IdentityType)
	assert.True(t, status.ExpiresAt.Equal(wantExpiry))
}

func TestGetStatus_UnknownHandler(t *testing.T) {
	p := &Plugin{}
	_, err := p.GetStatus(context.Background(), "unknown", sdkplugin.StatusRequest{})
	assert.Error(t, err)
}

func TestGetToken_UnknownHandler(t *testing.T) {
	p := &Plugin{}
	_, err := p.GetToken(context.Background(), "unknown", sdkplugin.TokenRequest{Scope: "openid"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown handler")
}

func TestGetToken_NoScope(t *testing.T) {
	p, _, _ := newTestPlugin(t)
	_, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "scope is required")
}

func TestGetToken_NotAuthenticated(t *testing.T) {
	p, _, _ := newTestPlugin(t)
	_, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
		Scope: "https://www.googleapis.com/auth/cloud-platform",
	})
	assert.Error(t, err)
}

func TestGetToken_CachedToken(t *testing.T) {
	p, fake, _ := newTestPlugin(t)

	// Set up stored metadata with refresh token flow
	metadata := &auth.HandlerMetadata{
		Claims: &auth.Claims{
			Issuer: "https://accounts.google.com",
			Email:  "user@example.com",
		},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "test-session",
	}
	setMetaString(metadata, metaKeyRefreshTokenHash, fingerprintHash("test-refresh-token"))
	metaBytes, _ := json.Marshal(metadata)
	fake.secrets[SecretKeyMetadata] = string(metaBytes)
	fake.secrets[SecretKeyRefreshToken] = "test-refresh-token"

	// Pre-populate cache (empty scope in key: refresh always returns full-scope token)
	scope := "https://www.googleapis.com/auth/cloud-platform"
	cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
	entry := tokenCacheEntry{
		AccessToken:    "cached-access-token",
		TokenType:      "Bearer",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
		Scope:          scope,
		ScopesVerified: true,
		CacheVersion:   currentTokenCacheVersion,
		CachedAt:       time.Now(),
		Flow:           auth.FlowInteractive,
		SessionID:      "test-session",
	}
	entryBytes, _ := json.Marshal(entry)
	fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(entryBytes)

	resp, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
		Scope: scope,
	})
	require.NoError(t, err)
	assert.Equal(t, "cached-access-token", resp.AccessToken)
	assert.Equal(t, "Bearer", resp.TokenType)
}

func TestListCachedTokens(t *testing.T) {
	t.Run("no tokens", func(t *testing.T) {
		p, _, _ := newTestPlugin(t)
		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		assert.Empty(t, tokens)
	})

	t.Run("with tokens", func(t *testing.T) {
		p, fake, _ := newTestPlugin(t)

		// Add a refresh token
		metadata := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "s1",
			ExpiresAt:     time.Now().Add(180 * 24 * time.Hour),
		}
		setMetaString(metadata, metaKeyRefreshTokenHash, fingerprintHash("rt"))
		metaBytes, _ := json.Marshal(metadata)
		fake.secrets[SecretKeyMetadata] = string(metaBytes)
		fake.secrets[SecretKeyRefreshToken] = "rt"

		// Add a cached access token
		entry := tokenCacheEntry{
			AccessToken: "at",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(1 * time.Hour),
			CachedAt:    time.Now(),
			Flow:        auth.FlowInteractive,
		}
		entryBytes, _ := json.Marshal(entry)
		fake.secrets[SecretKeyTokenPrefix+"testkey"] = string(entryBytes)

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		assert.Len(t, tokens, 2)
	})

	t.Run("unknown handler", func(t *testing.T) {
		p := &Plugin{}
		_, err := p.ListCachedTokens(context.Background(), "unknown")
		assert.Error(t, err)
	})
}

func TestPurgeExpiredTokens(t *testing.T) {
	p, fake, _ := newTestPlugin(t)

	// Add an expired token
	entry := tokenCacheEntry{
		AccessToken: "expired",
		TokenType:   "Bearer",
		ExpiresAt:   time.Now().Add(-1 * time.Hour),
		CachedAt:    time.Now().Add(-2 * time.Hour),
	}
	entryBytes, _ := json.Marshal(entry)
	fake.secrets[SecretKeyTokenPrefix+"expired"] = string(entryBytes)

	// Add a valid token
	validEntry := tokenCacheEntry{
		AccessToken: "valid",
		TokenType:   "Bearer",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
		CachedAt:    time.Now(),
	}
	validBytes, _ := json.Marshal(validEntry)
	fake.secrets[SecretKeyTokenPrefix+"valid"] = string(validBytes)

	count, err := p.PurgeExpiredTokens(context.Background(), HandlerName)
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	// Valid token should still exist
	_, exists := fake.secrets[SecretKeyTokenPrefix+"valid"]
	assert.True(t, exists)
}

func TestDetectAvailableFlows(t *testing.T) {
	t.Run("no ambient credentials advertises interactive then device code", func(t *testing.T) {
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GOOGLE_EXTERNAL_ACCOUNT", "")
		t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		p, _, _ := newTestPlugin(t)
		flows, err := p.DetectAvailableFlows(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, flows, 2)
		assert.Equal(t, auth.FlowInteractive, flows[0].Flow)
		assert.True(t, flows[0].Available)
		assert.Equal(t, auth.FlowDeviceCode, flows[1].Flow)
		assert.True(t, flows[1].Available)
	})

	t.Run("valid gcloud ADC ranks behind interactive while explicit login and ambient fallback work", func(t *testing.T) {
		adcDir := t.TempDir()
		t.Setenv("CLOUDSDK_CONFIG", adcDir)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GOOGLE_EXTERNAL_ACCOUNT", "")
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		adcCreds := GcloudADCCredentials{
			ClientID:     "gcloud-client-id",
			ClientSecret: "gcloud-client-secret",
			RefreshToken: "gcloud-refresh-token",
			Type:         "authorized_user",
		}
		adcBytes, err := json.Marshal(adcCreds)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		p, _, mockHTTP := newTestPlugin(t)
		// 1) DetectAvailableFlows probe
		mockHTTP.AddResponse(200, TokenResponse{
			AccessToken: "gcloud-probe-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		// 2) Logged-out GetStatus ambient fallback probe
		mockHTTP.AddResponse(200, TokenResponse{
			AccessToken: "gcloud-status-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		// 3) Logged-out GetToken ambient fallback (populates cache)
		mockHTTP.AddResponse(200, TokenResponse{
			AccessToken: "gcloud-fallback-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "https://www.googleapis.com/auth/cloud-platform",
		})
		// 4) Explicit Login with FlowGcloudADC (refresh + userinfo)
		mockHTTP.AddResponse(200, TokenResponse{
			AccessToken: "gcloud-login-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		mockHTTP.AddResponse(200, map[string]string{
			"sub":   "user-123",
			"email": "user@example.com",
		})

		flows, err := p.DetectAvailableFlows(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, flows, 3)
		assert.Equal(t, auth.FlowInteractive, flows[0].Flow, "interactive must rank ahead of ambient gcloud_adc")
		assert.True(t, flows[0].Available)
		assert.Equal(t, auth.FlowGcloudADC, flows[1].Flow)
		assert.True(t, flows[1].Available)
		assert.Equal(t, auth.FlowDeviceCode, flows[2].Flow)
		assert.True(t, flows[2].Available)

		// Ambient GetStatus and GetToken fallback remain functional when logged out
		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, st.Authenticated)
		assert.Equal(t, auth.FlowGcloudADC, st.Flow)

		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
			Scope: "https://www.googleapis.com/auth/cloud-platform",
		})
		require.NoError(t, err)
		assert.Equal(t, "gcloud-fallback-token", tok.AccessToken)
		assert.Equal(t, auth.FlowGcloudADC, tok.Flow)

		// Explicit --flow gcloud-adc login continues to work
		loginResp, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
			Flow: auth.FlowGcloudADC,
		}, nil)
		require.NoError(t, err)
		require.NotNil(t, loginResp.Claims)
		assert.Equal(t, "user@example.com", loginResp.Claims.Email)
	})

	t.Run("impersonation configured does not add a flow", func(t *testing.T) {
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GOOGLE_EXTERNAL_ACCOUNT", "")
		t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		p, _, _ := newTestPlugin(t)
		p.config.ImpersonateServiceAccount = "sa@project.iam.gserviceaccount.com"

		flows, err := p.DetectAvailableFlows(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, flows, 2)
		for _, f := range flows {
			assert.NotEqual(t, auth.Flow("impersonation"), f.Flow, "impersonation should not appear as a standalone flow")
		}
	})

	t.Run("unknown handler", func(t *testing.T) {
		p := &Plugin{}
		_, err := p.DetectAvailableFlows(context.Background(), "unknown")
		assert.Error(t, err)
	})

	t.Run("gcloud ADC exists but invalid skips flow", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)

		// Create a temp ADC file with credentials that will fail validation.
		adcDir := t.TempDir()
		t.Setenv("CLOUDSDK_CONFIG", adcDir)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GOOGLE_EXTERNAL_ACCOUNT", "")
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		adcCreds := GcloudADCCredentials{
			ClientID:     "gcloud-client-id",
			ClientSecret: "gcloud-client-secret",
			RefreshToken: "gcloud-refresh-token",
			Type:         "authorized_user",
		}
		adcBytes, err := json.Marshal(adcCreds)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		// Token endpoint returns RAPT error -> credentials are invalid.
		mockHTTP.AddResponse(400, TokenErrorResponse{
			Error:            "invalid_grant",
			ErrorDescription: "reauth related error (invalid_rapt)",
		})

		flows, err := p.DetectAvailableFlows(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, flows, 2)
		assert.Equal(t, auth.FlowInteractive, flows[0].Flow)
		assert.Equal(t, auth.FlowDeviceCode, flows[1].Flow)
		for _, f := range flows {
			assert.NotEqual(t, auth.FlowGcloudADC, f.Flow,
				"gcloud-adc flow should not be reported when credentials are invalid")
		}
	})
}

func TestStopAuthHandler(t *testing.T) {
	p := &Plugin{}
	err := p.StopAuthHandler(context.Background(), HandlerName)
	require.NoError(t, err)
}

func TestBinaryName(t *testing.T) {
	t.Run("from config", func(t *testing.T) {
		p := &Plugin{cfg: sdkplugin.ProviderConfig{BinaryName: "mycli"}}
		assert.Equal(t, "mycli", p.binaryName())
	})

	t.Run("default", func(t *testing.T) {
		p := &Plugin{}
		assert.Equal(t, "scafctl", p.binaryName())
	})
}

func TestDeviceCodeLogin(t *testing.T) {
	p, _, mockHTTP := newTestPlugin(t)

	// Mock device code response
	mockHTTP.AddResponse(200, DeviceCodeResponse{
		DeviceCode:      "test-device-code",
		UserCode:        "ABCD-1234",
		VerificationURL: "https://accounts.google.com/device",
		ExpiresIn:       300,
		Interval:        5,
	})

	// Mock token response (success on first poll)
	mockHTTP.AddResponse(200, TokenResponse{
		AccessToken: "test-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
		Scope:       "openid email",
	})

	var gotPrompt sdkplugin.DeviceCodePrompt
	cb := func(p sdkplugin.DeviceCodePrompt) {
		gotPrompt = p
	}

	resp, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
		Flow:   auth.FlowDeviceCode,
		Scopes: []string{"openid", "email"},
	}, cb)
	require.NoError(t, err)
	assert.NotNil(t, resp.Claims)
	assert.False(t, resp.ExpiresAt.IsZero())
	assert.Equal(t, "ABCD-1234", gotPrompt.UserCode)
	assert.Equal(t, "https://accounts.google.com/device", gotPrompt.VerificationURI)
}

func TestDeviceCodeLogin_Timeout(t *testing.T) {
	p, _, mockHTTP := newTestPlugin(t)

	var sleepCalls int
	p.clock = clock.Mock{
		SleepFunc: func(ctx context.Context, _ time.Duration) error {
			sleepCalls++
			if sleepCalls == 1 {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		},
	}

	// Mock device code response
	mockHTTP.AddResponse(200, DeviceCodeResponse{
		DeviceCode:      "test-device-code",
		UserCode:        "ABCD-1234",
		VerificationURL: "https://accounts.google.com/device",
		ExpiresIn:       1,
		Interval:        5,
	})
	mockHTTP.AddResponse(200, map[string]string{
		"error": "authorization_pending",
	})

	_, err := p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
		Flow:    auth.FlowDeviceCode,
		Timeout: 20 * time.Millisecond,
	}, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTimeout)
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "request timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func TestPollGCPDeviceToken_PostResponseTimingAndErrors(t *testing.T) {
	t.Run("waits interval plus 1s safety margin after each response and honors slow_down server interval", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)

		var sleeps []time.Duration
		p.clock = clock.Mock{
			SleepFunc: func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return nil
			},
		}

		// Poll 1: authorization_pending -> keeps base 5s (sleep 6s)
		mockHTTP.AddResponse(400, map[string]any{
			"error": "authorization_pending",
		})
		// Poll 2: transient non-timeout network error -> keeps base 5s (sleep 6s)
		mockHTTP.AddError(errors.New("temporary connection reset"))
		// Poll 3: slow_down without server interval -> 5s + 5s = 10s (sleep 11s)
		mockHTTP.AddResponse(400, map[string]any{
			"error": "slow_down",
		})
		// Poll 4: slow_down with larger server interval (20s > 10s + 5s) -> 20s (sleep 21s)
		mockHTTP.AddResponse(400, map[string]any{
			"error":    "slow_down",
			"interval": 20,
		})
		// Poll 5: timeout network error -> doubles 20s to 40s (sleep 41s)
		mockHTTP.AddError(timeoutNetErr{})
		// Poll 6: success
		mockHTTP.AddResponse(200, TokenResponse{
			AccessToken:  "device-access-token",
			RefreshToken: "device-refresh-token",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			Scope:        "openid email",
		})

		resp, err := p.pollGCPDeviceToken(context.Background(), &DeviceCodeResponse{
			DeviceCode: "dc-1",
			Interval:   2, // clamped up to 5s minimum
		}, "custom-client", "custom-secret")
		require.NoError(t, err)
		assert.Equal(t, "device-access-token", resp.AccessToken)
		assert.Equal(t, "device-refresh-token", resp.RefreshToken)
		assert.Equal(t, []time.Duration{
			6 * time.Second,
			6 * time.Second,
			6 * time.Second,
			11 * time.Second,
			21 * time.Second,
			41 * time.Second,
		}, sleeps)
	})

	t.Run("context cancelled maps to ErrUserCancelled", func(t *testing.T) {
		p, _, _ := newTestPlugin(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := p.pollGCPDeviceToken(ctx, &DeviceCodeResponse{DeviceCode: "dc", Interval: 5}, "cid", "")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUserCancelled)
		assert.Contains(t, err.Error(), "authentication cancelled")
	})

	t.Run("terminal OAuth error preserves sanitized message", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)
		mockHTTP.AddResponse(400, TokenErrorResponse{
			Error:            "invalid_client",
			ErrorDescription: "bad client secret",
		})

		_, err := p.pollGCPDeviceToken(context.Background(), &DeviceCodeResponse{DeviceCode: "dc", Interval: 5}, "cid", "bad")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "token request failed: invalid_client - bad client secret")
	})

	t.Run("malformed JSON token response fails without retrying", func(t *testing.T) {
		p, _, mockHTTP := newTestPlugin(t)
		// Empty nil body decodes as EOF JSON parse failure.
		mockHTTP.AddResponse(200, nil)

		_, err := p.pollGCPDeviceToken(context.Background(), &DeviceCodeResponse{DeviceCode: "dc", Interval: 5}, "cid", "secret")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse token response")
		assert.Len(t, mockHTTP.GetRequests(), 1)
	})
}

func TestSecretPrefixRegexAndHostValidation(t *testing.T) {
	t.Run("fakeHostService enforces host secret-name and regex rules", func(t *testing.T) {
		fake := newFakeHostService()
		hc := newFakeHostClient(fake)
		ctx := context.Background()

		invalidNames := []string{
			"",
			"..",
			"scafctl..bad",
			"bad:colon",
			"bad/slash",
			".leading-dot",
			"-leading-dash",
			strings.Repeat("a", 256),
		}
		for _, name := range invalidNames {
			err := hc.SetSecret(ctx, name, "v")
			assert.Errorf(t, err, "SetSecret must reject %q", name)

			_, _, err = hc.GetSecret(ctx, name)
			assert.Errorf(t, err, "GetSecret must reject %q", name)

			err = hc.DeleteSecret(ctx, name)
			assert.Errorf(t, err, "DeleteSecret must reject %q", name)
		}

		require.NoError(t, hc.SetSecret(ctx, "scafctl.auth.gcp.token.k1", "v1"))
		require.NoError(t, hc.SetSecret(ctx, "other.scafctl.auth.gcp.token.k2", "v2"))

		// Unanchored regex matches both; anchored regex matches only literal prefix.
		unanchored, err := hc.ListSecrets(ctx, "scafctl\\.auth\\.gcp\\.token\\.")
		require.NoError(t, err)
		assert.Len(t, unanchored, 2)

		prefixed, err := hc.ListSecretsByPrefix(ctx, SecretKeyTokenPrefix)
		require.NoError(t, err)
		assert.Equal(t, []string{"scafctl.auth.gcp.token.k1"}, prefixed)

		// Invalid regex and overlong pattern are rejected.
		_, err = hc.ListSecrets(ctx, "[unterminated")
		assert.Error(t, err)

		_, err = hc.ListSecrets(ctx, strings.Repeat("a", sdkplugin.MaxHostSecretPatternLength+1))
		assert.Error(t, err)
	})

	t.Run("token cache operations isolate literal prefix against plugintest.FakeHostService", func(t *testing.T) {
		hc, hostFake := plugintest.NewFakeHostClient(t)
		ctx := sdkplugin.WithHostClient(context.Background(), hc)

		validJSON, err := json.Marshal(tokenCacheEntry{
			AccessToken: "valid-at",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(time.Hour),
			CachedAt:    time.Now(),
			Flow:        auth.FlowInteractive,
		})
		require.NoError(t, err)
		expiredJSON, err := json.Marshal(tokenCacheEntry{
			AccessToken: "expired-at",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(-time.Hour),
			CachedAt:    time.Now().Add(-2 * time.Hour),
			Flow:        auth.FlowInteractive,
		})
		require.NoError(t, err)

		// Populate real prefix keys alongside decoys that match unanchored or unescaped dot patterns.
		decoys := map[string]string{
			"other." + SecretKeyTokenPrefix + "decoy":   string(expiredJSON),
			"scafctlXauthYgcpZtokenWdecoy":              string(expiredJSON),
			"scafctl.auth.gcp.tokenXdecoy":              string(expiredJSON),
			SecretKeyRefreshToken:                       "active-refresh-token",
			"other.scafctl.auth.gcp.refresh_token.rev1": "other-rev",
			"scafctl_auth_gcp_refresh_token_decoy":      "underscore-decoy",
		}
		for k, v := range decoys {
			require.NoError(t, hostFake.PutSecret(k, v))
		}
		require.NoError(t, hostFake.PutSecret(SecretKeyTokenPrefix+"valid", string(validJSON)))
		require.NoError(t, hostFake.PutSecret(SecretKeyTokenPrefix+"expired", string(expiredJSON)))

		entries, err := cacheListEntries(ctx, hc)
		require.NoError(t, err)
		assert.Len(t, entries, 2, "cacheListEntries must ignore decoy keys")

		purged, err := cachePurgeExpired(ctx, hc)
		require.NoError(t, err)
		assert.Equal(t, 1, purged, "cachePurgeExpired must purge only expired key under literal prefix")

		cacheClearExceptWithPrefix(ctx, logr.Discard(), hc, SecretKeyTokenPrefix, SecretKeyTokenPrefix+"valid")
		_, validStillExists := hostFake.Secret(SecretKeyTokenPrefix + "valid")
		assert.True(t, validStillExists)

		cacheClear(ctx, logr.Discard(), hc)
		_, validAfterClear := hostFake.Secret(SecretKeyTokenPrefix + "valid")
		assert.False(t, validAfterClear)

		for k, want := range decoys {
			got, ok := hostFake.Secret(k)
			assert.Truef(t, ok, "decoy secret %q must remain untouched", k)
			assert.Equalf(t, want, got, "decoy secret %q value must remain unchanged", k)
		}
	})

	t.Run("ListSecretsByPrefix ignores out-of-prefix keys returned by host", func(t *testing.T) {
		fake := newFakeHostService()
		hc := newFakeHostClient(fake)
		ctx := context.Background()

		expiredJSON, _ := json.Marshal(tokenCacheEntry{
			AccessToken: "exp",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(-time.Hour),
			CachedAt:    time.Now().Add(-2 * time.Hour),
		})
		fake.secrets["unrelated.secret"] = string(expiredJSON)
		fake.secrets[SecretKeyTokenPrefix+"k1"] = string(expiredJSON)
		fake.listSecretsFunc = func(_ context.Context, _ string) ([]string, bool, error) {
			return []string{"unrelated.secret", SecretKeyTokenPrefix + "k1"}, true, nil
		}

		entries, err := cacheListEntriesWithPrefix(ctx, hc, SecretKeyTokenPrefix)
		require.NoError(t, err)
		require.Len(t, entries, 1)

		purged, err := cachePurgeExpiredWithPrefix(ctx, hc, SecretKeyTokenPrefix)
		require.NoError(t, err)
		assert.Equal(t, 1, purged)
		assert.NotEmpty(t, fake.secrets["unrelated.secret"])

		fake.secrets[SecretKeyTokenPrefix+"k2"] = string(expiredJSON)
		fake.listSecretsFunc = func(_ context.Context, _ string) ([]string, bool, error) {
			return []string{"unrelated.secret", SecretKeyTokenPrefix + "k2"}, true, nil
		}
		cacheClearExceptWithPrefix(ctx, logr.Discard(), hc, SecretKeyTokenPrefix, "")
		assert.NotEmpty(t, fake.secrets["unrelated.secret"])
		assert.Empty(t, fake.secrets[SecretKeyTokenPrefix+"k2"])
	})
}

func TestServiceAccountStatus(t *testing.T) {
	p, _, _ := newTestPlugin(t)
	// Without GOOGLE_APPLICATION_CREDENTIALS set, this should return not authenticated
	status, err := p.serviceAccountStatus(context.Background())
	require.NoError(t, err)
	assert.False(t, status.Authenticated)
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name:    "valid empty config",
			config:  DefaultConfig(),
			wantErr: false,
		},
		{
			name: "valid impersonation config",
			config: &Config{
				ImpersonateServiceAccount: "sa@project.iam.gserviceaccount.com",
			},
			wantErr: false,
		},
		{
			name: "invalid short impersonation",
			config: &Config{
				ImpersonateServiceAccount: "ab",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestExtractClaims(t *testing.T) {
	t.Run("no id token", func(t *testing.T) {
		claims, err := extractClaims(&TokenResponse{})
		require.NoError(t, err)
		assert.Equal(t, "https://accounts.google.com", claims.Issuer)
	})

	t.Run("invalid id token format", func(t *testing.T) {
		_, err := extractClaimsFromIDToken("invalid")
		assert.Error(t, err)
	})

	t.Run("invalid base64 payload", func(t *testing.T) {
		_, err := extractClaimsFromIDToken("header.!!!invalid!!!.signature")
		assert.Error(t, err)
	})
}

func TestTokenCache(t *testing.T) {
	fake := newFakeHostService()
	hostClient := newFakeHostClient(fake)
	ctx := context.Background()

	token := &auth.Token{
		AccessToken: "test-token",
		TokenType:   "Bearer",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
		Scope:       "openid",
		Flow:        auth.FlowInteractive,
	}

	// Set
	err := cacheSet(ctx, hostClient, "testkey", token)
	require.NoError(t, err)

	// Get
	cached, err := cacheGet(ctx, hostClient, "testkey")
	require.NoError(t, err)
	require.NotNil(t, cached)
	assert.Equal(t, "test-token", cached.AccessToken)
	assert.Equal(t, "Bearer", cached.TokenType)

	// Get non-existent
	missing, err := cacheGet(ctx, hostClient, "nonexistent")
	require.NoError(t, err)
	assert.Nil(t, missing)
}

func TestBuildCacheKey(t *testing.T) {
	key1 := buildCacheKey("flow1", "fp1", "scope1")
	key2 := buildCacheKey("flow1", "fp1", "scope1")
	key3 := buildCacheKey("flow2", "fp1", "scope1")

	assert.Equal(t, key1, key2, "same inputs should produce same key")
	assert.NotEqual(t, key1, key3, "different inputs should produce different key")

	// Scope ordering should not affect the key.
	keyAB := buildCacheKey("flow1", "fp1", "scopeA scopeB")
	keyBA := buildCacheKey("flow1", "fp1", "scopeB scopeA")
	assert.Equal(t, keyAB, keyBA, "same scopes in different order should produce same key")

	// Google short aliases should be canonicalized to long form.
	keyShort := buildCacheKey("flow1", "fp1", "openid email profile")
	keyLong := buildCacheKey("flow1", "fp1", "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile")
	assert.Equal(t, keyShort, keyLong, "scope aliases should produce same key as canonical form")
}

func TestFingerprintHash(t *testing.T) {
	h1 := fingerprintHash("test")
	h2 := fingerprintHash("test")
	h3 := fingerprintHash("other")

	assert.Equal(t, h1, h2)
	assert.NotEqual(t, h1, h3)
	assert.Len(t, h1, 16) // 8 bytes hex-encoded
}

func TestLogoutClearsSecrets(t *testing.T) {
	p, fake, _ := newTestPlugin(t)

	// Populate secrets
	fake.secrets[SecretKeyRefreshToken] = "rt"
	fake.secrets[SecretKeyMetadata] = `{"flow": "interactive"}`
	fake.secrets[SecretKeyTokenPrefix+"key1"] = `{"accessToken": "at"}`

	err := p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{})
	require.NoError(t, err)

	assert.Empty(t, fake.secrets, "all secrets should be cleared after logout")
}

// BenchmarkGetToken_Cached benchmarks the cached token path.
func BenchmarkGetToken_Cached(b *testing.B) {
	fake := newFakeHostService()
	hostClient := newFakeHostClient(fake)
	mockHTTP := NewMockHTTPClient()

	p := &Plugin{
		config:           DefaultConfig(),
		httpClient:       mockHTTP,
		clock:            clock.Mock{},
		cachedHostClient: hostClient,
		cfg:              sdkplugin.ProviderConfig{BinaryName: "bench"},
	}

	// Set up stored metadata with refresh token flow
	metadata := &auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "bench-sess",
	}
	setMetaString(metadata, metaKeyRefreshTokenHash, fingerprintHash("refresh"))
	metaBytes, _ := json.Marshal(metadata)
	fake.secrets[SecretKeyMetadata] = string(metaBytes)
	fake.secrets[SecretKeyRefreshToken] = "refresh"

	scope := "https://www.googleapis.com/auth/cloud-platform"
	// Use empty scope in key: refresh always returns a full-scope token (matches getStoredRefreshToken keying).
	cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
	entry := tokenCacheEntry{
		AccessToken:    "cached",
		TokenType:      "Bearer",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
		Scope:          scope,
		ScopesVerified: true,
		CacheVersion:   currentTokenCacheVersion,
		CachedAt:       time.Now(),
		Flow:           auth.FlowInteractive,
		SessionID:      "bench-sess",
	}
	entryBytes, _ := json.Marshal(entry)
	fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(entryBytes)

	ctx := context.Background()

	b.ResetTimer()
	for range b.N {
		_, err := p.GetToken(ctx, HandlerName, sdkplugin.TokenRequest{Scope: scope})
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkGetStatus_NoNetwork benchmarks the status check path without network.
func BenchmarkGetStatus_NoNetwork(b *testing.B) {
	fake := newFakeHostService()
	hostClient := newFakeHostClient(fake)

	p := &Plugin{
		config:           DefaultConfig(),
		httpClient:       NewMockHTTPClient(),
		clock:            clock.Mock{},
		cachedHostClient: hostClient,
		cfg:              sdkplugin.ProviderConfig{BinaryName: "bench"},
	}

	ctx := context.Background()

	b.ResetTimer()
	for range b.N {
		_, err := p.GetStatus(ctx, HandlerName, sdkplugin.StatusRequest{})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestCanonicalHandlerMetadata_WireFormat(t *testing.T) {
	t.Run("refresh-token session emits canonical JSON fields and omits legacy keys", func(t *testing.T) {
		p, fake, _ := newTestPlugin(t)
		cfg := &Config{
			Project:                   "my-proj",
			ImpersonateServiceAccount: "imp@my-proj.iam.gserviceaccount.com",
		}

		sessID, err := p.storeCredentialsWithClaims(
			context.Background(),
			cfg,
			&TokenResponse{
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			},
			auth.FlowInteractive,
			[]string{"openid", "email"},
			"sess-canon-1",
			"custom-client-id",
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		)
		require.NoError(t, err)
		assert.Equal(t, "sess-canon-1", sessID)

		var rawMap map[string]any
		require.NoError(t, json.Unmarshal([]byte(fake.secrets[SecretKeyMetadata]), &rawMap))

		for _, wantKey := range []string{"claims", "expiresAt", "lastRefresh", "scopes", "lastLoginFlow", "sessionId", "clientId", "metadata"} {
			assert.Contains(t, rawMap, wantKey)
		}
		for _, legacyKey := range []string{"refreshTokenExpiresAt", "flow", "loginFlow", "project", "impersonateServiceAccount", "scopesVerified", "credentialFingerprint", "refreshTokenId", "refreshTokenSha256", "noRefreshToken"} {
			assert.NotContains(t, rawMap, legacyKey)
		}
		assert.Equal(t, string(auth.FlowInteractive), rawMap["lastLoginFlow"])

		metaObj, ok := rawMap["metadata"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "my-proj", metaObj[MetaKeyProject])
		assert.Equal(t, "imp@my-proj.iam.gserviceaccount.com", metaObj[MetaKeyImpersonateServiceAccount])
		assert.Equal(t, true, metaObj[metaKeyScopesVerified])
		assert.NotEmpty(t, metaObj[metaKeyRefreshTokenID])
		assert.NotEmpty(t, metaObj[metaKeyRefreshTokenHash])
		assert.NotContains(t, metaObj, metaKeyNoRefreshToken)
		assert.NotContains(t, metaObj, metaKeyCredentialFingerprint)
	})

	t.Run("non-refresh metadata omits empty optional metadata keys", func(t *testing.T) {
		p, fake, _ := newTestPlugin(t)
		_, err := p.storeMetadataAndSeedToken(
			context.Background(),
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "sa@proj.iam.gserviceaccount.com"},
			auth.FlowServicePrincipal,
			[]string{defaultGcloudADCScope},
			"cache-k",
			&auth.Token{AccessToken: "sa-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)},
		)
		require.NoError(t, err)

		var rawMap map[string]any
		require.NoError(t, json.Unmarshal([]byte(fake.secrets[SecretKeyMetadata]), &rawMap))
		assert.Equal(t, string(auth.FlowServicePrincipal), rawMap["lastLoginFlow"])
		assert.NotContains(t, rawMap, "flow")
		assert.NotContains(t, rawMap, "refreshTokenExpiresAt")

		metaObj, ok := rawMap["metadata"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, true, metaObj[metaKeyNoRefreshToken])
		assert.NotContains(t, metaObj, MetaKeyProject)
		assert.NotContains(t, metaObj, MetaKeyImpersonateServiceAccount)
		assert.NotContains(t, metaObj, metaKeyScopesVerified)
		assert.NotContains(t, metaObj, metaKeyCredentialFingerprint)
		assert.NotContains(t, metaObj, metaKeyRefreshTokenID)
		assert.NotContains(t, metaObj, metaKeyRefreshTokenHash)
	})
}

func TestLegacyPreCanonicalMetadata_RejectedWithRecovery(t *testing.T) {
	cases := []struct {
		name            string
		legacyMetadata  string
		legacyRT        string
		legacyRevID     string
		legacyVersionRT string
		overwriteFlow   auth.Flow
	}{
		{
			name:           "legacy interactive metadata with mirror refresh token",
			legacyMetadata: `{"claims":{"issuer":"https://accounts.google.com","email":"user@example.com"},"flow":"interactive","refreshTokenExpiresAt":"2099-01-01T00:00:00Z","project":"legacy-proj","impersonateServiceAccount":"sa@legacy-proj.iam.gserviceaccount.com","scopes":["openid"],"sessionId":"legacy-sess-1","refreshTokenId":"legacy-rev-1"}`,
			legacyRT:       "legacy-interactive-rt",
			legacyRevID:    "legacy-rev-1",
			overwriteFlow:  auth.FlowInteractive,
		},
		{
			name:            "legacy interactive metadata with versioned refresh token only",
			legacyMetadata:  `{"claims":{"issuer":"https://accounts.google.com","email":"user@example.com"},"flow":"interactive","refreshTokenExpiresAt":"2099-01-01T00:00:00Z","sessionId":"legacy-sess-2","refreshTokenId":"legacy-rev-2"}`,
			legacyRevID:     "legacy-rev-2",
			legacyVersionRT: "legacy-versioned-only-rt",
			overwriteFlow:   auth.FlowServicePrincipal,
		},
		{
			name:           "legacy service principal metadata",
			legacyMetadata: `{"claims":{"issuer":"https://accounts.google.com","email":"sa@proj.iam.gserviceaccount.com"},"flow":"service_principal","scopes":["https://www.googleapis.com/auth/cloud-platform"]}`,
			overwriteFlow:  auth.FlowInteractive,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAmbientGCPEnv(t)

			// Make both ambient GCE metadata server and ambient gcloud ADC reachable
			// to verify GetStatus and GetToken do not silently fall back when legacy metadata exists.
			metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(MetadataTokenResponse{AccessToken: "ambient-gce-at", TokenType: "Bearer", ExpiresIn: 3600})
			}))
			t.Cleanup(metaSrv.Close)
			t.Setenv(EnvGCEMetadataHost, metaSrv.Listener.Addr().String())

			adcDir := t.TempDir()
			t.Setenv(EnvCloudSDKConfig, adcDir)
			adcBytes, err := json.Marshal(GcloudADCCredentials{
				ClientID:     DefaultADCClientID,
				ClientSecret: DefaultADCClientSecret,
				RefreshToken: "ambient-gcloud-adc-rt",
				Type:         "authorized_user",
			})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

			seedLegacy := func(fake *fakeHostService) {
				fake.secrets[SecretKeyMetadata] = tc.legacyMetadata
				if tc.legacyRT != "" {
					fake.secrets[SecretKeyRefreshToken] = tc.legacyRT
				}
				if tc.legacyRevID != "" {
					verRT := tc.legacyVersionRT
					if verRT == "" {
						verRT = tc.legacyRT
					}
					if verRT != "" {
						fake.secrets[SecretKeyRefreshToken+"."+tc.legacyRevID] = verRT
					}
				}
			}

			p, fake, mockHTTP := newTestPlugin(t)
			p.cfg.BinaryName = "scafctl"
			seedLegacy(fake)

			// GetStatus reports unauthenticated with a re-login hint (no ambient fallback).
			st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			require.NoError(t, err)
			assert.False(t, st.Authenticated)
			assert.Contains(t, st.Reason, "scafctl auth login gcp")

			// GetToken and mintToken fail fast with ErrNotAuthenticated and a re-login hint.
			_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			require.ErrorIs(t, err, ErrNotAuthenticated)
			assert.Contains(t, err.Error(), "scafctl auth login gcp")

			_, err = p.mintToken(context.Background(), "openid")
			require.ErrorIs(t, err, ErrNotAuthenticated)
			assert.Contains(t, err.Error(), "scafctl auth login gcp")

			// Logout revokes any legacy refresh token (versioned or legacy mirror) and clears all secrets.
			hasRevocableRT := tc.legacyRT != "" || tc.legacyVersionRT != ""
			if hasRevocableRT {
				mockHTTP.AddResponse(http.StatusOK, map[string]any{})
			}
			require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
			assert.Empty(t, fake.secrets)
			if hasRevocableRT {
				assert.Len(t, mockHTTP.GetRequests(), 1)
			}

			// Re-populate legacy metadata WITHOUT running Logout first, and verify direct Login
			// overwrites legacy metadata cleanly and deletes any superseded legacy versioned refresh token.
			seedLegacy(fake)
			if tc.overwriteFlow == auth.FlowServicePrincipal {
				saKeyPath := filepath.Join(t.TempDir(), "sa.json")
				saBytes, marshalErr := json.Marshal(ServiceAccountKey{
					Type:         "service_account",
					ProjectID:    "test-project",
					PrivateKeyID: "key-1",
					PrivateKey:   generateTestRSAKey(t),
					ClientEmail:  "sa@test-project.iam.gserviceaccount.com",
					ClientID:     "999",
					TokenURI:     tokenEndpoint,
				})
				require.NoError(t, marshalErr)
				require.NoError(t, os.WriteFile(saKeyPath, saBytes, 0o600))

				mockHTTP.AddResponse(http.StatusOK, TokenResponse{
					AccessToken: "fresh-sa-at",
					TokenType:   "Bearer",
					ExpiresIn:   3600,
				})
				saKeyPathJSON, marshalPathErr := json.Marshal(saKeyPath)
				require.NoError(t, marshalPathErr)
				_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{
					Flow: auth.FlowServicePrincipal,
					Settings: map[string]json.RawMessage{
						"serviceAccountKeyFile": json.RawMessage(saKeyPathJSON),
					},
				}, nil)
				require.NoError(t, err)
				if tc.legacyRevID != "" {
					assert.NotContains(t, fake.secrets, SecretKeyRefreshToken+"."+tc.legacyRevID)
				}
				assert.NotContains(t, fake.secrets, SecretKeyRefreshToken)
				return
			}

			mockHTTP.AddResponse(http.StatusOK, TokenResponse{
				AccessToken:  "fresh-at",
				RefreshToken: "fresh-rt",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				Scope:        "openid email profile https://www.googleapis.com/auth/cloud-platform",
				IDToken:      makeTestIDToken(map[string]any{"sub": "u1", "email": "fresh@example.com"}),
			})
			p.openBrowser = func(_ context.Context, authURL string) error {
				completeLoopbackCallback(t, authURL, "FRESH-CODE")
				return nil
			}
			_, err = p.Login(context.Background(), HandlerName, sdkplugin.LoginRequest{Flow: auth.FlowInteractive}, nil)
			require.NoError(t, err)
			if tc.legacyRevID != "" {
				assert.NotContains(t, fake.secrets, SecretKeyRefreshToken+"."+tc.legacyRevID)
			}

			stAfter, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			require.NoError(t, err)
			assert.True(t, stAfter.Authenticated)
			assert.Equal(t, auth.FlowInteractive, stAfter.Flow)
			assert.False(t, stAfter.LastRefresh.IsZero())

			tokAfter, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			require.NoError(t, err)
			assert.Equal(t, "fresh-at", tokAfter.AccessToken)
		})
	}
}

func TestHandlerMetadata_TypeValidationAndRoundTrip(t *testing.T) {
	t.Run("credentialFingerprint round-trips through JSON and parseMetadata", func(t *testing.T) {
		p, fake, _ := newTestPlugin(t)
		_, err := p.storeGcloudADCMetadataAndSeedToken(
			context.Background(),
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "adc@example.com"},
			[]string{defaultGcloudADCScope},
			true,
			"fp-abc123",
			"adc-cache-key",
			&auth.Token{AccessToken: "adc-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)},
		)
		require.NoError(t, err)

		loaded, err := p.parseMetadata(context.Background(), fake.secrets[SecretKeyMetadata])
		require.NoError(t, err)
		assert.Equal(t, auth.FlowGcloudADC, loaded.LastLoginFlow)
		assert.Equal(t, "fp-abc123", loaded.MetaString(metaKeyCredentialFingerprint))
		assert.True(t, metaBool(loaded, metaKeyScopesVerified))
		assert.True(t, metaBool(loaded, metaKeyNoRefreshToken))
	})

	mismatchCases := []struct {
		name string
		raw  string
	}{
		{
			name: "non-bool noRefreshToken",
			raw:  `{"lastLoginFlow":"interactive","sessionId":"s1","metadata":{"noRefreshToken":"true"}}`,
		},
		{
			name: "non-string refreshTokenSha256",
			raw:  `{"lastLoginFlow":"interactive","sessionId":"s1","metadata":{"refreshTokenSha256":123}}`,
		},
		{
			name: "non-string refreshTokenId",
			raw:  `{"lastLoginFlow":"interactive","sessionId":"s1","metadata":{"refreshTokenId":false}}`,
		},
		{
			name: "non-string project",
			raw:  `{"lastLoginFlow":"interactive","sessionId":"s1","metadata":{"project":42}}`,
		},
		{
			name: "non-bool scopesVerified",
			raw:  `{"lastLoginFlow":"interactive","sessionId":"s1","metadata":{"scopesVerified":"yes"}}`,
		},
	}

	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			clearAmbientGCPEnv(t)
			p, fake, _ := newTestPlugin(t)
			fake.secrets[SecretKeyMetadata] = tc.raw
			fake.secrets[SecretKeyRefreshToken] = "should-not-be-used"

			_, err := p.parseMetadata(context.Background(), tc.raw)
			require.ErrorIs(t, err, errInconsistentSession)

			st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			require.NoError(t, err)
			assert.False(t, st.Authenticated)
			assert.Equal(t, "stored session credentials are inconsistent", st.Reason)

			_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			require.ErrorIs(t, err, ErrNotAuthenticated)
		})
	}
}

func TestGetStatus_PropagatesAndUpdatesLastRefreshOnRotation(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, mockHTTP := newTestPlugin(t)

	oldTime := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	oldExpiry := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
	md := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		ExpiresAt:     oldExpiry,
		LastRefresh:   oldTime,
		SessionID:     "sess-status-rot",
		Scopes:        []string{"openid"},
	}
	setMetaString(&md, metaKeyRefreshTokenID, "rev-old")
	setMetaString(&md, metaKeyRefreshTokenHash, fingerprintHash("rt-old"))
	raw, err := json.Marshal(md)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(raw)
	fake.secrets[SecretKeyRefreshToken+".rev-old"] = "rt-old"

	mockHTTP.AddResponse(http.StatusOK, TokenResponse{
		AccessToken:  "new-at",
		RefreshToken: "rt-rotated",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
	})

	st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.True(t, st.Authenticated)
	assert.True(t, st.LastRefresh.After(oldTime))
	assert.True(t, st.ExpiresAt.After(oldExpiry))
}

func TestLegacyLogout_HonorsSessionBindingsBeforeRevocation(t *testing.T) {
	cases := []struct {
		name           string
		legacyMetadata string
		legacyMirrorRT string
		versionedKey   string
		versionedRT    string
	}{
		{
			name:           "noRefreshToken true skips stale legacy mirror revocation",
			legacyMetadata: `{"claims":{"email":"bob@example.com"},"flow":"interactive","noRefreshToken":true,"sessionId":"bob-legacy"}`,
			legacyMirrorRT: "alice-stale-rt",
		},
		{
			name:           "non-refresh flow skips stale legacy mirror revocation",
			legacyMetadata: `{"claims":{"email":"sa@proj.iam.gserviceaccount.com"},"flow":"service_principal","sessionId":"sa-legacy"}`,
			legacyMirrorRT: "previous-user-rt",
		},
		{
			name:           "hash-mismatched versioned token is not revoked",
			legacyMetadata: `{"claims":{"email":"user@example.com"},"flow":"interactive","refreshTokenId":"rev-1","refreshTokenSha256":"` + fingerprintHash("expected-rt") + `","sessionId":"sess-hash"}`,
			versionedKey:   SecretKeyRefreshToken + ".rev-1",
			versionedRT:    "tampered-rt",
		},
		{
			name:           "wrong-type noRefreshToken fails closed without revoking",
			legacyMetadata: `{"claims":{"email":"user@example.com"},"flow":"interactive","noRefreshToken":"true","sessionId":"sess-bad-type"}`,
			legacyMirrorRT: "stale-rt",
		},
		{
			name:           "partial canonical metadata with nested noRefreshToken skips stale mirror revocation",
			legacyMetadata: `{"claims":{"email":"bob@example.com"},"metadata":{"noRefreshToken":true},"sessionId":"bob-canonical"}`,
			legacyMirrorRT: "stale-rt",
		},
		{
			name:           "partial canonical expiresAt metadata skips stale mirror revocation",
			legacyMetadata: `{"expiresAt":"2099-01-01T00:00:00Z","sessionId":"sp-canonical"}`,
			legacyMirrorRT: "stale-rt",
		},
		{
			name:           "empty object skips stale mirror revocation",
			legacyMetadata: `{}`,
			legacyMirrorRT: "stale-rt",
		},
		{
			name:           "null metadata skips stale mirror revocation",
			legacyMetadata: `null`,
			legacyMirrorRT: "stale-rt",
		},
		{
			name:           "missing versioned token does not fall back to stale unversioned mirror",
			legacyMetadata: `{"flow":"interactive","refreshTokenId":"rev-missing"}`,
			legacyMirrorRT: "stale-other-rt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAmbientGCPEnv(t)
			p, fake, mockHTTP := newTestPlugin(t)
			fake.secrets[SecretKeyMetadata] = tc.legacyMetadata
			if tc.legacyMirrorRT != "" {
				fake.secrets[SecretKeyRefreshToken] = tc.legacyMirrorRT
			}
			if tc.versionedKey != "" {
				fake.secrets[tc.versionedKey] = tc.versionedRT
			}

			require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
			assert.Empty(t, fake.secrets, "local secrets must still be cleared on legacy logout")
			assert.Empty(t, mockHTTP.GetRequests(), "stale or hash-mismatched token must not be revoked remotely")
		})
	}
}

func TestLegacyReauthHints_PreserveProfileAndFlowSafely(t *testing.T) {
	t.Run("default and named profiles include profile and CLI flow flags", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"

		workCtx := auth.WithProfile(context.Background(), "work")
		workMetaKey := p.secretKey(workCtx, secretSuffixMetadata)
		fake.secrets[workMetaKey] = `{"flow":"device_code"}`

		st, err := p.GetStatus(workCtx, HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.Contains(t, st.Reason, "scafctl auth login gcp --profile work --flow device-code")

		_, err = p.GetToken(workCtx, HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		require.ErrorIs(t, err, ErrNotAuthenticated)
		assert.Contains(t, err.Error(), "scafctl auth login gcp --profile work --flow device-code")

		fake.secrets[SecretKeyMetadata] = `{"flow":"interactive"}`
		defaultSt, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, defaultSt.Authenticated)
		assert.Contains(t, defaultSt.Reason, "run 'scafctl auth login gcp --profile default --flow interactive' to re-authenticate")
	})

	t.Run("missing flow omits --flow value and prompts user to specify desired flow", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"
		fake.secrets[SecretKeyMetadata] = `{"claims":{"email":"user@example.com"}}`

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.Contains(t, st.Reason, "run 'scafctl auth login gcp --profile default' with the desired --flow")
	})

	t.Run("unsafe profile suppresses runnable shell command", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		p.cfg.BinaryName = "scafctl"

		unsafeCtx := auth.WithProfile(context.Background(), "work;id")
		fake.secrets[p.secretKey(unsafeCtx, secretSuffixMetadata)] = `{"flow":"interactive"}`

		st, err := p.GetStatus(unsafeCtx, HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.NotContains(t, st.Reason, "scafctl auth login")
		assert.Contains(t, st.Reason, `"work;id"`)
		assert.Contains(t, st.Reason, `"interactive"`)
	})
}

func TestGetStatus_ConcurrentLoginReplacementRetriesCleanly(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)

	sessAMeta := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-alice",
		ExpiresAt:     time.Now().Add(24 * time.Hour),
		LastRefresh:   time.Now().Add(-time.Hour),
	}
	setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice")
	setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice"))
	rawA, err := json.Marshal(sessAMeta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(rawA)
	fake.secrets[SecretKeyRefreshToken+".rev-alice"] = "rt-alice"

	probeEntered := make(chan struct{})
	releaseProbe := make(chan struct{})
	p.httpClient = &blockingHTTPClient{
		onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
			close(probeEntered)
			<-releaseProbe
			return jsonHTTPResponse(http.StatusOK, TokenResponse{
				AccessToken: "alice-probed-at",
				TokenType:   "Bearer",
				ExpiresIn:   3600,
			}), nil
		},
	}

	statusCh := make(chan *auth.Status, 1)
	errCh := make(chan error, 1)
	go func() {
		st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		statusCh <- st
		errCh <- stErr
	}()

	<-probeEntered

	// Replace Session A with Session B (including its initial cached token) while Session A's probe is in flight.
	bobExpiry := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	_, err = p.storeCredentialsAndSeedToken(
		context.Background(),
		DefaultConfig(),
		&TokenResponse{
			AccessToken:  "bob-at",
			RefreshToken: "rt-bob",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
		},
		auth.FlowInteractive,
		[]string{"openid"},
		"sess-bob",
		DefaultADCClientID,
		&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
		buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
		&auth.Token{
			AccessToken: "bob-at",
			TokenType:   "Bearer",
			ExpiresAt:   bobExpiry,
			Scope:       "openid",
			Flow:        auth.FlowInteractive,
		},
	)
	require.NoError(t, err)
	close(releaseProbe)

	require.NoError(t, <-errCh)
	st := <-statusCh
	require.True(t, st.Authenticated)
	require.NotNil(t, st.Claims)
	assert.Equal(t, "bob@example.com", st.Claims.Email, "GetStatus must not mix Session A claims with Session B timestamps")
	assert.Equal(t, []string{"openid"}, st.Scopes)
}

func TestMintToken_NonRotatingUpdatesLastRefresh(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, mockHTTP := newTestPlugin(t)

	oldRefresh := time.Now().Add(-12 * time.Hour).UTC().Truncate(time.Second)
	md := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		ExpiresAt:     time.Now().Add(30 * 24 * time.Hour),
		LastRefresh:   oldRefresh,
		SessionID:     "sess-nonrot-refresh",
		Scopes:        []string{"openid"},
	}
	setMetaString(&md, metaKeyRefreshTokenID, "rev-1")
	setMetaString(&md, metaKeyRefreshTokenHash, fingerprintHash("rt-1"))
	setMetaBool(&md, metaKeyScopesVerified, true)
	raw, err := json.Marshal(md)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(raw)
	fake.secrets[SecretKeyRefreshToken+".rev-1"] = "rt-1"

	mockHTTP.AddResponse(http.StatusOK, TokenResponse{
		AccessToken: "minted-at-1",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
		Scope:       "openid",
	})

	tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
		Scope:        "openid",
		ForceRefresh: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "minted-at-1", tok.AccessToken)

	updated, err := p.loadMetadata(context.Background())
	require.NoError(t, err)
	assert.True(t, updated.LastRefresh.After(oldRefresh), "non-rotating GetToken refresh must advance LastRefresh")

	st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.True(t, st.Authenticated)
	assert.True(t, st.LastRefresh.Equal(updated.LastRefresh))
}

func TestGetStatus_NonRotatingProbeDoesNotMutateLastRefresh(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, mockHTTP := newTestPlugin(t)

	initialRefresh := time.Now().Add(-6 * time.Hour).UTC().Truncate(time.Second)
	md := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		ExpiresAt:     time.Now().Add(30 * 24 * time.Hour),
		LastRefresh:   initialRefresh,
		SessionID:     "sess-readonly-probe",
		Scopes:        []string{"openid"},
	}
	setMetaString(&md, metaKeyRefreshTokenID, "rev-ro")
	setMetaString(&md, metaKeyRefreshTokenHash, fingerprintHash("rt-ro"))
	raw, err := json.Marshal(md)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(raw)
	fake.secrets[SecretKeyRefreshToken+".rev-ro"] = "rt-ro"

	mockHTTP.AddResponse(http.StatusOK, TokenResponse{
		AccessToken: "probed-at",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	})

	st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.True(t, st.Authenticated)
	assert.True(t, st.LastRefresh.Equal(initialRefresh))
	assert.Equal(t, string(raw), fake.secrets[SecretKeyMetadata], "non-rotating GetStatus probe must leave metadata untouched")
}

func TestGetStatus_ConcurrentErrorAndLogoutRetry(t *testing.T) {
	t.Run("replacement during failing invalid_grant probe retries and returns replacement session", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-err",
			ExpiresAt:     time.Now().Add(24 * time.Hour),
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-err")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-err"))
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-err"] = "rt-alice-err"

		probeEntered := make(chan struct{})
		releaseProbe := make(chan struct{})
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				close(probeEntered)
				<-releaseProbe
				return jsonHTTPResponse(http.StatusBadRequest, TokenErrorResponse{
					Error:            "invalid_grant",
					ErrorDescription: "revoked old session",
				}), nil
			},
		}

		statusCh := make(chan *auth.Status, 1)
		errCh := make(chan error, 1)
		go func() {
			st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			statusCh <- st
			errCh <- stErr
		}()

		<-probeEntered
		_, err = p.storeCredentialsAndSeedToken(
			context.Background(),
			DefaultConfig(),
			&TokenResponse{AccessToken: "bob-at", RefreshToken: "rt-bob", TokenType: "Bearer", ExpiresIn: 3600},
			auth.FlowInteractive,
			[]string{"openid"},
			"sess-bob-err",
			DefaultADCClientID,
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
			buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
			&auth.Token{AccessToken: "bob-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
		)
		require.NoError(t, err)
		close(releaseProbe)

		require.NoError(t, <-errCh)
		st := <-statusCh
		require.True(t, st.Authenticated)
		require.NotNil(t, st.Claims)
		assert.Equal(t, "bob@example.com", st.Claims.Email)
	})

	t.Run("concurrent logout during probe returns unauthenticated instead of stale expired error", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-logout",
			ExpiresAt:     time.Now().Add(24 * time.Hour),
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-logout")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-logout"))
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-logout"] = "rt-alice-logout"

		probeEntered := make(chan struct{})
		releaseProbe := make(chan struct{})
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				close(probeEntered)
				<-releaseProbe
				return jsonHTTPResponse(http.StatusBadRequest, TokenErrorResponse{Error: "invalid_grant"}), nil
			},
		}

		statusCh := make(chan *auth.Status, 1)
		errCh := make(chan error, 1)
		go func() {
			st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			statusCh <- st
			errCh <- stErr
		}()

		<-probeEntered
		fake.mu.Lock()
		delete(fake.secrets, SecretKeyMetadata)
		delete(fake.secrets, SecretKeyRefreshToken+".rev-alice-logout")
		fake.mu.Unlock()
		close(releaseProbe)

		require.NoError(t, <-errCh)
		st := <-statusCh
		assert.False(t, st.Authenticated)
		assert.Nil(t, st.Claims)
		assert.Empty(t, st.Reason)
	})

	t.Run("repeated concurrent session replacement exhausts retries cleanly", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		writeSess := func(id, rev, rt string) {
			md := auth.HandlerMetadata{
				Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: id + "@example.com"},
				LastLoginFlow: auth.FlowInteractive,
				SessionID:     id,
				ExpiresAt:     time.Now().Add(24 * time.Hour),
			}
			setMetaString(&md, metaKeyRefreshTokenID, rev)
			setMetaString(&md, metaKeyRefreshTokenHash, fingerprintHash(rt))
			raw, marshalErr := json.Marshal(md)
			require.NoError(t, marshalErr)
			fake.mu.Lock()
			fake.secrets[SecretKeyMetadata] = string(raw)
			fake.secrets[SecretKeyRefreshToken+"."+rev] = rt
			fake.mu.Unlock()
		}
		writeSess("sess-1", "rev-1", "rt-1")

		var calls int
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				calls++
				if calls == 1 {
					writeSess("sess-2", "rev-2", "rt-2")
				} else {
					writeSess("sess-3", "rev-3", "rt-3")
				}
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 3600}), nil
			},
		}

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.Equal(t, "stored session changed concurrently; retry status check", st.Reason)
		assert.Equal(t, 2, calls)
	})

	t.Run("replacement during error body decode retries and returns replacement session", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-decode",
			ExpiresAt:     time.Now().Add(24 * time.Hour),
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-decode")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-decode"))
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-decode"] = "rt-alice-decode"

		bodyReadStarted := make(chan struct{})
		releaseBodyRead := make(chan struct{})
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				payload := strings.NewReader(`{"error":"invalid_grant","error_description":"revoked old session"}`)
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     make(http.Header),
					Body: &blockingReadCloser{
						onRead: func(b []byte) (int, error) {
							select {
							case <-bodyReadStarted:
							default:
								close(bodyReadStarted)
							}
							<-releaseBodyRead
							return payload.Read(b)
						},
					},
				}, nil
			},
		}

		statusCh := make(chan *auth.Status, 1)
		errCh := make(chan error, 1)
		go func() {
			st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			statusCh <- st
			errCh <- stErr
		}()

		<-bodyReadStarted
		_, err = p.storeCredentialsAndSeedToken(
			context.Background(),
			DefaultConfig(),
			&TokenResponse{AccessToken: "bob-at", RefreshToken: "rt-bob", TokenType: "Bearer", ExpiresIn: 3600},
			auth.FlowInteractive,
			[]string{"openid"},
			"sess-bob-decode",
			DefaultADCClientID,
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
			buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
			&auth.Token{AccessToken: "bob-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
		)
		require.NoError(t, err)
		close(releaseBodyRead)

		require.NoError(t, <-errCh)
		st := <-statusCh
		require.True(t, st.Authenticated)
		require.NotNil(t, st.Claims)
		assert.Equal(t, "bob@example.com", st.Claims.Email)
	})
}

type blockingReadCloser struct {
	onRead func([]byte) (int, error)
}

func (b *blockingReadCloser) Read(p []byte) (int, error) {
	return b.onRead(p)
}

func (b *blockingReadCloser) Close() error {
	return nil
}

func TestTouchSessionLastRefresh_RespectsCanceledContext(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)
	p.cleanupTimeout = 5 * time.Second

	sessMeta := &auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-cancel-touch",
	}
	setMetaString(sessMeta, metaKeyRefreshTokenID, "rev-cancel")
	setMetaString(sessMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-cancel"))
	raw, err := json.Marshal(sessMeta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(raw)
	fake.secrets[SecretKeyRefreshToken+".rev-cancel"] = "rt-cancel"

	setEntered := make(chan struct{})
	fake.setSecretFunc = func(callCtx context.Context, _ string, _ string) error {
		close(setEntered)
		<-callCtx.Done()
		return callCtx.Err()
	}

	reqCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.touchSessionLastRefresh(reqCtx, sessMeta, "rt-cancel", time.Now())
		close(done)
	}()

	<-setEntered
	cancel()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("touchSessionLastRefresh did not unblock promptly when caller context was canceled")
	}
}

func TestTouchSessionLastRefresh_SkipsSupersededSession(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)

	sessAMeta := &auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-a",
	}
	setMetaString(sessAMeta, metaKeyRefreshTokenID, "rev-a")
	setMetaString(sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-a"))

	bobRefresh := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	sessBMeta := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-b",
		LastRefresh:   bobRefresh,
	}
	setMetaString(&sessBMeta, metaKeyRefreshTokenID, "rev-b")
	setMetaString(&sessBMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-b"))
	rawB, err := json.Marshal(sessBMeta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(rawB)

	p.touchSessionLastRefresh(context.Background(), sessAMeta, "rt-a", time.Now())

	loaded, err := p.loadMetadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "sess-b", loaded.SessionID)
	assert.True(t, loaded.LastRefresh.Equal(bobRefresh))
}

func TestHelpers_SameMetadataSessionAndFlowFlags(t *testing.T) {
	assert.False(t, sameMetadataSession(nil, &auth.HandlerMetadata{}))
	assert.False(t, sameMetadataSession(&auth.HandlerMetadata{}, nil))

	a := &auth.HandlerMetadata{
		LastLoginFlow: auth.FlowInteractive,
		ClientID:      "cid",
		Scopes:        []string{"openid"},
		Claims:        &auth.Claims{Issuer: "iss", Subject: "sub", Email: "u@example.com"},
	}
	b := &auth.HandlerMetadata{
		LastLoginFlow: auth.FlowInteractive,
		ClientID:      "cid",
		Scopes:        []string{"openid"},
		Claims:        &auth.Claims{Issuer: "iss", Subject: "sub", Email: "u@example.com"},
	}
	assert.True(t, sameMetadataSession(a, b))
	b.Scopes = []string{"openid", "email"}
	assert.False(t, sameMetadataSession(a, b))
	b.Scopes = []string{"openid"}
	setMetaString(b, MetaKeyImpersonateServiceAccount, "sa@proj.iam.gserviceaccount.com")
	assert.False(t, sameMetadataSession(a, b))

	for raw, want := range map[string]string{
		"interactive":       "interactive",
		"device_code":       "device-code",
		"service_principal": "service-principal",
		"workload_identity": "workload-identity",
		"metadata":          "metadata",
		"gcloud_adc":        "gcloud-adc",
	} {
		got, ok := cliFlowFlagValue(raw)
		assert.True(t, ok, raw)
		assert.Equal(t, want, got)
	}
	_, ok := cliFlowFlagValue("unknown_flow")
	assert.False(t, ok)

	p, _, _ := newTestPlugin(t)
	p.cfg.BinaryName = "scafctl;id"
	assert.Equal(t, `re-authenticate profile "default" using flow "interactive"`, p.formatLegacyReauthHint(context.Background(), `{"flow":"interactive"}`))
	assert.Equal(t, `re-authenticate profile "default" using the previous login flow`, p.formatLegacyReauthHint(context.Background(), `{}`))
}

func TestListCachedTokens_IncludesLegacyAndOrphanedRefreshTokens(t *testing.T) {
	t.Run("legacy interactive metadata includes refresh entry for host logout", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"claims":{"email":"user@example.com"},"flow":"interactive","refreshTokenExpiresAt":"2099-01-01T00:00:00Z","sessionId":"legacy-sess-1","refreshTokenId":"rev-legacy"}`
		fake.secrets[SecretKeyRefreshToken+".rev-legacy"] = "legacy-rt"

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.Equal(t, auth.FlowInteractive, tokens[0].Flow)
		assert.Equal(t, "legacy-sess-1", tokens[0].SessionID)
		assert.True(t, tokens[0].IsExpired)
	})

	t.Run("orphaned unversioned refresh token without metadata is listed", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyRefreshToken] = "orphan-rt"

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)
	})

	t.Run("legacy noRefreshToken metadata with stale mirror exposes local cleanup entry without remote revocation", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"flow":"interactive","noRefreshToken":true,"sessionId":"no-rt"}`
		fake.secrets[SecretKeyRefreshToken] = "stale-mirror-rt"

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
		assert.Empty(t, mockHTTP.GetRequests(), "stale mirror must not be remotely revoked")

		tokens, err = p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		assert.Empty(t, tokens)
	})

	t.Run("metadata-only legacy service_principal session exposes cleanup entry without refresh secrets", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"flow":"service_principal","sessionId":"legacy-sp"}`

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
		assert.Empty(t, mockHTTP.GetRequests(), "metadata-only legacy cleanup must not issue HTTP requests")

		tokens, err = p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		assert.Empty(t, tokens)
	})

	t.Run("corrupt metadata without refresh secrets exposes cleanup entry for host logout", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `null`

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
	})

	t.Run("unbacked canonical noRefreshToken session and inconsistent session without refresh secrets expose cleanup entry", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)

		// Canonical noRefreshToken: true session whose cached access tokens were purged.
		noRTMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "nort@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-nort-unbacked",
			Scopes:        []string{"openid"},
		}
		setMetaBool(noRTMeta, metaKeyNoRefreshToken, true)
		rawNoRT, err := json.Marshal(noRTMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawNoRT)

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.Equal(t, auth.FlowInteractive, tokens[0].Flow)
		assert.Equal(t, "sess-nort-unbacked", tokens[0].SessionID)
		assert.True(t, tokens[0].IsExpired)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)

		// Canonical inconsistent session (references missing versioned refresh token, 0 refresh secrets).
		incMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "inc@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-inc",
		}
		setMetaString(incMeta, metaKeyRefreshTokenID, "missing-rev")
		rawInc, err := json.Marshal(incMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawInc)

		tokens, err = p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
		assert.Empty(t, mockHTTP.GetRequests())
	})
}

func TestParseMetadata_RejectsUnsupportedFlowAndMissingVersionedToken(t *testing.T) {
	t.Run("unsupported lastLoginFlow fails GetStatus and GetToken instead of reporting authenticated", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		for _, flow := range []string{"device-code", "pat"} {
			fake.secrets[SecretKeyMetadata] = `{"lastLoginFlow":"` + flow + `","sessionId":"sess-bad-flow"}`

			st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			require.NoError(t, err)
			assert.False(t, st.Authenticated, "flow %q must not report authenticated", flow)
			assert.Equal(t, "stored session credentials are inconsistent", st.Reason)

			_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			require.ErrorIs(t, err, ErrNotAuthenticated)
		}
	})

	t.Run("missing versioned refresh token fails closed without reading unversioned mirror", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"lastLoginFlow":"interactive","sessionId":"sess-missing-rev","metadata":{"refreshTokenId":"rev-missing"}}`
		fake.secrets[SecretKeyRefreshToken] = "stale-unversioned-rt"

		_, _, _, err := p.inspectStoredMetadataAndRefresh(context.Background())
		require.ErrorIs(t, err, errInconsistentSession)
	})
}

func TestGetStatus_GcloudADCConcurrentReplacementAndExhaustion(t *testing.T) {
	setupGcloudADC := func(t *testing.T) (string, *GcloudADCCredentials) {
		t.Helper()
		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		creds := &GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-rt",
			Type:         "authorized_user",
		}
		adcBytes, err := json.Marshal(creds)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))
		return gcloudADCFingerprint(creds), creds
	}

	t.Run("replacement during gcloud ADC probe retries and returns replacement session", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		fp, _ := setupGcloudADC(t)
		p, fake, _ := newTestPlugin(t)

		adcMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "adc@example.com"},
			LastLoginFlow: auth.FlowGcloudADC,
			SessionID:     "sess-adc",
		}
		setMetaString(&adcMeta, metaKeyCredentialFingerprint, fp)
		rawADC, err := json.Marshal(adcMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawADC)

		probeEntered := make(chan struct{})
		releaseProbe := make(chan struct{})
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				close(probeEntered)
				<-releaseProbe
				return jsonHTTPResponse(http.StatusBadRequest, TokenErrorResponse{Error: "invalid_grant"}), nil
			},
		}

		statusCh := make(chan *auth.Status, 1)
		errCh := make(chan error, 1)
		go func() {
			st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
			statusCh <- st
			errCh <- stErr
		}()

		<-probeEntered
		_, err = p.storeCredentialsAndSeedToken(
			context.Background(),
			DefaultConfig(),
			&TokenResponse{AccessToken: "bob-at", RefreshToken: "rt-bob", TokenType: "Bearer", ExpiresIn: 3600},
			auth.FlowInteractive,
			[]string{"openid"},
			"sess-bob-adc",
			DefaultADCClientID,
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
			buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
			&auth.Token{AccessToken: "bob-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
		)
		require.NoError(t, err)
		close(releaseProbe)

		require.NoError(t, <-errCh)
		st := <-statusCh
		require.True(t, st.Authenticated)
		require.NotNil(t, st.Claims)
		assert.Equal(t, "bob@example.com", st.Claims.Email)
	})

	t.Run("repeated concurrent session replacement during gcloud ADC probe exhausts retries cleanly", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		fp, _ := setupGcloudADC(t)
		p, fake, _ := newTestPlugin(t)

		writeADC := func(email string) {
			md := auth.HandlerMetadata{
				Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: email},
				LastLoginFlow: auth.FlowGcloudADC,
				SessionID:     email,
			}
			setMetaString(&md, metaKeyCredentialFingerprint, fp)
			raw, marshalErr := json.Marshal(md)
			require.NoError(t, marshalErr)
			fake.mu.Lock()
			fake.secrets[SecretKeyMetadata] = string(raw)
			fake.mu.Unlock()
		}
		writeADC("adc-1@example.com")

		var calls int
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				calls++
				if calls == 1 {
					writeADC("adc-2@example.com")
				} else {
					writeADC("adc-3@example.com")
				}
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 3600}), nil
			},
		}

		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.Equal(t, "stored session changed concurrently; retry status check", st.Reason)
		assert.Equal(t, 2, calls)
	})
}

func TestGetStatus_RefreshTokenLessConcurrentReplacement(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)

	noRTMeta := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-nort-alice",
		ExpiresAt:     time.Now().Add(time.Hour),
	}
	setMetaBool(&noRTMeta, metaKeyNoRefreshToken, true)
	rawA, err := json.Marshal(noRTMeta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(rawA)

	getEntered := make(chan struct{})
	releaseGet := make(chan struct{})
	cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
	fake.getSecretFunc = func(_ context.Context, name string) error {
		if name == SecretKeyTokenPrefix+cacheKey {
			select {
			case <-getEntered:
			default:
				close(getEntered)
				<-releaseGet
			}
		}
		return nil
	}

	statusCh := make(chan *auth.Status, 1)
	errCh := make(chan error, 1)
	go func() {
		st, stErr := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		statusCh <- st
		errCh <- stErr
	}()

	<-getEntered
	_, err = p.storeCredentialsAndSeedToken(
		context.Background(),
		DefaultConfig(),
		&TokenResponse{AccessToken: "bob-at", RefreshToken: "rt-bob", TokenType: "Bearer", ExpiresIn: 3600},
		auth.FlowInteractive,
		[]string{"openid"},
		"sess-bob-nort",
		DefaultADCClientID,
		&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
		cacheKey,
		&auth.Token{AccessToken: "bob-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
	)
	require.NoError(t, err)
	close(releaseGet)

	require.NoError(t, <-errCh)
	st := <-statusCh
	require.True(t, st.Authenticated)
	require.NotNil(t, st.Claims)
	assert.Equal(t, "bob@example.com", st.Claims.Email)
}

func TestGetToken_ConcurrentReplacementDuringRefreshRetriesCleanly(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)

	sessAMeta := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		SessionID:     "sess-alice-mint",
		Scopes:        []string{"openid"},
	}
	setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-mint")
	setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-mint"))
	setMetaBool(&sessAMeta, metaKeyScopesVerified, true)
	rawA, err := json.Marshal(sessAMeta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(rawA)
	fake.secrets[SecretKeyRefreshToken+".rev-alice-mint"] = "rt-alice-mint"

	postEntered := make(chan struct{})
	releasePost := make(chan struct{})
	p.httpClient = &blockingHTTPClient{
		onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
			close(postEntered)
			<-releasePost
			return jsonHTTPResponse(http.StatusOK, TokenResponse{
				AccessToken: "alice-stale-at",
				TokenType:   "Bearer",
				ExpiresIn:   3600,
				Scope:       "openid",
			}), nil
		},
	}

	tokCh := make(chan *sdkplugin.TokenResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		tokCh <- tok
		errCh <- tokErr
	}()

	<-postEntered
	_, err = p.storeCredentialsAndSeedToken(
		context.Background(),
		DefaultConfig(),
		&TokenResponse{AccessToken: "bob-replacement-at", RefreshToken: "rt-bob-mint", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"},
		auth.FlowInteractive,
		[]string{"openid"},
		"sess-bob-mint",
		DefaultADCClientID,
		&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
		buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
		&auth.Token{AccessToken: "bob-replacement-at", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
	)
	require.NoError(t, err)
	close(releasePost)

	require.NoError(t, <-errCh)
	tok := <-tokCh
	assert.Equal(t, "bob-replacement-at", tok.AccessToken)
}

func TestGetStatus_EmptySessionIDRotationDoesNotDoubleProbe(t *testing.T) {
	clearAmbientGCPEnv(t)
	p, fake, _ := newTestPlugin(t)

	meta := auth.HandlerMetadata{
		Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
		LastLoginFlow: auth.FlowInteractive,
		Scopes:        []string{"openid"},
	}
	setMetaString(&meta, metaKeyRefreshTokenHash, fingerprintHash("rt-initial"))
	raw, err := json.Marshal(meta)
	require.NoError(t, err)
	fake.secrets[SecretKeyMetadata] = string(raw)
	fake.secrets[SecretKeyRefreshToken] = "rt-initial"

	var postCalls int
	p.httpClient = &blockingHTTPClient{
		onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
			postCalls++
			return jsonHTTPResponse(http.StatusOK, TokenResponse{
				AccessToken:  "rotated-at",
				RefreshToken: "rt-rotated",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			}), nil
		},
	}

	st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
	require.NoError(t, err)
	assert.True(t, st.Authenticated)
	assert.Equal(t, 1, postCalls)

	updated, err := p.loadMetadata(context.Background())
	require.NoError(t, err)
	assert.NotEmpty(t, updated.SessionID)
}

func TestGetToken_ConcurrentFlowSwitchAndForceRefreshPreserved(t *testing.T) {
	t.Run("concurrent login switching from interactive to gcloud_adc recovers cleanly", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		adcCreds := GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-rt",
			Type:         "authorized_user",
		}
		adcBytes, err := json.Marshal(adcCreds)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-flow-switch",
			Scopes:        []string{"openid"},
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-fs")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-fs"))
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-fs"] = "rt-alice-fs"

		postEntered := make(chan struct{})
		releasePost := make(chan struct{})
		var calls int
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				calls++
				if calls == 1 {
					close(postEntered)
					<-releasePost
					return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "alice-at", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
				}
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "gcloud-adc-switched-at", TokenType: "Bearer", ExpiresIn: 3600}), nil
			},
		}

		tokCh := make(chan *sdkplugin.TokenResponse, 1)
		errCh := make(chan error, 1)
		go func() {
			tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			tokCh <- tok
			errCh <- tokErr
		}()

		<-postEntered
		_, err = p.storeGcloudADCMetadataAndSeedToken(context.Background(), &auth.Claims{Issuer: "https://accounts.google.com", Email: "adc@example.com"}, []string{"openid"}, true, gcloudADCFingerprint(&adcCreds), "", nil)
		require.NoError(t, err)
		close(releasePost)

		require.NoError(t, <-errCh)
		tok := <-tokCh
		assert.Equal(t, "gcloud-adc-switched-at", tok.AccessToken)
		assert.Equal(t, auth.FlowGcloudADC, tok.Flow)
	})

	t.Run("ForceRefresh true is preserved across concurrent session replacement retry", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-fr",
			Scopes:        []string{"openid"},
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-fr")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-fr"))
		setMetaBool(&sessAMeta, metaKeyScopesVerified, true)
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-fr"] = "rt-alice-fr"

		postEntered := make(chan struct{})
		releasePost := make(chan struct{})
		var calls int
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				calls++
				if calls == 1 {
					close(postEntered)
					<-releasePost
					return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "alice-stale-at", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
				}
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "bob-fresh-forced-at", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
			},
		}

		tokCh := make(chan *sdkplugin.TokenResponse, 1)
		errCh := make(chan error, 1)
		go func() {
			tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{
				Scope:        "openid",
				ForceRefresh: true,
			})
			tokCh <- tok
			errCh <- tokErr
		}()

		<-postEntered
		_, err = p.storeCredentialsAndSeedToken(
			context.Background(),
			DefaultConfig(),
			&TokenResponse{AccessToken: "bob-cached-should-not-win", RefreshToken: "rt-bob-fr", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"},
			auth.FlowInteractive,
			[]string{"openid"},
			"sess-bob-fr",
			DefaultADCClientID,
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
			buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), ""),
			&auth.Token{AccessToken: "bob-cached-should-not-win", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour), Scope: "openid", Flow: auth.FlowInteractive},
		)
		require.NoError(t, err)
		close(releasePost)

		require.NoError(t, <-errCh)
		tok := <-tokCh
		assert.Equal(t, "bob-fresh-forced-at", tok.AccessToken)
		assert.Equal(t, 2, calls)
	})
}

func TestParseMetadata_NullAndPartialCanonicalAndEmptySessionLogout(t *testing.T) {
	t.Run("null metadata is errCorruptMetadata and partial canonical without lastLoginFlow is errInconsistentSession", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, _, _ := newTestPlugin(t)

		_, err := p.parseMetadata(context.Background(), `null`)
		require.ErrorIs(t, err, errCorruptMetadata)

		_, err = p.parseMetadata(context.Background(), `{"metadata":{"noRefreshToken":true},"sessionId":"s1"}`)
		require.ErrorIs(t, err, errInconsistentSession)

		_, err = p.parseMetadata(context.Background(), `{"expiresAt":"2099-01-01T00:00:00Z"}`)
		require.ErrorIs(t, err, errInconsistentSession)
	})

	t.Run("logoutIfRefreshRevisionMatches clears session with empty SessionID", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		meta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
			LastLoginFlow: auth.FlowInteractive,
		}
		setMetaString(&meta, metaKeyRefreshTokenHash, fingerprintHash("rt-empty-sess"))
		raw, err := json.Marshal(meta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(raw)
		fake.secrets[SecretKeyRefreshToken] = "rt-empty-sess"

		p.logoutIfRefreshRevisionMatches(context.Background(), "", "", fingerprintHash("rt-empty-sess"), "rt-empty-sess")
		assert.Empty(t, fake.secrets)
	})

	t.Run("ListCachedTokens surfaces orphaned versioned refresh token and corrupt metadata refresh token", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyRefreshToken+".rev-orphan"] = "orphan-versioned-rt"

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		fake.secrets[SecretKeyMetadata] = `null`
		tokens, err = p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.True(t, tokens[0].IsExpired)

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		require.ErrorIs(t, err, ErrNotAuthenticated)
		require.True(t, strings.Contains(err.Error(), "session"))
	})

	t.Run("concurrent login switching before loadSessionCredentials under refreshLock recovers cleanly", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		adcDir := t.TempDir()
		t.Setenv(EnvCloudSDKConfig, adcDir)
		adcCreds := GcloudADCCredentials{
			ClientID:     DefaultADCClientID,
			ClientSecret: DefaultADCClientSecret,
			RefreshToken: "adc-rt",
			Type:         "authorized_user",
		}
		adcBytes, err := json.Marshal(adcCreds)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), adcBytes, 0o600))

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-prelock",
			Scopes:        []string{"openid"},
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-prelock")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-prelock"))
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-prelock"] = "rt-alice-prelock"

		// Hold refreshLock and wait until GetToken completes its pre-lock cache read so
		// the replacement session is written deterministically right before loadSessionCredentials.
		unlock, err := p.acquireRefreshLock(context.Background())
		require.NoError(t, err)
		cacheChecked := make(chan struct{})
		expectedCacheKey := SecretKeyTokenPrefix + buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
		fake.getSecretFunc = func(_ context.Context, name string) error {
			if name == expectedCacheKey {
				select {
				case <-cacheChecked:
				default:
					close(cacheChecked)
				}
			}
			return nil
		}
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "adc-after-lock", TokenType: "Bearer", ExpiresIn: 3600}), nil
			},
		}

		tokCh := make(chan *sdkplugin.TokenResponse, 1)
		errCh := make(chan error, 1)
		go func() {
			tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
			tokCh <- tok
			errCh <- tokErr
		}()

		<-cacheChecked
		_, err = p.storeGcloudADCMetadataAndSeedToken(context.Background(), &auth.Claims{Issuer: "https://accounts.google.com", Email: "adc@example.com"}, []string{"openid"}, true, gcloudADCFingerprint(&adcCreds), "", nil)
		require.NoError(t, err)
		unlock()

		require.NoError(t, <-errCh)
		tok := <-tokCh
		assert.Equal(t, "adc-after-lock", tok.AccessToken)
		assert.Equal(t, auth.FlowGcloudADC, tok.Flow)
	})
}

func TestSessionBindingAndCacheRevalidation(t *testing.T) {
	t.Run("post-mint cache write concurrent session replacement retries and returns replacement token", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)

		sessAMeta := auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-postcache",
			Scopes:        []string{"openid"},
		}
		setMetaString(&sessAMeta, metaKeyRefreshTokenID, "rev-alice-pc")
		setMetaString(&sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-pc"))
		setMetaBool(&sessAMeta, metaKeyScopesVerified, true)
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-pc"] = "rt-alice-pc"

		cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "alice-stale-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid",
		})
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "bob-replacement-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid",
		})

		// Swap session B on disk during SetSecret for Alice's token cache write, before final recheck.
		var replaced bool
		fake.setSecretFunc = func(_ context.Context, name, _ string) error {
			if !replaced && strings.HasPrefix(name, SecretKeyTokenPrefix) {
				replaced = true
				sessBMeta := auth.HandlerMetadata{
					Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
					LastLoginFlow: auth.FlowInteractive,
					SessionID:     "sess-bob-postcache",
					Scopes:        []string{"openid"},
				}
				setMetaString(&sessBMeta, metaKeyRefreshTokenID, "rev-bob-pc")
				setMetaString(&sessBMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-bob-pc"))
				setMetaBool(&sessBMeta, metaKeyScopesVerified, true)
				rawB, marshalErr := json.Marshal(sessBMeta)
				if marshalErr != nil {
					return marshalErr
				}
				fake.mu.Lock()
				fake.secrets[SecretKeyMetadata] = string(rawB)
				fake.secrets[SecretKeyRefreshToken+".rev-bob-pc"] = "rt-bob-pc"
				delete(fake.secrets, SecretKeyTokenPrefix+cacheKey)
				fake.mu.Unlock()
			}
			return nil
		}

		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		require.NoError(t, err)
		assert.Equal(t, "bob-replacement-at", tok.AccessToken)
		assert.Equal(t, "sess-bob-postcache", tok.SessionID)
	})

	t.Run("empty metadata SessionID rejects cached token stamped with another SessionID", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)

		aliceMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			Scopes:        []string{"openid"},
		}
		setMetaString(aliceMeta, metaKeyRefreshTokenHash, fingerprintHash("alice-rt"))
		setMetaBool(aliceMeta, metaKeyScopesVerified, true)
		rawAlice, err := json.Marshal(aliceMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawAlice)
		fake.secrets[SecretKeyRefreshToken] = "alice-rt"

		cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
		bobEntryBytes, err := json.Marshal(tokenCacheEntry{
			AccessToken:    "bob-cached-at",
			TokenType:      "Bearer",
			ExpiresAt:      time.Now().Add(time.Hour),
			Scope:          "openid",
			ScopesVerified: true,
			CacheVersion:   currentTokenCacheVersion,
			CachedAt:       time.Now(),
			Flow:           auth.FlowInteractive,
			SessionID:      "bob-session-id",
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(bobEntryBytes)

		mockHTTP.AddResponse(http.StatusBadRequest, TokenErrorResponse{Error: "invalid_grant", ErrorDescription: "revoked"})
		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.False(t, st.Authenticated)
		assert.Len(t, mockHTTP.GetRequests(), 1, "GetStatus must not short-circuit on Bob's cached token")
	})

	t.Run("recheckSessionChanged fails closed on transient read errors and propagates ctx cancellation", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)

		sessMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-recheck-fail",
			Scopes:        []string{"openid"},
		}
		setMetaString(sessMeta, metaKeyRefreshTokenID, "rev-recheck")
		setMetaString(sessMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-recheck"))
		setMetaBool(sessMeta, metaKeyScopesVerified, true)
		raw, err := json.Marshal(sessMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(raw)
		fake.secrets[SecretKeyRefreshToken+".rev-recheck"] = "rt-recheck"

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{AccessToken: "at-1", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"})
		var failRead bool
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				failRead = true
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "at-1", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
			},
		}
		fake.getSecretFunc = func(_ context.Context, name string) error {
			if failRead && name == SecretKeyMetadata {
				return errors.New("keychain locked")
			}
			return nil
		}

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		require.ErrorIs(t, err, ErrNotAuthenticated)

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		err = p.recheckSessionChanged(canceledCtx, sessMeta)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("case-insensitive Metadata noRefreshToken key skips remote revocation on legacy logout", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"Metadata":{"noRefreshToken":true},"flow":"interactive","sessionId":"upper-meta"}`
		fake.secrets[SecretKeyRefreshToken] = "stale-mirror-rt"

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
		assert.Empty(t, mockHTTP.GetRequests())
	})

	t.Run("canonical refresh session missing both refreshTokenId and refreshTokenSha256 fails closed", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"lastLoginFlow":"interactive","sessionId":"unbound-sess"}`
		fake.secrets[SecretKeyRefreshToken] = "stale-unversioned-mirror"

		_, _, _, err := p.inspectStoredMetadataAndRefresh(context.Background())
		require.ErrorIs(t, err, errInconsistentSession)
	})

	t.Run("explicit serviceAccountKeyFile overriding interactive session caches direct and impersonated tokens", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		saPath := filepath.Join(t.TempDir(), "sa.json")
		saBytes, err := json.Marshal(ServiceAccountKey{
			Type:         "service_account",
			ProjectID:    "test-project",
			PrivateKeyID: "kid-1",
			PrivateKey:   generateTestRSAKey(t),
			ClientEmail:  "sa@test-project.iam.gserviceaccount.com",
			ClientID:     "999",
			TokenURI:     tokenEndpoint,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(saPath, saBytes, 0o600))

		p, fake, mockHTTP := newTestPlugin(t)
		p.config.ServiceAccountKeyFile = saPath

		// Stored interactive session must NOT prevent explicit SA caching.
		storedMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "user@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "stored-interactive-sess",
		}
		setMetaString(storedMeta, metaKeyRefreshTokenID, "rev-stored")
		setMetaString(storedMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-stored"))
		rawStored, err := json.Marshal(storedMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawStored)
		fake.secrets[SecretKeyRefreshToken+".rev-stored"] = "rt-stored"

		mockHTTP.AddResponse(http.StatusOK, TokenResponse{AccessToken: "sa-cached-at", TokenType: "Bearer", ExpiresIn: 3600})
		for range 2 {
			tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "https://www.googleapis.com/auth/cloud-platform"})
			require.NoError(t, tokErr)
			assert.Equal(t, "sa-cached-at", tok.AccessToken)
		}
		assert.Len(t, mockHTTP.GetRequests(), 1, "second explicit SA GetToken call must use cache")

		p.config.ImpersonateServiceAccount = "target@test-project.iam.gserviceaccount.com"
		mockHTTP.AddResponse(http.StatusOK, ImpersonationResponse{AccessToken: "sa-imp-cached-at", ExpireTime: time.Now().Add(time.Hour).Format(time.RFC3339)})
		for range 2 {
			tok, tokErr := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "https://www.googleapis.com/auth/cloud-platform"})
			require.NoError(t, tokErr)
			assert.Equal(t, "sa-imp-cached-at", tok.AccessToken)
		}
		assert.Len(t, mockHTTP.GetRequests(), 2, "second impersonated explicit SA GetToken call must use cache")
	})

	t.Run("concurrent replacement login during impersonateServiceAccount retries and returns replacement token", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		p.config.ImpersonateServiceAccount = "target@test-project.iam.gserviceaccount.com"

		sessAMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-imp",
			Scopes:        []string{"openid"},
		}
		setMetaString(sessAMeta, metaKeyRefreshTokenID, "rev-alice-imp")
		setMetaString(sessAMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-imp"))
		setMetaBool(sessAMeta, metaKeyScopesVerified, true)
		rawA, err := json.Marshal(sessAMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawA)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-imp"] = "rt-alice-imp"

		var impCalls int
		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, data url.Values) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "src-" + data.Get("refresh_token"), TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
			},
			onDo: func(_ context.Context, _ *http.Request) (*http.Response, error) {
				impCalls++
				if impCalls == 1 {
					sessBMeta := &auth.HandlerMetadata{
						Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
						LastLoginFlow: auth.FlowInteractive,
						SessionID:     "sess-bob-imp",
						Scopes:        []string{"openid"},
					}
					setMetaString(sessBMeta, metaKeyRefreshTokenID, "rev-bob-imp")
					setMetaString(sessBMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-bob-imp"))
					setMetaBool(sessBMeta, metaKeyScopesVerified, true)
					rawB, marshalErr := json.Marshal(sessBMeta)
					require.NoError(t, marshalErr)
					fake.mu.Lock()
					fake.secrets[SecretKeyMetadata] = string(rawB)
					fake.secrets[SecretKeyRefreshToken+".rev-bob-imp"] = "rt-bob-imp"
					fake.mu.Unlock()
					return jsonHTTPResponse(http.StatusOK, ImpersonationResponse{AccessToken: "alice-stale-imp", ExpireTime: time.Now().Add(time.Hour).Format(time.RFC3339)}), nil
				}
				return jsonHTTPResponse(http.StatusOK, ImpersonationResponse{AccessToken: "bob-fresh-imp", ExpireTime: time.Now().Add(time.Hour).Format(time.RFC3339)}), nil
			},
		}

		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "https://www.googleapis.com/auth/cloud-platform"})
		require.NoError(t, err)
		assert.Equal(t, "bob-fresh-imp", tok.AccessToken)
		assert.Equal(t, "sess-bob-imp", tok.SessionID)
		assert.Equal(t, 2, impCalls)
	})

	t.Run("concurrent logout during impersonateServiceAccount fails closed with ErrNotAuthenticated", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)
		p.config.ImpersonateServiceAccount = "target@test-project.iam.gserviceaccount.com"

		sessMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			SessionID:     "sess-alice-imp-logout",
			Scopes:        []string{"openid"},
		}
		setMetaString(sessMeta, metaKeyRefreshTokenID, "rev-alice-imp-lo")
		setMetaString(sessMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-imp-lo"))
		setMetaBool(sessMeta, metaKeyScopesVerified, true)
		raw, err := json.Marshal(sessMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(raw)
		fake.secrets[SecretKeyRefreshToken+".rev-alice-imp-lo"] = "rt-alice-imp-lo"

		p.httpClient = &blockingHTTPClient{
			onPost: func(_ context.Context, _ string, _ url.Values) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, TokenResponse{AccessToken: "src-at", TokenType: "Bearer", ExpiresIn: 3600, Scope: "openid"}), nil
			},
			onDo: func(_ context.Context, _ *http.Request) (*http.Response, error) {
				fake.mu.Lock()
				delete(fake.secrets, SecretKeyMetadata)
				delete(fake.secrets, SecretKeyRefreshToken+".rev-alice-imp-lo")
				fake.mu.Unlock()
				return jsonHTTPResponse(http.StatusOK, ImpersonationResponse{AccessToken: "stale-imp-after-logout", ExpireTime: time.Now().Add(time.Hour).Format(time.RFC3339)}), nil
			},
		}

		_, err = p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "https://www.googleapis.com/auth/cloud-platform"})
		require.ErrorIs(t, err, ErrNotAuthenticated)
	})

	t.Run("duplicate case-variant flow with empty string fails closed on legacy logout and listing", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)
		fake.secrets[SecretKeyMetadata] = `{"flow":"interactive","FLOW":""}`
		fake.secrets[SecretKeyRefreshToken] = "stale-mirror-rt"

		tokens, err := p.ListCachedTokens(context.Background(), HandlerName)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, "refresh", tokens[0].TokenKind)
		assert.Empty(t, tokens[0].Flow)

		require.NoError(t, p.Logout(context.Background(), HandlerName, sdkplugin.LogoutRequest{}))
		assert.Empty(t, fake.secrets)
		assert.Empty(t, mockHTTP.GetRequests())
	})

	t.Run("empty SessionID user-session cache entries are rejected on writes and across session replacement", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, mockHTTP := newTestPlugin(t)

		// Active empty-SessionID canonical session (Session A)
		aliceMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			Scopes:        []string{"openid"},
		}
		setMetaString(aliceMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-alice-empty"))
		setMetaBool(aliceMeta, metaKeyScopesVerified, true)
		rawAlice, err := json.Marshal(aliceMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawAlice)
		fake.secrets[SecretKeyRefreshToken] = "rt-alice-empty"

		cacheKey := buildCacheKey(auth.FlowInteractive, fingerprintHash(DefaultADCClientID), "")
		p.cacheUserTokenForSession(context.Background(), cacheKey, &auth.Token{
			AccessToken: "should-not-be-written",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(time.Hour),
			Scope:       "openid",
			Flow:        auth.FlowInteractive,
		}, true)
		assert.NotContains(t, fake.secrets, SecretKeyTokenPrefix+cacheKey, "empty-SessionID user token must not be written to cache")

		// Seed a pre-existing empty-SessionID cached token from Session A, then
		// replace metadata/refresh token with Session B (also empty SessionID).
		staleBytes, err := json.Marshal(tokenCacheEntry{
			AccessToken:    "alice-stale-cached-at",
			TokenType:      "Bearer",
			ExpiresAt:      time.Now().Add(time.Hour),
			Scope:          "openid",
			ScopesVerified: true,
			CacheVersion:   currentTokenCacheVersion,
			CachedAt:       time.Now(),
			Flow:           auth.FlowInteractive,
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyTokenPrefix+cacheKey] = string(staleBytes)

		bobMeta := &auth.HandlerMetadata{
			Claims:        &auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
			LastLoginFlow: auth.FlowInteractive,
			Scopes:        []string{"openid"},
		}
		setMetaString(bobMeta, metaKeyRefreshTokenHash, fingerprintHash("rt-bob-empty"))
		setMetaBool(bobMeta, metaKeyScopesVerified, true)
		rawBob, err := json.Marshal(bobMeta)
		require.NoError(t, err)
		fake.secrets[SecretKeyMetadata] = string(rawBob)
		fake.secrets[SecretKeyRefreshToken] = "rt-bob-empty"

		// GetStatus must reject the empty-ID cached entry and validate rt-bob-empty.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "bob-status-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid",
		})
		st, err := p.GetStatus(context.Background(), HandlerName, sdkplugin.StatusRequest{})
		require.NoError(t, err)
		assert.True(t, st.Authenticated)
		assert.Equal(t, "bob@example.com", st.Claims.Email)
		reqs := mockHTTP.GetRequests()
		require.Len(t, reqs, 1)
		assert.Equal(t, "rt-bob-empty", reqs[0].Data.Get("refresh_token"))

		// GetToken must also ignore the empty-ID cache entry and mint using rt-bob-empty.
		mockHTTP.AddResponse(http.StatusOK, TokenResponse{
			AccessToken: "bob-minted-at",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			Scope:       "openid",
		})
		tok, err := p.GetToken(context.Background(), HandlerName, sdkplugin.TokenRequest{Scope: "openid"})
		require.NoError(t, err)
		assert.Equal(t, "bob-minted-at", tok.AccessToken)
		reqs = mockHTTP.GetRequests()
		require.Len(t, reqs, 2)
		assert.Equal(t, "rt-bob-empty", reqs[1].Data.Get("refresh_token"))

		// Direct impersonation helper over empty-SessionID interactive metadata must
		// also refuse empty-ID cached impersonated tokens and never write one back.
		p.config.ImpersonateServiceAccount = "target@test-project.iam.gserviceaccount.com"
		impFP := fingerprintHash("target@test-project.iam.gserviceaccount.com|interactive||" + DefaultADCClientID)
		impCacheKey := buildCacheKey("impersonation", impFP, "https://www.googleapis.com/auth/cloud-platform")
		staleImpBytes, err := json.Marshal(tokenCacheEntry{
			AccessToken: "alice-stale-imp-at",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(time.Hour),
			Flow:        auth.FlowInteractive,
			CachedAt:    time.Now(),
		})
		require.NoError(t, err)
		fake.secrets[SecretKeyTokenPrefix+impCacheKey] = string(staleImpBytes)

		impCalls := 0
		p.httpClient = &blockingHTTPClient{
			onDo: func(_ context.Context, _ *http.Request) (*http.Response, error) {
				impCalls++
				return jsonHTTPResponse(http.StatusOK, ImpersonationResponse{
					AccessToken: "bob-fresh-imp-at",
					ExpireTime:  time.Now().Add(time.Hour).Format(time.RFC3339),
				}), nil
			},
		}
		impTok, err := p.getImpersonatedToken(context.Background(), "bob-src-at", "https://www.googleapis.com/auth/cloud-platform", false)
		require.NoError(t, err)
		assert.Equal(t, "bob-fresh-imp-at", impTok.AccessToken)
		assert.Equal(t, 1, impCalls)
		assert.Equal(t, string(staleImpBytes), fake.secrets[SecretKeyTokenPrefix+impCacheKey], "empty-ID impersonation cache write must be skipped")
	})

	t.Run("canceled non-rotation staging without commitHook rolls back mirror and seed writes while keeping rotation detached", func(t *testing.T) {
		clearAmbientGCPEnv(t)
		p, fake, _ := newTestPlugin(t)

		aliceCacheKey := buildCacheKey(auth.FlowDeviceCode, fingerprintHash(DefaultADCClientID), "")
		_, err := p.storeCredentialsAndSeedToken(
			context.Background(),
			DefaultConfig(),
			&TokenResponse{
				AccessToken:  "alice-at-1",
				RefreshToken: "alice-rt",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				Scope:        "openid",
			},
			auth.FlowDeviceCode,
			[]string{"openid"},
			"",
			DefaultADCClientID,
			&auth.Claims{Issuer: "https://accounts.google.com", Email: "alice@example.com"},
			aliceCacheKey,
			&auth.Token{
				AccessToken: "alice-at-1",
				TokenType:   "Bearer",
				ExpiresAt:   time.Now().Add(time.Hour),
				Scope:       "openid",
				Flow:        auth.FlowDeviceCode,
			},
		)
		require.NoError(t, err)

		for _, cancelOnKey := range []string{SecretKeyRefreshToken, SecretKeyTokenPrefix + aliceCacheKey} {
			stageCtx, cancelStage := context.WithCancel(context.Background())
			cancelled := false
			fake.mu.Lock()
			fake.setSecretFunc = func(_ context.Context, name, _ string) error {
				if name == cancelOnKey && !cancelled {
					cancelled = true
					cancelStage()
				}
				return nil
			}
			fake.mu.Unlock()

			_, storeErr := p.storeCredentialsAndSeedToken(
				stageCtx,
				DefaultConfig(),
				&TokenResponse{
					AccessToken:  "bob-at-1",
					RefreshToken: "bob-rt",
					TokenType:    "Bearer",
					ExpiresIn:    3600,
					Scope:        "openid",
				},
				auth.FlowDeviceCode,
				[]string{"openid"},
				"",
				DefaultADCClientID,
				&auth.Claims{Issuer: "https://accounts.google.com", Email: "bob@example.com"},
				aliceCacheKey,
				&auth.Token{
					AccessToken: "bob-at-1",
					TokenType:   "Bearer",
					ExpiresAt:   time.Now().Add(time.Hour),
					Scope:       "openid",
					Flow:        auth.FlowDeviceCode,
				},
			)
			fake.mu.Lock()
			fake.setSecretFunc = nil
			fake.mu.Unlock()

			require.ErrorIs(t, storeErr, context.Canceled, "expected cancellation rollback when canceling during %s write", cancelOnKey)
			assert.True(t, cancelled)

			aliceMeta, loadErr := p.loadMetadata(context.Background())
			require.NoError(t, loadErr)
			assert.Equal(t, "alice@example.com", aliceMeta.Claims.Email)
			assert.Equal(t, "alice-rt", fake.secrets[SecretKeyRefreshToken])

			var versionedValues []string
			for k, v := range fake.secrets {
				if strings.HasPrefix(k, SecretKeyRefreshToken+".") {
					versionedValues = append(versionedValues, v)
				}
			}
			assert.Equal(t, []string{"alice-rt"}, versionedValues)

			cachedTok, cacheErr := cacheGetWithPrefix(context.Background(), p.hostClient(context.Background()), SecretKeyTokenPrefix, aliceCacheKey)
			require.NoError(t, cacheErr)
			require.NotNil(t, cachedTok)
			assert.Equal(t, "alice-at-1", cachedTok.AccessToken)
		}

		// Consumed refresh-token rotation must ignore caller cancellation and persist.
		rotCtx, cancelRot := context.WithCancel(context.Background())
		rotCancelled := false
		fake.mu.Lock()
		fake.setSecretFunc = func(_ context.Context, name, _ string) error {
			if name == SecretKeyRefreshToken && !rotCancelled {
				rotCancelled = true
				cancelRot()
			}
			return nil
		}
		fake.mu.Unlock()

		currentMeta, loadErr := p.loadMetadata(context.Background())
		require.NoError(t, loadErr)
		_, rotChanged, rotErr := p.storeRotatedCredentialsWithSession(
			rotCtx,
			DefaultConfig(),
			&TokenResponse{
				AccessToken:  "alice-rotated-at",
				RefreshToken: "alice-rt-2",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			},
			currentMeta,
			"alice-rt",
			DefaultADCClientID,
		)
		fake.mu.Lock()
		fake.setSecretFunc = nil
		fake.mu.Unlock()

		require.NoError(t, rotErr)
		assert.False(t, rotChanged)
		assert.True(t, rotCancelled)
		assert.Equal(t, "alice-rt-2", fake.secrets[SecretKeyRefreshToken])
	})
}
