package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/zgsm-ai/oidc-auth/internal/config"
	"github.com/zgsm-ai/oidc-auth/internal/repository"
)

type mockLoginHookRepo struct {
	inputs []repository.HookUserUpsertInput
	err    error
}

func (m *mockLoginHookRepo) UpsertAuthUserFromHook(_ context.Context, input repository.HookUserUpsertInput) error {
	m.inputs = append(m.inputs, input)
	return m.err
}

// loginServiceHookResult mirrors loginservice's hook.HookResult contract to verify strict JSON compatibility.
type loginServiceHookResult struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func newLoginHookTestRouter(cfg config.LoginHookConfig, repo loginHookUserUpserter) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	s := &Server{
		LoginHook:     cfg,
		loginHookRepo: repo,
	}
	s.SetupRouter(r)
	return r
}

func defaultEnabledLoginHookConfig() config.LoginHookConfig {
	return config.LoginHookConfig{
		Enabled:         true,
		Secret:          "test-shared-secret-value-1234",
		HeaderName:      config.DefaultLoginHookHeaderName,
		MaxBodyBytes:    config.DefaultLoginHookMaxBodyBytes,
		DBRetryAttempts: config.DefaultLoginHookDBRetryAttempts,
	}
}

func validLoginHookPayload() string {
	return `{
		"event_id": "550e8400-e29b-41d4-a716-446655440000",
		"event_type": "login.authenticated",
		"event_version": 1,
		"transaction_id": "550e8400-e29b-41d4-a716-446655440000",
		"surface": "web",
		"subject_id": "usr_8f3b0a1c",
		"provider": "casdoor",
		"context": {"ip": "127.0.0.1"},
		"user": {
			"subject_id": "usr_8f3b0a1c",
			"external_key": "casdoor:11111111-2222-3333-4444-555555555555",
			"is_new": false,
			"profile": {
				"name": "zhangsan",
				"preferred_username": "zhangsan_pref",
				"email": "zhangsan@example.com"
			}
		},
		"device": null,
		"legacy": null,
		"unknown_future_field": {"nested": true},
		"occurred_at": "2026-12-07T08:40:00.123456Z"
	}`
}

func decodeLoginServiceResult(t *testing.T, body []byte) loginServiceHookResult {
	t.Helper()
	var res loginServiceHookResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("failed to unmarshal response into loginservice HookResult: %v (body=%s)", err, string(body))
	}
	return res
}

func TestLoginHook_DisabledReturns404(t *testing.T) {
	repo := &mockLoginHookRepo{}
	cfg := defaultEnabledLoginHookConfig()
	cfg.Enabled = false
	r := newLoginHookTestRouter(cfg, repo)

	req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(config.DefaultLoginHookHeaderName, cfg.Secret)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when disabled, got %d", w.Code)
	}
	if len(repo.inputs) != 0 {
		t.Fatalf("expected repo not to be called")
	}
}

func TestLoginHook_AuthenticationErrors(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	cases := []struct {
		name      string
		headerVal string
		setHeader bool
	}{
		{name: "missing header", setHeader: false},
		{name: "empty header", setHeader: true, headerVal: ""},
		{name: "wrong secret", setHeader: true, headerVal: "wrong-secret"},
		{name: "prefix secret", setHeader: true, headerVal: cfg.Secret[:10]},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockLoginHookRepo{}
			r := newLoginHookTestRouter(cfg, repo)

			req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
			req.Header.Set("Content-Type", "application/json")
			if tc.setHeader {
				req.Header.Set(cfg.HeaderName, tc.headerVal)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d (body=%s)", w.Code, w.Body.String())
			}
			res := decodeLoginServiceResult(t, w.Body.Bytes())
			if res.Success || res.Code != "unauthorized" {
				t.Fatalf("unexpected response: %+v", res)
			}
			if strings.Contains(w.Body.String(), cfg.Secret) {
				t.Fatalf("response leaked secret")
			}
			if len(repo.inputs) != 0 {
				t.Fatalf("repo must not be invoked on auth failure")
			}
		})
	}
}

func TestLoginHook_UnsupportedMediaType(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		t.Run("ct="+ct, func(t *testing.T) {
			repo := &mockLoginHookRepo{}
			r := newLoginHookTestRouter(cfg, repo)

			req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			req.Header.Set(cfg.HeaderName, cfg.Secret)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusUnsupportedMediaType {
				t.Fatalf("expected 415, got %d (body=%s)", w.Code, w.Body.String())
			}
			res := decodeLoginServiceResult(t, w.Body.Bytes())
			if res.Success || res.Code != "unsupported_media_type" {
				t.Fatalf("unexpected response: %+v", res)
			}
		})
	}
}

func TestLoginHook_PayloadTooLarge(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	cfg.MaxBodyBytes = 128

	t.Run("known content length", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		oversized := `{"pad":"` + strings.Repeat("a", 256) + `"}`
		req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(oversized))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d (body=%s)", w.Code, w.Body.String())
		}
		res := decodeLoginServiceResult(t, w.Body.Bytes())
		if res.Success || res.Code != "payload_too_large" {
			t.Fatalf("unexpected response: %+v", res)
		}
	})

	t.Run("unknown content length stream", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		oversized := `{"pad":"` + strings.Repeat("b", 256) + `"}`
		req := httptest.NewRequest(http.MethodPost, loginHookPath, io.NopCloser(bytes.NewBufferString(oversized)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d (body=%s)", w.Code, w.Body.String())
		}
		res := decodeLoginServiceResult(t, w.Body.Bytes())
		if res.Success || res.Code != "payload_too_large" {
			t.Fatalf("unexpected response: %+v", res)
		}
	})
}

func TestLoginHook_InvalidPayloads(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	cases := []struct {
		name        string
		eventHeader string
		body        string
	}{
		{
			name:        "mismatched X-LoginService-Event header",
			eventHeader: "user.logout",
			body:        validLoginHookPayload(),
		},
		{
			name: "invalid json",
			body: `{"event_type": "login.authenticated"`,
		},
		{
			name: "wrong event_type",
			body: `{"event_type":"login.failed","event_version":1,"subject_id":"usr_1","user":{"external_key":"casdoor:11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "wrong event_version",
			body: `{"event_type":"login.authenticated","event_version":2,"subject_id":"usr_1","user":{"external_key":"casdoor:11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "missing subject_id",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"","user":{"external_key":"casdoor:11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "mismatched user.subject_id",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1","user":{"subject_id":"usr_2","external_key":"casdoor:11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "missing user object",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1"}`,
		},
		{
			name: "missing casdoor prefix",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1","user":{"external_key":"11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "wrong external_key prefix",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1","user":{"external_key":"github:11111111-2222-3333-4444-555555555555"}}`,
		},
		{
			name: "invalid uuid in external_key",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1","user":{"external_key":"casdoor:not-a-uuid"}}`,
		},
		{
			name: "nil uuid in external_key",
			body: `{"event_type":"login.authenticated","event_version":1,"subject_id":"usr_1","user":{"external_key":"casdoor:00000000-0000-0000-0000-000000000000"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockLoginHookRepo{}
			r := newLoginHookTestRouter(cfg, repo)

			req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
			req.Header.Set(cfg.HeaderName, cfg.Secret)
			if tc.eventHeader != "" {
				req.Header.Set(loginHookHeaderEvent, tc.eventHeader)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d (body=%s)", w.Code, w.Body.String())
			}
			res := decodeLoginServiceResult(t, w.Body.Bytes())
			if res.Success || res.Code != "invalid_payload" {
				t.Fatalf("unexpected response: %+v", res)
			}
			if len(repo.inputs) != 0 {
				t.Fatalf("repo must not be called on invalid payload")
			}
		})
	}
}

func TestLoginHook_SuccessScenariosAndContract(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()

	t.Run("full payload with charset and headers", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		req.Header.Set(loginHookHeaderEvent, "login.authenticated")
		req.Header.Set(loginHookHeaderIdempotencyKey, "550e8400-e29b-41d4-a716-446655440000")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
		}
		// Verify strict contract deserialization (Code must be string "ok", not int 200).
		res := decodeLoginServiceResult(t, w.Body.Bytes())
		if !res.Success || res.Code != "ok" || res.Message != "" {
			t.Fatalf("unexpected response: %+v (raw=%s)", res, w.Body.String())
		}

		if len(repo.inputs) != 1 {
			t.Fatalf("expected 1 upsert call, got %d", len(repo.inputs))
		}
		got := repo.inputs[0]
		if got.ID != uuid.MustParse("11111111-2222-3333-4444-555555555555") {
			t.Fatalf("unexpected ID: %s", got.ID)
		}
		if got.Name != "zhangsan" || !got.HasExplicitName {
			t.Fatalf("unexpected name=%q hasExplicit=%v", got.Name, got.HasExplicitName)
		}
		if got.Email != "zhangsan@example.com" {
			t.Fatalf("unexpected email=%q", got.Email)
		}
		if len(got.UserCode) != loginHookUserCodeLength {
			t.Fatalf("expected userCode len %d, got %d", loginHookUserCodeLength, len(got.UserCode))
		}
		expectedTime, _ := time.Parse(time.RFC3339Nano, "2026-12-07T08:40:00.123456Z")
		if !got.OccurredAt.Equal(expectedTime) {
			t.Fatalf("expected occurred_at %v, got %v", expectedTime, got.OccurredAt)
		}
		if got.MaxAttempts != cfg.DBRetryAttempts {
			t.Fatalf("expected maxAttempts=%d, got %d", cfg.DBRetryAttempts, got.MaxAttempts)
		}
	})

	t.Run("fallback to preferred_username and uppercase UUID normalized", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		body := `{
			"event_type": "login.authenticated",
			"event_version": 1,
			"subject_id": "usr_upper",
			"user": {
				"external_key": "casdoor:AABBCCDD-1122-3344-5566-778899AABBCC",
				"profile": {
					"name": "   ",
					"preferred_username": "pref_user",
					"email": ""
				}
			}
		}`
		req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		got := repo.inputs[0]
		if got.ID.String() != "aabbccdd-1122-3344-5566-778899aabbcc" {
			t.Fatalf("expected normalized lowercase uuid, got %s", got.ID.String())
		}
		if got.Name != "pref_user" || !got.HasExplicitName {
			t.Fatalf("expected preferred_username with hasExplicitName=true, got %q / %v", got.Name, got.HasExplicitName)
		}
		if got.OccurredAt.IsZero() {
			t.Fatalf("expected fallback occurred_at to be non-zero")
		}
	})

	t.Run("missing profile falls back to universal_id with hasExplicitName=false", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		body := `{
			"event_type": "login.authenticated",
			"event_version": 1,
			"subject_id": "usr_no_profile",
			"user": {
				"external_key": "casdoor:11111111-2222-3333-4444-555555555555"
			},
			"occurred_at": "invalid-timestamp"
		}`
		req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		got := repo.inputs[0]
		if got.Name != "11111111-2222-3333-4444-555555555555" || got.HasExplicitName {
			t.Fatalf("expected fallback uuid name with hasExplicitName=false, got %q / %v", got.Name, got.HasExplicitName)
		}
		if got.Email != "" {
			t.Fatalf("expected empty email, got %q", got.Email)
		}
		if got.OccurredAt.IsZero() {
			t.Fatalf("expected non-zero fallback occurred_at")
		}
	})

	t.Run("long UTF-8 name and email safely truncated by rune count", func(t *testing.T) {
		repo := &mockLoginHookRepo{}
		r := newLoginHookTestRouter(cfg, repo)

		longChineseName := strings.Repeat("张", 125)
		longEmail := strings.Repeat("a", 110) + "@example.com"
		body := `{
			"event_type": "login.authenticated",
			"event_version": 1,
			"subject_id": "usr_utf8",
			"user": {
				"external_key": "casdoor:11111111-2222-3333-4444-555555555555",
				"profile": {
					"name": "` + longChineseName + `",
					"email": "` + longEmail + `"
				}
			}
		}`
		req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(cfg.HeaderName, cfg.Secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		got := repo.inputs[0]
		if !utf8.ValidString(got.Name) || utf8.RuneCountInString(got.Name) != 100 {
			t.Fatalf("expected 100 valid UTF-8 runes for name, got valid=%v runes=%d",
				utf8.ValidString(got.Name), utf8.RuneCountInString(got.Name))
		}
		if !utf8.ValidString(got.Email) || utf8.RuneCountInString(got.Email) != 100 {
			t.Fatalf("expected 100 valid UTF-8 runes for email, got valid=%v runes=%d",
				utf8.ValidString(got.Email), utf8.RuneCountInString(got.Email))
		}
	})
}

func TestLoginHook_CustomHeaderName(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	cfg.HeaderName = "X-Custom-Internal-Key"
	repo := &mockLoginHookRepo{}
	r := newLoginHookTestRouter(cfg, repo)

	req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Custom-Internal-Key", cfg.Secret)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with custom header name, got %d (body=%s)", w.Code, w.Body.String())
	}
}

func TestLoginHook_DBFailureReturns500WithoutLeakingSecrets(t *testing.T) {
	cfg := defaultEnabledLoginHookConfig()
	rawErr := errors.New("connect failed: postgres://admin:db-secret-pass@db.internal:5432/auth password=another-secret key=" + cfg.Secret)
	repo := &mockLoginHookRepo{err: rawErr}
	r := newLoginHookTestRouter(cfg, repo)

	req := httptest.NewRequest(http.MethodPost, loginHookPath, strings.NewReader(validLoginHookPayload()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(cfg.HeaderName, cfg.Secret)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d (body=%s)", w.Code, w.Body.String())
	}
	res := decodeLoginServiceResult(t, w.Body.Bytes())
	if res.Success || res.Code != "internal_error" {
		t.Fatalf("unexpected response: %+v", res)
	}
	for _, sensitive := range []string{cfg.Secret, "db-secret-pass", "another-secret"} {
		if strings.Contains(w.Body.String(), sensitive) {
			t.Fatalf("HTTP response leaked sensitive value %q", sensitive)
		}
	}

	sanitized := sanitizeHookError(rawErr, cfg.Secret)
	for _, sensitive := range []string{cfg.Secret, "db-secret-pass", "another-secret"} {
		if strings.Contains(sanitized, sensitive) {
			t.Fatalf("sanitized log error leaked sensitive value %q: %s", sensitive, sanitized)
		}
	}
}
