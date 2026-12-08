package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitConfig_LoginHookDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
server:
  serverPort: "8080"
log:
  level: "info"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := InitConfig(cfgPath)
	if err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}

	if cfg.LoginHook.Enabled {
		t.Fatalf("expected loginHook.enabled=false by default, got true")
	}
	if cfg.LoginHook.HeaderName != DefaultLoginHookHeaderName {
		t.Fatalf("expected headerName=%q, got %q", DefaultLoginHookHeaderName, cfg.LoginHook.HeaderName)
	}
	if cfg.LoginHook.MaxBodyBytes != DefaultLoginHookMaxBodyBytes {
		t.Fatalf("expected maxBodyBytes=%d, got %d", DefaultLoginHookMaxBodyBytes, cfg.LoginHook.MaxBodyBytes)
	}
	if cfg.LoginHook.DBRetryAttempts != DefaultLoginHookDBRetryAttempts {
		t.Fatalf("expected dbRetryAttempts=%d, got %d", DefaultLoginHookDBRetryAttempts, cfg.LoginHook.DBRetryAttempts)
	}
}

func TestInitConfig_LoginHookEnabledRequiresSecret(t *testing.T) {
	tests := []struct {
		name   string
		secret string
	}{
		{name: "empty secret", secret: ""},
		{name: "whitespace secret", secret: "   "},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.yaml")
			content := "loginHook:\n  enabled: true\n  secret: \"" + tc.secret + "\"\n"
			if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
				t.Fatalf("write temp config: %v", err)
			}

			if _, err := InitConfig(cfgPath); err == nil {
				t.Fatalf("expected InitConfig to fail when loginHook.enabled=true and secret=%q", tc.secret)
			}
		})
	}
}

func TestInitConfig_LoginHookEnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	// Omit loginHook block from YAML to verify SetDefault + AutomaticEnv binding works.
	if err := os.WriteFile(cfgPath, []byte("server:\n  serverPort: \"8080\"\n"), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	t.Setenv("LOGINHOOK_ENABLED", "true")
	t.Setenv("LOGINHOOK_SECRET", "super-secret-hook-key-123456")
	t.Setenv("LOGINHOOK_HEADERNAME", "X-Custom-Hook-Key")
	t.Setenv("LOGINHOOK_MAXBODYBYTES", "32768")
	t.Setenv("LOGINHOOK_DBRETRYATTEMPTS", "5")

	cfg, err := InitConfig(cfgPath)
	if err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}

	if !cfg.LoginHook.Enabled {
		t.Fatalf("expected loginHook.enabled=true from env")
	}
	if cfg.LoginHook.Secret != "super-secret-hook-key-123456" {
		t.Fatalf("unexpected secret: %q", cfg.LoginHook.Secret)
	}
	if cfg.LoginHook.HeaderName != "X-Custom-Hook-Key" {
		t.Fatalf("unexpected headerName: %q", cfg.LoginHook.HeaderName)
	}
	if cfg.LoginHook.MaxBodyBytes != 32768 {
		t.Fatalf("unexpected maxBodyBytes: %d", cfg.LoginHook.MaxBodyBytes)
	}
	if cfg.LoginHook.DBRetryAttempts != 5 {
		t.Fatalf("unexpected dbRetryAttempts: %d", cfg.LoginHook.DBRetryAttempts)
	}
}

func TestLoginHookConfig_NormalizeInvalidNumericDefaults(t *testing.T) {
	cfg := LoginHookConfig{
		Enabled:         true,
		Secret:          "valid-secret-key-1234",
		HeaderName:      "   ",
		MaxBodyBytes:    0,
		DBRetryAttempts: -1,
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HeaderName != DefaultLoginHookHeaderName {
		t.Fatalf("expected default headerName, got %q", cfg.HeaderName)
	}
	if cfg.MaxBodyBytes != DefaultLoginHookMaxBodyBytes {
		t.Fatalf("expected default maxBodyBytes, got %d", cfg.MaxBodyBytes)
	}
	if cfg.DBRetryAttempts != DefaultLoginHookDBRetryAttempts {
		t.Fatalf("expected default dbRetryAttempts, got %d", cfg.DBRetryAttempts)
	}
}
