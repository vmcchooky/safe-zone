package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadResolverAdminAPIKeyReadsGeneratedLocalSecret(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("SAFE_ZONE_ENV", "local")
	t.Setenv("SAFE_ZONE_ADMIN_API_KEY", "")
	t.Setenv("SAFE_ZONE_ADMIN_API_KEY_FILE", "")

	if err := os.MkdirAll("tmp", 0o750); err != nil {
		t.Fatal(err)
	}
	want := "generated-local-admin-key-123456"
	if err := os.WriteFile(filepath.Join("tmp", "local_admin_secrets.txt"), []byte("SAFE_ZONE_ADMIN_API_KEY="+want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadResolverAdminAPIKey(0)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("admin key = %q, want generated local secret", got)
	}
}

func TestLoadResolverAdminAPIKeyIgnoresGeneratedSecretOutsideLocal(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("SAFE_ZONE_ENV", "production")
	t.Setenv("SAFE_ZONE_ADMIN_API_KEY", "")
	t.Setenv("SAFE_ZONE_ADMIN_API_KEY_FILE", "")

	if err := os.MkdirAll("tmp", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("tmp", "local_admin_secrets.txt"), []byte("SAFE_ZONE_ADMIN_API_KEY=generated-local-admin-key-123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadResolverAdminAPIKey(0)
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("production must not reuse a generated local secret, got %q", got)
	}
}
