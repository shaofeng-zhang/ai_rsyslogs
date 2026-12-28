package security

import (
	"errors"
	"strings"
	"testing"
)

func TestSecretManagerEncryptDecryptAndSanitize(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewSecretManager(dir)
	if err != nil {
		t.Fatalf("NewSecretManager failed: %v", err)
	}

	plain := "sk-live-super-secret-key-987654"
	enc, err := mgr.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if enc == plain || strings.Contains(enc, plain) {
		t.Fatalf("ciphertext must not contain plaintext")
	}

	dec, err := mgr.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("expected %q, got %q", plain, dec)
	}

	sanitized := SanitizeError(errors.New("request failed with key "+plain), plain)
	if strings.Contains(sanitized, plain) {
		t.Fatalf("SanitizeError leaked secret: %s", sanitized)
	}
}

func TestSecretManagerEnvKey(t *testing.T) {
	t.Setenv(envKeyName, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	mgr, err := NewSecretManager(t.TempDir())
	if err != nil {
		t.Fatalf("env key init failed: %v", err)
	}
	if !strings.Contains(mgr.ProtectionMode(), envKeyName) {
		t.Fatalf("unexpected protection mode: %s", mgr.ProtectionMode())
	}
	enc, err := mgr.Encrypt("hello-supool")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	dec, err := mgr.Decrypt(enc)
	if err != nil || dec != "hello-supool" {
		t.Fatalf("decrypt mismatch: %q err=%v", dec, err)
	}
}
