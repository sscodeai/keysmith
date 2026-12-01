package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestNewCreatesEncryptedFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Key file exists and is 0600.
	fi, err := os.Stat(s.KeyPath())
	if err != nil {
		t.Fatalf("key file missing: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key file perms = %o, want 600", fi.Mode().Perm())
	}
	// Data file exists and contains NO plaintext key material.
	data, err := os.ReadFile(s.DataPath())
	if err != nil {
		t.Fatalf("data file missing: %v", err)
	}
	if strings.Contains(string(data), "AGE-SECRET-KEY") {
		t.Error("data file contains secret key material — must be encrypted")
	}
}

func TestNewSecuresExistingPermissions(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	if err := os.Chmod(s.KeyPath(), 0o644); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	if err := os.Chmod(s.DataPath(), 0o644); err != nil {
		t.Fatalf("chmod data: %v", err)
	}

	if _, err := New(dir); err != nil {
		t.Fatalf("New after loose permissions: %v", err)
	}
	for _, c := range []struct {
		name string
		path string
		want os.FileMode
	}{
		{"store dir", dir, 0o700},
		{"key file", s.KeyPath(), 0o600},
		{"data file", s.DataPath(), 0o600},
	} {
		fi, err := os.Stat(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if fi.Mode().Perm() != c.want {
			t.Errorf("%s perms = %o, want %o", c.name, fi.Mode().Perm(), c.want)
		}
	}
}

func TestNewRefusesLooseNonEmptyDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := New(dir); err == nil {
		t.Fatal("New accepted a world-readable non-empty directory that was not an existing store")
	}
}

func TestNewSecuresEmptyLooseDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := New(dir); err != nil {
		t.Fatalf("New: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("store dir perms = %o, want 700", fi.Mode().Perm())
	}
}

func TestNewRefusesMissingKeyWithExistingData(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Set("API_KEY", "sk-test-value-1234567890"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := os.Remove(s.KeyPath()); err != nil {
		t.Fatalf("remove key: %v", err)
	}

	if _, err := New(dir); err == nil {
		t.Fatal("New generated a replacement key while secrets.enc existed")
	}
	if _, err := os.Stat(s.KeyPath()); !os.IsNotExist(err) {
		t.Errorf("key file was recreated after the refusal: %v", err)
	}
	if _, err := os.Stat(s.DataPath()); err != nil {
		t.Errorf("data file was removed after the refusal: %v", err)
	}
}

func TestSetGet(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set("API_KEY", "sk-test1234567890"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get("API_KEY")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != "sk-test1234567890" {
		t.Errorf("Get = %q, want original", got)
	}
}

func TestGetNotFound(t *testing.T) {
	s := newTestStore(t)
	_, err := s.Get("nope")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v, want ErrNotFound", err)
	}
}

func TestListIsMasked(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set("API_KEY", "sk-abcdefghij123456"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Set("DEBUG", "true"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	items, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// Secret value masked.
	if v := items["API_KEY"]; strings.Contains(v, "abcdefghij123456") {
		t.Errorf("List leaked plaintext: %q", v)
	}
	// Non-secret stays clear.
	if v := items["DEBUG"]; v != "true" {
		t.Errorf("List DEBUG = %q, want true", v)
	}
}

func TestListMasksSensitiveKeyNames(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set("DB_PASSWORD", "correcthorsebatterystaple"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	items, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if v := items["DB_PASSWORD"]; v == "correcthorsebatterystaple" {
		t.Errorf("List leaked a passphrase for a sensitive key name: %q", v)
	}
}

func TestConcurrentSetKeepsEveryKey(t *testing.T) {
	s := newTestStore(t)
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := s.Set(fmt.Sprintf("K%02d", i), fmt.Sprintf("value-%02d-abcdefghij", i)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("Set: %v", err)
	}
	keys, err := s.SortedKeys()
	if err != nil {
		t.Fatalf("SortedKeys: %v", err)
	}
	if len(keys) != n {
		t.Fatalf("stored %d keys, want %d — a write was lost", len(keys), n)
	}
}

func TestRandomSecretUsesTheWholeAlphabet(t *testing.T) {
	seen := map[rune]bool{}
	for i := 0; i < 40; i++ {
		v, err := randomSecret(64)
		if err != nil {
			t.Fatalf("randomSecret: %v", err)
		}
		if len(v) != 64 {
			t.Fatalf("length = %d, want 64", len(v))
		}
		for _, r := range v {
			seen[r] = true
		}
	}
	if len(seen) != 62 {
		t.Errorf("saw %d distinct characters, want 62", len(seen))
	}
}

func TestDelete(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set("TMP", "secret1"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Delete("TMP"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get("TMP"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after delete = %v, want ErrNotFound", err)
	}
	if err := s.Delete("MISSING"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete missing = %v, want ErrNotFound", err)
	}
}

func TestRotate(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set("TOKEN", "old-value-123"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	masked, err := s.Rotate("TOKEN", 32)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	// Value changed.
	got, _ := s.Get("TOKEN")
	if got == "old-value-123" {
		t.Error("Rotate did not change value")
	}
	if len(got) != 32 {
		t.Errorf("Rotate length = %d, want 32", len(got))
	}
	if strings.Contains(masked, got[2:len(got)-2]) {
		t.Error("Rotate returned unmasked value")
	}
}

func TestRotateRejectsOversizedLength(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Rotate("TOKEN", MaxSecretLength+1); err == nil {
		t.Fatalf("Rotate(%d) = nil error, want refusal", MaxSecretLength+1)
	}
}

// Rotate used to reach the read-modify-write helper without validating the key,
// so a newline (or '=' / a control character) in an agent-supplied name landed
// in list/resource output and could forge a line there.
func TestRotateRejectsInvalidKey(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []string{
		"",
		"has=equals",
		"newline\nhere",
		"ansi\x1b[2J",
		"nbsp\u00a0here",
		"bidi\u202ehere",
	} {
		if _, err := s.Rotate(bad, 32); err == nil {
			t.Errorf("Rotate(%q) should error", bad)
		}
	}
	if _, err := s.Rotate("VALID.KEY-1", 32); err != nil {
		t.Errorf("Rotate(valid key) = %v, want nil", err)
	}
}

// ListSecure backs the MCP boundary: values must never be returned verbatim,
// even under a non-sensitive key whose value shape matches no heuristic.
func TestListSecureHidesPlainConfiguration(t *testing.T) {
	s := newTestStore(t)
	const pass = "correcthorsebatterystaple"
	if err := s.Set("MY_NOTE", pass); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Set("DEBUG", "1"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	items, err := s.ListSecure()
	if err != nil {
		t.Fatalf("ListSecure: %v", err)
	}
	for k, v := range items {
		if v == pass || v == "1" {
			t.Errorf("ListSecure leaked %s=%q", k, v)
		}
	}
	// The documented human CLI view stays heuristic: plain config under a
	// non-sensitive key is readable there.
	plain, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if plain["DEBUG"] != "1" {
		t.Errorf("List(DEBUG) = %q, want the documented plain config view", plain["DEBUG"])
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s1, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s1.Set("API_KEY", "sk-persist1234567890"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	// Reopen same dir — data must survive.
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	got, err := s2.Get("API_KEY")
	if err != nil {
		t.Fatalf("Get after reopen: %v", err)
	}
	if got != "sk-persist1234567890" {
		t.Errorf("persistence broken: got %q", got)
	}
}

func TestInvalidKeyRejected(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []string{
		"",
		"has space",
		"has=equals",
		"tab\there",
		"newline\nhere",
		"ansi\x1b[2J",
		"nbsp\u00a0here",
		"bidi\u202ehere",
	} {
		if err := s.Set(bad, "v"); err == nil {
			t.Errorf("Set(%q) should error", bad)
		}
	}
	if err := s.Set("VALID.KEY-1", "v"); err != nil {
		t.Errorf("Set(valid key) = %v, want nil", err)
	}
}

func TestDataFileEncryptedNoPlaintext(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	secret := "sk-ThisIsMySuperSecretValue1234567890"
	if err := s.Set("API_KEY", secret); err != nil {
		t.Fatalf("Set: %v", err)
	}
	raw, err := os.ReadFile(s.DataPath())
	if err != nil {
		t.Fatalf("read data: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatal("secrets.enc contains plaintext — encryption broken")
	}
	if !strings.Contains(string(raw), "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Error("secrets.enc missing BEGIN armor marker")
	}
	if !strings.Contains(string(raw), "-----END AGE ENCRYPTED FILE-----") {
		t.Error("secrets.enc missing END armor marker")
	}
}

func TestStoreDirPerms(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if _, err := New(sub); err != nil {
		t.Fatalf("New nested: %v", err)
	}
	fi, err := os.Stat(sub)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("store dir perms = %o, want 700", fi.Mode().Perm())
	}
}
