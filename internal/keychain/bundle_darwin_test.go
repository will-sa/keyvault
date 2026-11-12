//go:build darwin && cgo

package keychain

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tests use throwaway keychains with known passwords, so they never
// touch the user's keychains.
func newKeychain(t *testing.T, name, password string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".keychain-db")
	for _, args := range [][]string{
		{"create-keychain", "-p", password, path},
		{"unlock-keychain", "-p", password, path},
	} {
		if out, err := exec.Command("/usr/bin/security", args...).CombinedOutput(); err != nil {
			t.Skipf("cannot create a test keychain: %v %s", err, out)
		}
	}
	t.Cleanup(func() { _ = exec.Command("/usr/bin/security", "delete-keychain", path).Run() })
	return path
}

// setup points the package at throwaway keychains and a stub Touch ID that
// counts its calls.
func setup(t *testing.T) (kcPath string, touches *int) {
	t.Helper()
	kcPath = newKeychain(t, "vault", "vault-pass")
	store := newKeychain(t, "store", "store-pass")
	t.Setenv("KEYVAULT_KEYCHAIN", kcPath)
	t.Setenv("KEYVAULT_UNLOCK_KEYCHAIN", store)
	t.Setenv("KEYVAULT_LOCK_DIR", t.TempDir())
	n := 0
	old := Authenticate
	Authenticate = func(string) error { n++; return nil }
	t.Cleanup(func() { Authenticate = old })
	return kcPath, &n
}

func lock(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("/usr/bin/security", "lock-keychain", path).CombinedOutput(); err != nil {
		t.Fatalf("lock: %v %s", err, out)
	}
}

func TestSecretsInOneItem(t *testing.T) {
	path, _ := setup(t)
	if err := Set("aws/prod", `{"AccessKeyId":"AKIA1","SecretAccessKey":"s"}`); err != nil {
		t.Fatal(err)
	}
	if err := Set("myapp/db-password", "p@ss w0rd"); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/security", "dump-keychain", path).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), `"svce"<blob>="`+Service+`"`); n != 1 {
		t.Fatalf("want one item for all secrets, got %d", n)
	}
	if v, err := Get("myapp/db-password"); err != nil || v != "p@ss w0rd" {
		t.Fatalf("get: %q %v", v, err)
	}
	names, err := Names()
	if err != nil || strings.Join(names, ",") != "aws/prod,myapp/db-password" {
		t.Fatalf("names %v %v", names, err)
	}
	if err := Delete("aws/prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := Get("aws/prod"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := Delete("aws/prod"); err != nil {
		t.Fatalf("deleting a missing secret: %v", err)
	}
}

func TestNames(t *testing.T) {
	for name, ok := range map[string]bool{
		"aws/prod": true, "a.b_c@d+e-f": true, "x/y/z": true,
		"": false, "/x": false, "x/": false, "x//y": false, "a b": false, "中文": false,
	} {
		if (CheckName(name) == nil) != ok {
			t.Errorf("CheckName(%q) ok=%v", name, !ok)
		}
	}
}

func TestMissingKeychain(t *testing.T) {
	t.Setenv("KEYVAULT_KEYCHAIN", filepath.Join(t.TempDir(), "none.keychain-db"))
	if _, err := Get("x"); !errors.Is(err, ErrNoKeychain) {
		t.Fatalf("got %v", err)
	}
}

func TestTouchIDUnlocksLockedKeychain(t *testing.T) {
	path, touches := setup(t)
	if err := Set("x", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := EnableTouchID("wrong"); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	if on, _ := TouchIDEnabled(); on {
		t.Fatal("a wrong password should not enable Touch ID")
	}
	if err := EnableTouchID("vault-pass"); err != nil {
		t.Fatal(err)
	}
	lock(t, path)
	if locked, _ := Locked(); !locked {
		t.Fatal("keychain should be locked")
	}
	before := *touches
	if v, err := Get("x"); err != nil || v != "secret" {
		t.Fatalf("get while locked: %q %v", v, err)
	}
	if *touches != before+1 {
		t.Errorf("Touch ID asked %d times, want 1", *touches-before)
	}
	if _, err := Get("x"); err != nil || *touches != before+1 {
		t.Errorf("second read asked again (%d) or failed: %v", *touches-before, err)
	}
	if err := DisableTouchID(); err != nil {
		t.Fatal(err)
	}
	if on, _ := TouchIDEnabled(); on {
		t.Error("still enabled after disable")
	}
}

func TestConcurrentReadsAskOnce(t *testing.T) {
	path, touches := setup(t)
	if err := Set("x", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := EnableTouchID("vault-pass"); err != nil {
		t.Fatal(err)
	}
	lock(t, path)
	before := *touches
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { _, err := Get("x"); errs <- err }()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if *touches-before != 1 {
		t.Errorf("Touch ID asked %d times for 8 concurrent reads, want 1", *touches-before)
	}
}

func TestApprove(t *testing.T) {
	setup(t)
	if err := Set("x", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveSelf("wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if n, err := ApproveSelf("vault-pass"); err != nil || n != 1 {
		t.Fatalf("approved %d: %v", n, err)
	}
	if ok, err := Approved(); err != nil || !ok {
		t.Fatalf("approved = %v %v", ok, err)
	}
	fp, err := SelfFingerprint()
	if err != nil || !strings.HasPrefix(fp, "cdhash:") || len(fp) != 47 {
		t.Fatalf("fingerprint %q %v", fp, err)
	}
	if v, err := Get("x"); err != nil || v != "secret" {
		t.Fatalf("still readable: %q %v", v, err)
	}
}
