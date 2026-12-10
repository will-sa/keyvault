package awsini

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const sample = `# my comment
[default]
region = us-east-1

[profile a-ro]
region = ap-southeast-1
output = json

[profile b-ro]
region = us-east-1`

func load(t *testing.T, text string) *File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGetSetUnsetKeepsOtherLines(t *testing.T) {
	f := load(t, sample)
	if got := f.Profiles(); strings.Join(got, ",") != "default,a-ro,b-ro" {
		t.Fatalf("profiles %v", got)
	}
	if v, _ := f.Get("a-ro", "region"); v != "ap-southeast-1" {
		t.Fatalf("region %q", v)
	}
	f.Set("a-ro", ConfigHeader("a-ro"), "credential_process", "/bin/x keychain credential a-ro")
	f.Set("b-ro", ConfigHeader("b-ro"), "region", "eu-west-1")
	f.Set("c-ro", ConfigHeader("c-ro"), "region", "us-west-2")
	want := `# my comment
[default]
region = us-east-1

[profile a-ro]
region = ap-southeast-1
output = json
credential_process = /bin/x keychain credential a-ro

[profile b-ro]
region = eu-west-1

[profile c-ro]
region = us-west-2`
	if got := strings.Join(f.Lines, "\n"); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if !f.Unset("a-ro", "credential_process") || f.Unset("a-ro", "credential_process") {
		t.Fatal("unset should remove once")
	}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(f.Path)
	if st.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
}

func TestRemoveSection(t *testing.T) {
	f := load(t, "[a]\nk = 1\n\n[b]\nk = 2\n\n[c]\nk = 3\n")
	if !f.RemoveSection("b") {
		t.Fatal("b not found")
	}
	if got := strings.Join(f.Lines, "\n"); got != "[a]\nk = 1\n\n[c]\nk = 3" {
		t.Fatalf("got:\n%s", got)
	}
	f.RemoveSection("c")
	f.RemoveSection("a")
	if len(f.Lines) != 0 {
		t.Fatalf("left %q", f.Lines)
	}
	if f.RemoveSection("zzz") {
		t.Fatal("missing section reported as removed")
	}
}

func TestMissingFileIsEmpty(t *testing.T) {
	f, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil || len(f.Lines) != 0 {
		t.Fatalf("%v %v", f, err)
	}
	f.Set("x", CredentialsHeader("x"), "aws_access_key_id", "AKIAX")
	if got := strings.Join(f.Lines, "\n"); got != "[x]\naws_access_key_id = AKIAX" {
		t.Fatalf("got %q", got)
	}
}

func TestSaveKeepsCredentialsLinkAndUpdatesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shared-credentials")
	link := filepath.Join(dir, "credentials")
	if err := os.WriteFile(target, []byte("[prod]\naws_secret_access_key = dummy\n[other]\nregion = us-east-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Fatal(err)
	}
	f, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	if !f.RemoveSection("prod") {
		t.Fatal("prod section missing")
	}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != filepath.Base(target) {
		t.Fatalf("credentials link = %q, %v", got, err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "[other]\nregion = us-east-1\n" {
		t.Fatalf("target contents = %q, %v", got, err)
	}
}

func TestSaveUsesFreshTemporaryFile(t *testing.T) {
	f := load(t, sample)
	stale := f.Path + ".tmp"
	if err := os.WriteFile(stale, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stale, 0644); err != nil {
		t.Fatal(err)
	}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(f.Path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved permissions are not 0600: %v, %v", info, err)
	}
	if got, err := os.ReadFile(stale); err != nil || string(got) != "stale" {
		t.Fatalf("preexisting temporary file changed: %q, %v", got, err)
	}
	if matches, err := filepath.Glob(filepath.Join(filepath.Dir(f.Path), ".keyvault-*")); err != nil || len(matches) != 0 {
		t.Fatalf("leftover temporary files: %v, %v", matches, err)
	}
}

func TestAWSFileLocksSerializeUpdatesThroughAliases(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	alias := filepath.Join(dir, "config-alias")
	creds := filepath.Join(dir, "credentials")
	if err := os.WriteFile(config, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(config, alias); err != nil {
		t.Fatal(err)
	}
	checkLocked := func(path string) {
		t.Helper()
		f, err := os.Open(path + ".keyvault.lock")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("expected %s to be locked, got %v", path, err)
		}
	}
	update := func(path, profile string) error {
		f, err := Load(path)
		if err != nil {
			return err
		}
		f.Set(profile, ConfigHeader(profile), "region", "us-east-1")
		return f.Save()
	}
	second := make(chan error, 1)
	ctx := context.Background()
	if err := WithLock(ctx, alias, creds, func(configPath, credsPath string) error {
		checkLocked(configPath)
		checkLocked(credsPath)
		go func() {
			second <- WithLock(ctx, config, creds, func(path, _ string) error { return update(path, "second") })
		}()
		return update(configPath, "first")
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	f, err := Load(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.Profiles(), ","); got != "first,second" {
		t.Fatalf("profiles after concurrent writes = %s", got)
	}
}

func TestAWSFileLocksUseSameOrderForDifferentPathCasing(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	credentials := filepath.Join(dir, "credentials")
	alias := filepath.Join(dir, "CREDENTIALS")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := WithLock(ctx, config, credentials, func(_, _ string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(alias + ".keyvault.lock"); errors.Is(err, os.ErrNotExist) {
		// Model two spellings of the same lock on a case-sensitive volume.
		if err := os.Link(credentials+".keyvault.lock", alias+".keyvault.lock"); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	finished := make(chan error, 2)
	for _, path := range []string{credentials, alias} {
		go func() {
			<-start
			for range 40 {
				if err := WithLock(ctx, config, path, func(_, _ string) error { return nil }); err != nil {
					finished <- err
					return
				}
			}
			finished <- nil
		}()
	}
	close(start)
	for range 2 {
		select {
		case err := <-finished:
			if err != nil {
				t.Fatalf("writers using different casing did not complete: %v", err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := WithLock(ctx, credentials, alias, func(_, _ string) error {
		t.Error("entered with two paths to the same lock")
		return nil
	}); err == nil || !strings.Contains(err.Error(), "same lock file") {
		t.Fatalf("expected an alias collision error, got %v", err)
	}
}
