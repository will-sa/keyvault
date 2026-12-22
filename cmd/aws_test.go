package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/will-sa/keyvault/internal/awsini"
	"github.com/will-sa/keyvault/internal/keychain"
)

func writeTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedProfileConfigRequiresExpectedProcessAndKey(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	creds := filepath.Join(dir, "credentials")
	script := filepath.Join(dir, "credential-process")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", creds)
	const staticKeys = "aws_access_key_id = dummy-id\naws_secret_access_key = dummy-secret\n"
	writeTestFile(t, creds, "[prod]\n"+staticKeys)
	writeTestFile(t, script, `printf '%s\n' '{"Version":1,"AccessKeyId":"dummy-id","SecretAccessKey":"dummy-secret"}'`)
	process := "/bin/sh " + script
	for _, tc := range []struct {
		name    string
		process string
		static  string
		secret  string
		wantErr string
	}{
		{name: "ignores plaintext file", process: process, secret: "dummy-secret"},
		{name: "static config takes precedence", process: process, static: staticKeys, secret: "dummy-secret", wantErr: "another credential source"},
		{name: "another command", process: "/usr/bin/false", secret: "dummy-secret", wantErr: "expected keyvault credential_process"},
		{name: "different key with same ID", process: process, secret: "different-secret", wantErr: "did not return the imported key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeTestFile(t, cfg, "[profile prod]\nregion = us-east-1\ncredential_process = "+tc.process+"\n"+tc.static)
			_, err := verifiedProfileConfig(context.Background(), cfg, "prod", process, awsKey{"dummy-id", tc.secret})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func useTestVault(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("requires a temporary macOS keychain")
	}
	dir := t.TempDir()
	vault := filepath.Join(dir, "vault.keychain-db")
	const password = "temporary-test-password"
	if out, err := exec.Command("/usr/bin/security", "create-keychain", "-p", password, vault).CombinedOutput(); err != nil {
		t.Skipf("cannot create a temporary keychain: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/usr/bin/security", "delete-keychain", vault).Run() })
	if out, err := exec.Command("/usr/bin/security", "unlock-keychain", "-p", password, vault).CombinedOutput(); err != nil {
		t.Fatalf("unlocking temporary keychain: %v %s", err, out)
	}
	t.Setenv("KEYVAULT_KEYCHAIN", vault)
	t.Setenv("KEYVAULT_LOCK_DIR", dir)
}

func TestMigrateProfileRollsBackAfterFailure(t *testing.T) {
	useTestVault(t)
	verificationErr := errors.New("verification rejected the new key")
	for _, tc := range []struct {
		name          string
		existingValue string
		config        string
		failSaving    bool
	}{
		{name: "restore old entry and original config", existingValue: `{"AccessKeyId":"old-id","SecretAccessKey":"old-secret"}`, config: "# existing config\n[profile prod]\ncredential_process = /some/keyvault aws credential prod"},
		{name: "remove new entry and newly created config"},
		{name: "restore after plaintext removal fails", existingValue: "original raw entry", config: "[profile prod]\nregion = us-east-2\n", failSaving: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const profile = "prod"
			name := awsName(profile)
			if err := keychain.Delete(name); err != nil {
				t.Fatal(err)
			}
			if tc.existingValue != "" {
				if err := keychain.Set(name, tc.existingValue); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			config := filepath.Join(dir, "config")
			credentials := filepath.Join(dir, "credentials")
			const plaintext = "[prod]\naws_access_key_id = dummy-id\naws_secret_access_key = dummy-secret\n"
			writeTestFile(t, credentials, plaintext)
			if tc.config != "" {
				writeTestFile(t, config, tc.config)
			}
			incoming := awsKey{"dummy-id", "dummy-secret"}
			checked := false
			ctx := context.Background()
			err := awsini.WithLock(ctx, config, credentials, func(configPath, credentialsPath string) error {
				cfg, err := awsini.Load(configPath)
				if err != nil {
					return err
				}
				creds, err := awsini.Load(credentialsPath)
				if err != nil {
					return err
				}
				return migrateProfile(ctx, cfg, creds, profile, "us-east-1", incoming, func(process string) error {
					checked = true
					if current, err := getAWSKey(profile); err != nil || current != incoming {
						t.Error("the incoming key was not staged in the vault", err)
					}
					if contents, err := os.ReadFile(configPath); err != nil || !strings.Contains(string(contents), "credential_process = "+process) {
						t.Error("the new credential process was not staged", err)
					}
					if tc.failSaving {
						creds.Path = dir // Renaming a file over a directory must fail.
						return nil
					}
					return verificationErr
				})
			})
			if !checked || err == nil || (!tc.failSaving && !errors.Is(err, verificationErr)) {
				t.Fatalf("migration error = %v, verification ran = %t", err, checked)
			}
			if got, err := keychain.Get(name); tc.existingValue == "" {
				if !errors.Is(err, keychain.ErrNotFound) {
					t.Fatal("new keychain entry still exists", err)
				}
			} else if err != nil || got != tc.existingValue {
				t.Fatal("original keychain entry was not restored", err)
			}
			if got, err := os.ReadFile(config); tc.config == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("new config file still exists", err)
				}
			} else if err != nil || string(got) != tc.config {
				t.Fatal("original config was not restored byte for byte", err)
			}
			if got, err := os.ReadFile(credentials); err != nil || string(got) != plaintext {
				t.Fatal("plaintext credentials changed on failure", err)
			}
		})
	}
}

const migrationProfile = "prod"
const migrationConfig = "[profile prod]\nregion = us-east-1\n"
const migrationPlaintext = "[prod]\naws_access_key_id = dummy-id\naws_secret_access_key = dummy-secret\n"

func migrationFiles(t *testing.T) (config, credentials string) {
	t.Helper()
	dir := t.TempDir()
	config = filepath.Join(dir, "config")
	credentials = filepath.Join(dir, "credentials")
	writeTestFile(t, config, migrationConfig)
	writeTestFile(t, credentials, migrationPlaintext)
	return config, credentials
}

func runTestMigration(ctx context.Context, config, credentials string, key awsKey, check func(string) error) error {
	return awsini.WithLock(ctx, config, credentials, func(config, credentials string) error {
		cfg, err := awsini.Load(config)
		if err != nil {
			return err
		}
		creds, err := awsini.Load(credentials)
		if err != nil {
			return err
		}
		return migrateProfile(ctx, cfg, creds, migrationProfile, "us-east-1", key, check)
	})
}

func TestMigrateProfileSerializesSameEntryAcrossAWSFiles(t *testing.T) {
	useTestVault(t)
	firstConfig, firstCredentials := migrationFiles(t)
	secondConfig, secondCredentials := migrationFiles(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	staged := make(chan struct{})
	release := make(chan struct{})
	failed := errors.New("reject first write")
	first := make(chan error, 1)
	go func() {
		first <- runTestMigration(ctx, firstConfig, firstCredentials, awsKey{"first-id", "first-secret"}, func(string) error {
			close(staged)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return failed
		})
	}()
	select {
	case <-staged:
	case err := <-first:
		t.Fatalf("first writer failed before staging: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	secondKey := awsKey{"second-id", "second-secret"}
	waiting, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	err := runTestMigration(waiting, secondConfig, secondCredentials, secondKey, nil)
	stop()
	close(release)
	if firstErr := <-first; !errors.Is(firstErr, failed) {
		t.Fatalf("first writer returned %v", firstErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), ".locks") {
		t.Fatalf("second writer did not wait for the same entry lock: %v", err)
	}
	if err := runTestMigration(ctx, secondConfig, secondCredentials, secondKey, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := getAWSKey(migrationProfile); err != nil || got != secondKey {
		t.Fatal("second writer's key was not stored after rollback", err)
	}
}

func TestMigrateProfilePreservesExternalFileChanges(t *testing.T) {
	useTestVault(t)
	const otherConfig = "\n[profile other]\nregion = us-west-2\n"
	const otherCredentials = "\n[other]\naws_access_key_id = other-id\naws_secret_access_key = other-secret\n"
	const changedPlaintext = "[prod]\naws_access_key_id = rotated-id\naws_secret_access_key = rotated-secret\n"
	verificationErr := errors.New("verification failed")
	old := awsKey{"old-id", "old-secret"}
	incoming := awsKey{"dummy-id", "dummy-secret"}
	for _, tc := range []struct {
		name        string
		verifyErr   error
		plaintext   string
		wantPlain   string
		wantFailure bool
	}{
		{name: "commit keeps other profiles", plaintext: migrationPlaintext, wantPlain: strings.TrimPrefix(otherCredentials, "\n")},
		{name: "rollback keeps other profiles", verifyErr: verificationErr, plaintext: migrationPlaintext, wantPlain: migrationPlaintext + otherCredentials, wantFailure: true},
		{name: "same profile change aborts", plaintext: changedPlaintext, wantPlain: changedPlaintext + otherCredentials, wantFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, credentials := migrationFiles(t)
			if err := putAWSKey(migrationProfile, old); err != nil {
				t.Fatal(err)
			}
			err := runTestMigration(t.Context(), config, credentials, incoming, func(string) error {
				staged, err := os.ReadFile(config)
				if err != nil {
					return err
				}
				writeTestFile(t, config, string(staged)+otherConfig)
				writeTestFile(t, credentials, tc.plaintext+otherCredentials)
				return tc.verifyErr
			})
			if (err != nil) != tc.wantFailure {
				t.Fatalf("migration returned %v", err)
			}
			if tc.verifyErr != nil && !errors.Is(err, tc.verifyErr) {
				t.Fatalf("lost original error: %v", err)
			}
			if tc.name == "same profile change aborts" && !strings.Contains(err.Error(), "changed since it was read") {
				t.Fatalf("did not report the conflict: %v", err)
			}
			if got, err := os.ReadFile(credentials); err != nil || strings.TrimSpace(string(got)) != strings.TrimSpace(tc.wantPlain) {
				t.Fatal("credentials did not preserve the external write", err)
			}
			gotConfig, err := os.ReadFile(config)
			if err != nil || !strings.Contains(string(gotConfig), otherConfig) {
				t.Fatal("config did not preserve the other profile", err)
			}
			want := incoming
			if tc.wantFailure {
				want = old
				if string(gotConfig) != migrationConfig+otherConfig {
					t.Fatal("rollback did not restore the original profile")
				}
			}
			if got, err := getAWSKey(migrationProfile); err != nil || got != want {
				t.Fatal("unexpected key after migration", err)
			}
		})
	}
}

func TestInterruptRollsBackMigration(t *testing.T) {
	useTestVault(t)
	config, credentials := migrationFiles(t)
	old := awsKey{"old-id", "old-secret"}
	if err := putAWSKey(migrationProfile, old); err != nil {
		t.Fatal(err)
	}
	// Return the expected dummy key without requiring a separately signed
	// executable to read the test binary's keychain entry.
	bin := t.TempDir()
	provider := filepath.Join(bin, "keyvault")
	writeTestFile(t, provider, "#!/bin/sh\n"+`printf '%s\n' '{"Version":1,"AccessKeyId":"dummy-id","SecretAccessKey":"dummy-secret"}'`+"\n")
	if err := os.Chmod(provider, 0700); err != nil {
		t.Fatal(err)
	}
	verifying := make(chan struct{}, 1)
	stopServer := make(chan struct{})
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/xml")
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>test-identity</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			return
		}
		select {
		case verifying <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-stopServer:
		}
	}))
	defer func() {
		close(stopServer)
		server.Close()
	}()
	t.Setenv("AWS_CONFIG_FILE", config)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credentials)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KEYVAULT_TEST_INTERRUPT", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestInterruptMigrationChild$")
	var stderr, stdout bytes.Buffer
	child.Stderr = &stderr
	child.Stdout = &stdout
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case <-verifying:
	case err := <-done:
		t.Fatalf("import did not reach STS verification: %v\n%s%s", err, &stdout, &stderr)
	case <-ctx.Done():
		<-done
		t.Fatalf("waiting for STS verification: %v\n%s%s", ctx.Err(), &stdout, &stderr)
	}
	if err := child.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := <-done; !errors.As(err, &exit) || exit.ExitCode() != 130 || !strings.Contains(stderr.String(), "context canceled") {
		t.Fatalf("child returned %v\n%s%s", err, &stdout, &stderr)
	}
	if got, err := getAWSKey(migrationProfile); err != nil || got != old {
		t.Fatal("interrupt did not restore the old key", err)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != migrationConfig {
		t.Fatal("interrupt did not restore the original config", err)
	}
	if got, err := os.ReadFile(credentials); err != nil || string(got) != migrationPlaintext {
		t.Fatal("interrupt changed the plaintext credentials", err)
	}
}

func TestInterruptMigrationChild(t *testing.T) {
	if os.Getenv("KEYVAULT_TEST_INTERRUPT") != "1" {
		return
	}
	rootCmd.SetArgs([]string{"aws", "import", migrationProfile})
	Execute("test")
	t.Fatal("the interrupted command unexpectedly returned")
}
