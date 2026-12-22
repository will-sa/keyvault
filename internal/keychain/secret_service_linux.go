package keychain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/will-sa/keyvault/internal/filelock"
)

const (
	systemSecretTool  = "/usr/bin/secret-tool"
	secretAppAttr     = "application"
	secretApplication = "keyvault"
	secretNameAttr    = "name"
)

var errSecretToolUnavailable = errors.New("secret-tool is unavailable; reinstall the Homebrew package or install Ubuntu's libsecret-tools")

func secretToolPath() (string, error) {
	exe, err := os.Executable()
	if err == nil && filepath.Base(filepath.Dir(exe)) == "bin" {
		// The Homebrew formula links the helper from libsecret into this keg.
		// Resolve it beside the binary instead of taking a helper from PATH.
		companion := filepath.Join(filepath.Dir(exe), "..", "libexec", "keyvault-secret-tool")
		if path, err := exec.LookPath(companion); err == nil {
			return path, nil
		}
	}
	if path, err := exec.LookPath(systemSecretTool); err == nil {
		return path, nil
	}
	return "", errSecretToolUnavailable
}

// WithEntryLock serializes changes while allowing credential_process to read
// the staged value during verification.
func WithEntryLock(ctx context.Context, name string, fn func() error) error {
	if err := CheckName(name); err != nil {
		return err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	filename := fmt.Sprintf("%x.lock", sha256.Sum256([]byte(name)))
	path := filepath.Join(cache, "keyvault", "secret-service-locks", filename)
	return filelock.With(ctx, []string{path}, fn)
}

// Get retrieves the named secret from Secret Service.
func Get(name string) (string, error) {
	value, err := runSecretTool("lookup", name, "")
	if err != nil {
		return "", err
	}
	if len(value) != 0 {
		return string(value), nil
	}
	if err := checkAbsent(name); err != nil {
		return "", err
	}
	return "", ErrNotFound
}

// Set stores the secret in the user's default collection.
func Set(name, value string) error {
	// secret-tool's piped input buffer is limited and can truncate a value.
	if len(value) == 0 || len(value) >= 8192 || strings.ContainsRune(value, '\x00') {
		return errors.New("secret-tool needs a nonempty text secret shorter than 8192 bytes")
	}
	_, err := runSecretTool("store", name, value)
	return err
}

// Delete removes the secret, including checking for locked items that clear
// skips. A previously absent item is already in the desired state.
func Delete(name string) error {
	if _, err := runSecretTool("clear", name, ""); err != nil {
		return err
	}
	return checkAbsent(name)
}

func checkAbsent(name string) error {
	// lookup can return no payload when an unlock prompt is cancelled.
	// Search also finds locked entries and lets callers distinguish that
	// case from a genuinely missing item before replacing it.
	found, err := runSecretTool("search", name, "")
	if err != nil {
		return err
	}
	if len(found) != 0 {
		return errors.New("the Secret Service item still exists; unlock your desktop keyring and try again")
	}
	return nil
}

func runSecretTool(action, name, value string) ([]byte, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	helper, err := secretToolPath()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	args := []string{action}
	if action == "store" {
		args = append(args, "--label=keyvault "+name)
	}
	if action == "search" {
		args = append(args, "--all")
	}
	args = append(args, secretAppAttr, secretApplication, secretNameAttr, name)
	cmd := exec.CommandContext(ctx, helper, args...)
	if action == "store" {
		cmd.Stdin = strings.NewReader(value)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil {
		if action == "search" {
			// libsecret versions can print search results on either stream.
			out = append(out, stderr.Bytes()...)
		}
		return out, nil
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("Secret Service %s: %w (check your desktop session and unlocked keyring)", action, ctx.Err())
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, errSecretToolUnavailable
	}
	var exit *exec.ExitError
	if (action == "lookup" || action == "clear") && errors.As(err, &exit) &&
		exit.ExitCode() == 1 && len(out) == 0 && stderr.Len() == 0 {
		return nil, nil
	}
	// Search can emit secret values. Never forward the tool's output as
	// diagnostics, including on a failed command.
	return nil, fmt.Errorf("Secret Service %s failed: %w (check your desktop session and unlocked keyring)", action, err)
}
