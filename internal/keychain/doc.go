// Package keychain stores secrets in the platform's keyring.
package keychain

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	// ErrNotFound means no secret has that name.
	ErrNotFound = errors.New("no such secret")
	// ErrNoKeychain means the macOS keyvault keychain has not been created.
	ErrNoKeychain = errors.New("the keyvault keychain does not exist yet; run: keyvault setup")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// CheckName validates a secret name such as "aws/prod" or "myapp/db-password".
func CheckName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q (letters, digits, . _ @ + -, parts separated by /)", name)
	}
	return nil
}
