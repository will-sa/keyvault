package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/will-sa/keyvault/internal/keychain"
	"golang.org/x/term"
)

// Exit codes other programs can rely on.
const (
	exitNotFound   = 2
	exitNoKeychain = 3
)

func exitCode(err error) int {
	switch {
	case errors.Is(err, context.Canceled):
		return 130
	case errors.Is(err, keychain.ErrNotFound):
		return exitNotFound
	case errors.Is(err, keychain.ErrNoKeychain):
		return exitNoKeychain
	}
	return 1
}

func interactive() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func readHidden(prompt string) (string, error) {
	if !interactive() {
		return "", errors.New("run this in a terminal (it reads a password without echo)")
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return strings.TrimRight(string(b), "\r\n"), err
}
