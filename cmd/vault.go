package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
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

// ensureApproved makes sure this build of keyvault may read the keychain.
// A new build has a new code hash; at a terminal keyvault asks for the
// keychain password once and approves itself, otherwise macOS shows its own
// dialog when the secret is read ("Always Allow" approves the same way).
func ensureApproved() {
	ok, err := keychain.Approved()
	if err != nil || ok {
		return
	}
	if !interactive() {
		fmt.Fprintln(os.Stderr, "keyvault: this build is not approved for the keychain yet; macOS will ask (choose Always Allow), or run: keyvault approve")
		return
	}
	fmt.Fprintln(os.Stderr, "keyvault was updated and needs approving once to read the keychain.")
	if err := approve(); err != nil {
		fmt.Fprintln(os.Stderr, "keyvault: approval failed:", err)
	}
}

func approve() error { return approveWith(false) }

// approveWith approves this build; fromStdin reads the keychain password from
// stdin (for scripts) instead of the terminal.
func approveWith(fromStdin bool) error {
	var pw string
	var err error
	if fromStdin {
		var b []byte
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
		pw = strings.TrimRight(string(b), "\r\n")
	} else {
		pw, err = readHidden("keyvault keychain password: ")
	}
	if err != nil {
		return err
	}
	n, err := keychain.ApproveSelf(pw)
	if err != nil {
		return err
	}
	fp, _ := keychain.SelfFingerprint()
	fmt.Fprintf(os.Stderr, "Approved this build (%s) for %d item(s).\n", fp, n)
	return nil
}

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Create the keyvault keychain and make it lock when idle",
	Long: `Create ~/Library/Keychains/keyvault.keychain-db and make it lock after --lock-after
seconds idle (default 900) and when the Mac sleeps. You choose its password.

Use a password different from your Mac login password: when they match, macOS
unlocks the keychain silently whenever the login keychain is unlocked, and the
auto-lock protects nothing. If the keychain exists, only the lock settings change.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		lockAfter, _ := cmd.Flags().GetInt("lock-after")
		path := keychain.KeychainPath()
		run := func(args ...string) error {
			c := exec.Command("/usr/bin/security", args...)
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			return c.Run()
		}
		if _, err := os.Stat(path); err != nil {
			fmt.Printf("Creating %s.\nChoose its password (different from your Mac login password):\n", path)
			if err := run("create-keychain", path); err != nil {
				return fmt.Errorf("creating the keychain: %w", err)
			}
		} else {
			fmt.Printf("%s already exists.\n", path)
		}
		if err := run("set-keychain-settings", "-l", "-u", "-t", strconv.Itoa(lockAfter), path); err != nil {
			return fmt.Errorf("setting auto-lock: %w", err)
		}
		fmt.Printf("Locks after %d seconds idle and when the Mac sleeps.\nNext: keyvault touchid enable, then keyvault aws import --all\n", lockAfter)
		return nil
	},
}

type status struct {
	Keychain    string `json:"keychain"`
	Exists      bool   `json:"exists"`
	Locked      bool   `json:"locked"`
	TouchID     bool   `json:"touchid"`
	Approved    bool   `json:"approved"`
	Fingerprint string `json:"fingerprint"`
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether the keychain is locked, Touch ID is on and this build is approved (never prompts)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		st := status{Keychain: keychain.KeychainPath()}
		locked, err := keychain.Locked()
		switch {
		case errors.Is(err, keychain.ErrNoKeychain):
		case err != nil:
			return err
		default:
			st.Exists, st.Locked = true, locked
			st.Approved, _ = keychain.Approved()
		}
		st.TouchID, _ = keychain.TouchIDEnabled()
		st.Fingerprint, _ = keychain.SelfFingerprint()
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		if !st.Exists {
			fmt.Printf("%s: not created yet (keyvault setup)\n", st.Keychain)
			return nil
		}
		state := "unlocked"
		if st.Locked {
			state = "locked"
		}
		fmt.Printf("Keychain: %s (%s)\n", st.Keychain, state)
		fmt.Printf("Touch ID unlock: %v\n", onOff(st.TouchID, "on", "off (keyvault touchid enable)"))
		fmt.Printf("This build: %s, %s\n", st.Fingerprint, onOff(st.Approved, "approved", "not approved yet (keyvault approve)"))
		return nil
	},
}

func onOff(b bool, on, off string) string {
	if b {
		return on
	}
	return off
}

var approveCmd = &cobra.Command{
	Use:   "approve",
	Short: "Let this build read the keychain without prompts (asks the keychain password once)",
	Long: `macOS remembers which builds of keyvault may read its keychain items by their
code hash, which changes when keyvault is rebuilt or updated (for example by
brew upgrade). Approve the current build with the keychain password once
instead of answering a dialog. keyvault also does this by itself when run in a
terminal.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		fromStdin, _ := cmd.Flags().GetBool("password-stdin")
		return approveWith(fromStdin)
	},
}

var touchIDCmd = &cobra.Command{
	Use:   "touchid enable|disable",
	Short: "Unlock the keychain with Touch ID (or Apple Watch) instead of its password",
	Long: `When enabled and the keyvault keychain is locked, reading a secret first asks for
Touch ID, then keyvault unlocks the keychain itself. The keychain still locks
when idle and on sleep. Cancelling falls back to the password dialog.

The keychain password is kept in your login keychain in an item that trusts only
keyvault, and keyvault reads it only after Touch ID succeeds.`,
	Args:      cobra.ExactArgs(1),
	ValidArgs: []string{"enable", "disable"},
	RunE: func(cmd *cobra.Command, args []string) error {
		switch args[0] {
		case "enable":
			pw, err := readHidden("keyvault keychain password: ")
			if err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "Confirm with Touch ID...")
			if err := keychain.EnableTouchID(pw); err != nil {
				return err
			}
			fmt.Println("Touch ID unlock is on.")
		case "disable":
			if err := keychain.DisableTouchID(); err != nil {
				return err
			}
			fmt.Println("Touch ID unlock is off.")
		default:
			return fmt.Errorf("use enable or disable")
		}
		return nil
	},
}

var getCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Print a secret",
	Example: `  keyvault get myapp/db-password
  PGPASSWORD="$(keyvault get myapp/db-password)" psql ...`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ensureApproved()
		v, err := keychain.Get(args[0])
		if err != nil {
			return err
		}
		fmt.Println(v)
		return nil
	},
}

var setCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Store a secret (typed without echo, or read from stdin)",
	Long: `Store or replace a secret. At a terminal you type it without echo; otherwise it
is read from stdin (a trailing newline is removed). Names look like
app/name, for example myapp/db-password. Names starting with aws/ are used by
the aws commands.`,
	Example: `  keyvault set myapp/db-password
  printf '%s' "$TOKEN" | keyvault set ci/token`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		var v string
		var err error
		if interactive() {
			v, err = readHidden("Secret: ")
		} else {
			var b []byte
			b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			v = strings.TrimRight(string(b), "\r\n")
		}
		if err != nil {
			return err
		}
		ensureApproved()
		if err := writeSecret(cmd.Context(), args[0], func() error { return keychain.Set(args[0], v) }); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Stored %s.\n", args[0])
		return nil
	},
}

var deleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ensureApproved()
		if err := writeSecret(cmd.Context(), args[0], func() error { return keychain.Delete(args[0]) }); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Deleted %s.\n", args[0])
		return nil
	},
}

func writeSecret(ctx context.Context, name string, write func() error) error {
	if strings.HasPrefix(name, "aws/") {
		return keychain.WithEntryLock(ctx, name, write)
	}
	return write()
}

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List secret names (never the values)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ensureApproved()
		names, err := keychain.Names()
		if err != nil {
			return err
		}
		for _, n := range names {
			fmt.Println(n)
		}
		return nil
	},
}

func init() {
	setupCmd.Flags().Int("lock-after", 900, "seconds idle before the keychain locks")
	statusCmd.Flags().Bool("json", false, "print JSON")
	approveCmd.Flags().Bool("password-stdin", false, "read the keychain password from stdin (for scripts)")
	rootCmd.AddCommand(setupCmd, statusCmd, approveCmd, touchIDCmd, getCmd, setCmd, deleteCmd, listCmd)
}
