// Package cmd implements the keyvault command line.
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "keyvault",
	Short: "Keep AWS keys and other secrets in an auto-locking macOS keychain",
	Long: `keyvault keeps AWS access keys and other secrets in a dedicated macOS keychain
instead of plaintext files such as ~/.aws/credentials.

  - The keychain locks itself when idle and when the Mac sleeps.
  - Its items trust only keyvault: other programs must ask before reading them.
  - Touch ID (or Apple Watch) can unlock it instead of typing its password.
  - AWS CLI and SDKs read keys through credential_process; profile names stay the same.

Start with:
  keyvault setup                 create the keychain
  keyvault touchid enable        unlock with Touch ID
  keyvault aws import --all      move ~/.aws/credentials into the keychain`,
	SilenceErrors: true,
	SilenceUsage:  true,
}

// Execute runs the command line.
func Execute(version string) {
	rootCmd.Version = version
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "keyvault: "+err.Error())
		os.Exit(exitCode(err))
	}
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
}
