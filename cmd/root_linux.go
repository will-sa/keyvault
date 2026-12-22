package cmd

// Secret Service handles authorization in the user's session.
func ensureApproved() {}

func init() {
	rootCmd.Short = "Keep AWS access keys in the Linux desktop keyring"
	rootCmd.Long = `keyvault stores AWS access keys in the current user's Secret Service keyring.
AWS CLI and SDKs read the keys through credential_process.

From a terminal in your Ubuntu desktop session:
  keyvault aws set <profile>     store a key and configure the AWS profile
  keyvault aws import <profile>  move an existing plaintext profile
  keyvault aws doctor <profile>  check the keyring and credential_process
  aws sts get-caller-identity --profile <profile>`
}
