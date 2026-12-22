package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/spf13/cobra"
	"github.com/will-sa/keyvault/internal/awsini"
	"github.com/will-sa/keyvault/internal/keychain"
)

var awsDoctorCmd = &cobra.Command{
	Use:   "doctor <profile>",
	Short: "Check the Linux keyring and AWS credential_process without printing credentials",
	Long: `Check whether Secret Service has an unlocked entry for the profile and whether
the AWS config points credential_process to this keyvault installation.
The checks use local metadata and report status without running the credential
command, unlocking the keyring, or contacting AWS.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		profile := args[0]
		if keychain.CheckName(awsName(profile)) != nil {
			return errors.New("invalid AWS profile name")
		}

		checks := []struct {
			label, success string
			err            error
		}{
			{"secret-tool", "helper is executable", keychain.CheckSecretTool()},
			{"keyring", "profile entry exists and is unlocked", keychain.CheckEntry(cmd.Context(), awsName(profile))},
			{"credential_process", "profile selects this keyvault installation", checkDoctorProcess(cmd.Context(), profile)},
		}
		failed := false
		for _, check := range checks {
			if check.err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "FAIL %-19s %s\n", check.label, check.err)
				failed = true
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "OK   %-19s %s\n", check.label, check.success)
			}
		}
		if failed {
			return errors.New("AWS profile diagnostics failed")
		}
		return nil
	},
}

// Match the arguments keyvault writes and the double-quoted form AWS CLI
// documents. Inspect the executable on disk, never execute config contents.
var doctorProcessPattern = regexp.MustCompile(`^("[^"\r\n]+"|[^[:space:]"']+)[ \t]+aws[ \t]+credential[ \t]+("[^"\r\n]+"|[^[:space:]"']+)$`)

func checkDoctorProcess(ctx context.Context, profile string) error {
	configPath, credsPath, err := awsini.Paths()
	if err != nil {
		return errors.New("cannot determine the AWS config and credentials file paths")
	}
	shared, err := awsconfig.LoadSharedConfigProfile(ctx, profile, func(o *awsconfig.LoadSharedConfigOptions) {
		o.ConfigFiles = []string{configPath}
		o.CredentialsFiles = []string{credsPath}
	})
	if err != nil {
		var missing awsconfig.SharedConfigProfileNotExistError
		if errors.As(err, &missing) && missing.Profile == profile {
			return errors.New("profile is missing from the AWS config and credentials files")
		}
		return errors.New("cannot load the AWS profile; check the config and credentials files for invalid settings")
	}

	// The SDK can treat a command enclosed in argument quotes as an
	// INI string and strip the outer quotes. Use the raw AWS CLI setting.
	configFile, err := awsini.Load(configPath)
	if err != nil {
		return errors.New("cannot read the AWS config file")
	}
	process, _ := configFile.Get(profile, "credential_process")
	if process == "" {
		return errors.New("credential_process is missing from the AWS profile")
	}
	fields := doctorProcessPattern.FindStringSubmatch(process)
	if fields == nil {
		return errors.New("expected a keyvault aws credential command for this profile")
	}
	if strings.Trim(fields[2], `"`) != profile {
		return errors.New("credential_process requests a different profile")
	}
	path := strings.Trim(fields[1], `"`)
	if strings.ContainsAny(path, "$`~\\;&|()<>") || (!filepath.IsAbs(path) && strings.ContainsRune(path, '/')) {
		return errors.New("use an absolute executable path or a command on PATH in credential_process")
	}
	path, err = exec.LookPath(path)
	if err != nil {
		return errors.New("configured credential_process executable is missing or cannot be executed")
	}
	configured, err := os.Stat(path)
	if err != nil {
		return errors.New("cannot inspect the configured credential_process executable")
	}
	current, err := os.Stat("/proc/self/exe")
	if err != nil {
		return errors.New("cannot identify the running keyvault executable")
	}
	if !os.SameFile(current, configured) {
		return errors.New("credential_process points to a different executable; run doctor with the configured keyvault installation")
	}

	if shared.Credentials.HasKeys() {
		return errors.New("static AWS credentials are also configured and may take precedence")
	}
	credentialsFile, err := awsini.Load(credsPath)
	if err != nil {
		return errors.New("cannot read the AWS credentials file")
	}
	if override, _ := credentialsFile.Get(profile, "credential_process"); override != "" {
		return errors.New("credential_process is also defined in the AWS credentials file; use the AWS config file for this setting")
	}
	if shared.Source != nil || shared.RoleARN != "" || shared.CredentialSource != "" ||
		shared.WebIdentityTokenFile != "" || shared.SSOSessionName != "" || shared.SSOStartURL != "" ||
		shared.SSORegion != "" || shared.SSOAccountID != "" || shared.SSORoleName != "" ||
		shared.LoginSession != "" {
		return errors.New("the profile also configures SSO, login, or a role; check which credential source it should use")
	}
	return nil
}

func init() {
	awsCmd.AddCommand(awsDoctorCmd)
}
