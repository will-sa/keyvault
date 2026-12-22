package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/spf13/cobra"
	"github.com/will-sa/keyvault/internal/awsini"
	"github.com/will-sa/keyvault/internal/keychain"
)

// awsKey is how an AWS access key is stored, under the name aws/<profile>.
type awsKey struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
}

func awsName(profile string) string { return "aws/" + profile }

func masked(id string) string {
	if len(id) <= 4 {
		return "..."
	}
	return "..." + id[len(id)-4:]
}

func getAWSKey(profile string) (awsKey, error) {
	v, err := keychain.Get(awsName(profile))
	if err != nil {
		return awsKey{}, err
	}
	var k awsKey
	if err := json.Unmarshal([]byte(v), &k); err != nil || k.AccessKeyID == "" || k.SecretAccessKey == "" {
		return awsKey{}, fmt.Errorf("%s is not an AWS key", awsName(profile))
	}
	return k, nil
}

func putAWSKey(profile string, k awsKey) error {
	if k.AccessKeyID == "" || k.SecretAccessKey == "" {
		return errors.New("incomplete key: need AccessKeyId and SecretAccessKey")
	}
	data, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return keychain.Set(awsName(profile), string(data))
}

// credentialProcess is the credential_process line for a profile.
func credentialProcess(profile string) (string, error) {
	exe := ""
	if p, err := exec.LookPath("keyvault"); err == nil {
		exe, _ = filepath.Abs(p) // keep a stable link such as ~/.local/bin/keyvault
	}
	if exe == "" {
		p, err := os.Executable()
		if err != nil {
			return "", err
		}
		exe = p
	}
	if strings.ContainsAny(exe, " \t\"'") {
		return "", fmt.Errorf("keyvault's path %q contains spaces; install it somewhere without", exe)
	}
	return exe + " aws credential " + profile, nil
}

func isKeyvaultProcess(line string) bool { return strings.Contains(line, "aws credential ") }

// verifiedProfileConfig checks what the profile will use after plaintext is removed.
func verifiedProfileConfig(ctx context.Context, cfgPath, profile, process string, k awsKey) (aws.Config, error) {
	shared, err := awsconfig.LoadSharedConfigProfile(ctx, profile, func(o *awsconfig.LoadSharedConfigOptions) {
		o.ConfigFiles = []string{cfgPath}
		o.CredentialsFiles = []string{}
	})
	if err != nil {
		return aws.Config{}, err
	}
	if shared.CredentialProcess != process {
		return aws.Config{}, errors.New("AWS config does not select the expected keyvault credential_process")
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithSharedConfigProfile(profile),
		awsconfig.WithSharedConfigFiles([]string{cfgPath}), awsconfig.WithSharedCredentialsFiles([]string{}))
	if err != nil {
		return aws.Config{}, err
	}
	if !aws.IsCredentialsProvider(cfg.Credentials, &processcreds.Provider{}) {
		return aws.Config{}, errors.New("AWS profile selects another credential source ahead of credential_process")
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return aws.Config{}, err
	}
	if creds.AccessKeyID != k.AccessKeyID || creds.SecretAccessKey != k.SecretAccessKey || creds.SessionToken != "" {
		return aws.Config{}, errors.New("credential_process did not return the imported key")
	}
	return cfg, nil
}

func callerARN(ctx context.Context, cfg aws.Config) (string, error) {
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.Arn), nil
}

func staticARN(ctx context.Context, k awsKey, region string) (string, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(k.AccessKeyID, k.SecretAccessKey, "")),
		awsconfig.WithSharedConfigFiles([]string{}), awsconfig.WithSharedCredentialsFiles([]string{}))
	if err != nil {
		return "", err
	}
	return callerARN(ctx, cfg)
}

// migrateProfile uses the caller's AWS file locks and takes the entry lock
// through verification, commit or rollback.
func migrateProfile(ctx context.Context, cfg, creds *awsini.File, profile, region string, k awsKey, check func(string) error) error {
	return keychain.WithEntryLock(ctx, awsName(profile), func() error {
		return migrateLockedProfile(ctx, cfg, creds, profile, region, k, check)
	})
}

func migrateLockedProfile(ctx context.Context, cfg, creds *awsini.File, profile, region string, k awsKey, check func(string) error) (err error) {
	line, err := credentialProcess(profile)
	if err != nil {
		return err
	}
	cfg, err = cfg.RefreshProfile(profile)
	if err != nil {
		return err
	}
	name := awsName(profile)
	old, err := keychain.Get(name)
	hadKey := err == nil
	if err != nil && !errors.Is(err, keychain.ErrNotFound) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	configSaved := false
	defer func() {
		if err == nil {
			return
		}
		var restoreKeyErr error
		if hadKey {
			restoreKeyErr = keychain.Set(name, old)
		} else {
			restoreKeyErr = keychain.Delete(name)
		}
		if restoreKeyErr != nil {
			err = errors.Join(err, fmt.Errorf("restoring the keychain entry: %w", restoreKeyErr))
		}
		if configSaved {
			if restoreErr := cfg.RestoreProfile(profile); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restoring the AWS config: %w", restoreErr))
			}
		}
	}()
	// Set can report a read-back failure after writing, so roll back even
	// when this call returns an error.
	if err := putAWSKey(profile, k); err != nil {
		return err
	}
	cfg.Set(profile, awsini.ConfigHeader(profile), "credential_process", line)
	if _, ok := cfg.Get(profile, "region"); !ok && region != "" {
		cfg.Set(profile, awsini.ConfigHeader(profile), "region", region)
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	configSaved = true
	if err := ctx.Err(); err != nil {
		return err
	}
	if check != nil {
		if err := check(line); err != nil {
			return err
		}
	}
	if err := cfg.CheckProfile(profile); err != nil {
		return err
	}
	creds, err = creds.RefreshProfile(profile)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if creds.RemoveSection(profile) {
		return creds.Save()
	}
	return nil
}

func withAWSFiles(ctx context.Context, fn func(configPath, credentialsPath string) error) error {
	configPath, credentialsPath, err := awsini.Paths()
	if err != nil {
		return err
	}
	return awsini.WithLock(ctx, configPath, credentialsPath, fn)
}

// Use the same lock order as migrateProfile: AWS files, then the vault entry.
func withAWSProfile(ctx context.Context, profile string, fn func(configPath, credentialsPath string) error) error {
	return withAWSFiles(ctx, func(configPath, credentialsPath string) error {
		return keychain.WithEntryLock(ctx, awsName(profile), func() error {
			return fn(configPath, credentialsPath)
		})
	})
}

var awsCmd = &cobra.Command{
	Use:   "aws",
	Short: "AWS access keys: import, credential_process, list, restore",
	Long: `Keep AWS access keys in the keyvault keychain. Each profile in ~/.aws/config gets
  credential_process = <keyvault> aws credential <profile>
so AWS CLI and SDKs fetch the key from the keychain. Profile names do not change.`,
}

var awsImportCmd = &cobra.Command{
	Use:   "import [profile...]",
	Short: "Move plaintext keys from ~/.aws/credentials into the keychain",
	Long: `For each profile with a plaintext key in ~/.aws/credentials:
  1. log in with the plaintext key to learn who it is;
  2. store it in the keychain and add credential_process to ~/.aws/config;
  3. log in again through the keychain only, and check it is the same identity;
  4. remove the plaintext key from ~/.aws/credentials.
If a step fails the profile is left as it was. Profiles with a session token
(temporary credentials) are skipped.`,
	Example: `  keyvault aws import --all --dry-run
  keyvault aws import --all
  keyvault aws import prod staging`,
	RunE: func(cmd *cobra.Command, args []string) error {
		all, _ := cmd.Flags().GetBool("all")
		dryRun, _ := cmd.Flags().GetBool("dry-run")
		if all == (len(args) > 0) {
			return errors.New("name profiles or use --all (not both)")
		}
		cfgPath, credPath, err := awsini.Paths()
		if err != nil {
			return err
		}
		creds, err := awsini.Load(credPath)
		if err != nil {
			return err
		}
		profiles := args
		if all {
			for _, p := range creds.Profiles() {
				if _, ok := creds.Get(p, "aws_secret_access_key"); ok {
					profiles = append(profiles, p)
				}
			}
		}
		if len(profiles) == 0 {
			fmt.Println("No plaintext keys in ~/.aws/credentials.")
			return nil
		}
		ctx := cmd.Context()
		if !dryRun {
			ensureApproved()
			var stop context.CancelFunc
			ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
			defer stop()
		}
		var ok, failed []string
		for _, p := range profiles {
			var err error
			if dryRun {
				err = importProfile(ctx, p, cfgPath, credPath, true)
			} else {
				err = awsini.WithLock(ctx, cfgPath, credPath, func(configPath, credentialsPath string) error {
					return importProfile(ctx, p, configPath, credentialsPath, false)
				})
			}
			if err != nil {
				if canceled := ctx.Err(); canceled != nil {
					if !errors.Is(err, canceled) {
						err = errors.Join(canceled, err)
					}
					return fmt.Errorf("importing profile %q: %w", p, err)
				}
				fmt.Fprintf(os.Stderr, "[%s] failed: %v\n", p, err)
				failed = append(failed, p)
				continue
			}
			ok = append(ok, p)
		}
		verb := "Imported"
		if dryRun {
			verb = "Can import (dry run, nothing changed)"
		}
		fmt.Printf("\n%s: %d", verb, len(ok))
		if len(failed) > 0 {
			fmt.Printf("; failed: %d (%s)", len(failed), strings.Join(failed, " "))
		}
		fmt.Println()
		if len(failed) > 0 {
			return fmt.Errorf("%d profile(s) not imported", len(failed))
		}
		return nil
	},
}

func importProfile(ctx context.Context, p, cfgPath, credPath string, dryRun bool) error {
	creds, err := awsini.Load(credPath)
	if err != nil {
		return err
	}
	id, _ := creds.Get(p, "aws_access_key_id")
	secret, _ := creds.Get(p, "aws_secret_access_key")
	if id == "" || secret == "" {
		return errors.New("no plaintext key for this profile in ~/.aws/credentials")
	}
	if _, ok := creds.Get(p, "aws_session_token"); ok {
		return errors.New("has a session token (temporary credentials); skipped")
	}
	cfg, err := awsini.Load(cfgPath)
	if err != nil {
		return err
	}
	region, _ := cfg.Get(p, "region")
	if region == "" {
		region, _ = creds.Get(p, "region")
	}
	if region == "" {
		region = "us-east-1"
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	k := awsKey{AccessKeyID: id, SecretAccessKey: secret}
	before, err := staticARN(ctx, k, region)
	if err != nil {
		return fmt.Errorf("the plaintext key does not work: %w", err)
	}
	if dryRun {
		fmt.Printf("[%s] %s, key %s: can import\n", p, before, masked(id))
		return nil
	}
	if err := migrateProfile(ctx, cfg, creds, p, region, k, func(process string) error {
		verified, err := verifiedProfileConfig(ctx, cfg.Path, p, process, k)
		if err != nil {
			return fmt.Errorf("checking the keychain credentials: %w", err)
		}
		after, err := callerARN(ctx, verified)
		if err != nil {
			return fmt.Errorf("logging in through the keychain: %w", err)
		}
		if after != before {
			return fmt.Errorf("the keychain login is %s, expected %s", after, before)
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("[%s] %s, key %s: imported, plaintext removed\n", p, before, masked(id))
	return nil
}

var awsCredentialCmd = &cobra.Command{
	Use:   "credential <profile>",
	Short: "Print a profile's key in credential_process format (called by AWS CLI / SDKs)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ensureApproved()
		k, err := getAWSKey(args[0])
		if err != nil {
			return fmt.Errorf("profile %s: %w", args[0], err)
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Version         int
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string
		}{1, k.AccessKeyID, k.SecretAccessKey})
	},
}

var awsSetCmd = &cobra.Command{
	Use:   "set <profile>",
	Short: "Store a new key for a profile (typed, or JSON on stdin) and point the profile at it",
	Long: `Store an access key for a profile and add credential_process to ~/.aws/config.
At a terminal you type the Access Key ID and the secret (without echo). With --stdin
the key is read as JSON: {"AccessKeyId": "...", "SecretAccessKey": "..."}.
The key is checked with AWS STS first unless --no-verify. The configured
credential_process is checked before an existing plaintext key is removed.`,
	Example: `  keyvault aws set prod
  other-tool | keyvault aws set prod --stdin`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		p := args[0]
		fromStdin, _ := cmd.Flags().GetBool("stdin")
		noVerify, _ := cmd.Flags().GetBool("no-verify")
		region, _ := cmd.Flags().GetString("region")
		var k awsKey
		if fromStdin {
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
			if err != nil {
				return err
			}
			if err := json.Unmarshal(b, &k); err != nil {
				return errors.New("stdin is not key JSON")
			}
		} else {
			if !interactive() {
				return errors.New("run this in a terminal, or use --stdin")
			}
			fmt.Fprint(os.Stderr, "Access Key ID: ")
			var id string
			if _, err := fmt.Scanln(&id); err != nil {
				return err
			}
			sec, err := readHidden("Secret Access Key: ")
			if err != nil {
				return err
			}
			k = awsKey{AccessKeyID: strings.TrimSpace(id), SecretAccessKey: strings.TrimSpace(sec)}
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), time.Minute)
		defer cancel()
		who := ""
		if !noVerify {
			var err error
			if who, err = staticARN(ctx, k, region); err != nil {
				return fmt.Errorf("the key does not work: %w", err)
			}
		}
		ensureApproved()
		if err := withAWSFiles(ctx, func(cfgPath, credPath string) error {
			cfg, err := awsini.Load(cfgPath)
			if err != nil {
				return err
			}
			creds, err := awsini.Load(credPath)
			if err != nil {
				return err
			}
			return migrateProfile(ctx, cfg, creds, p, region, k, func(process string) error {
				_, err := verifiedProfileConfig(ctx, cfgPath, p, process, k)
				return err
			})
		}); err != nil {
			return err
		}
		if who != "" {
			fmt.Printf("[%s] %s, key %s: stored\n", p, who, masked(k.AccessKeyID))
		} else {
			fmt.Printf("[%s] key %s: stored\n", p, masked(k.AccessKeyID))
		}
		return nil
	},
}

var awsGetCmd = &cobra.Command{
	Use:   "get <profile>",
	Short: "Print a profile's key as JSON (for other programs)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ensureApproved()
		k, err := getAWSKey(args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(k)
	},
}

var awsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List profiles that use keyvault, and profiles still in plaintext",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfgPath, credPath, err := awsini.Paths()
		if err != nil {
			return err
		}
		cfg, err := awsini.Load(cfgPath)
		if err != nil {
			return err
		}
		creds, err := awsini.Load(credPath)
		if err != nil {
			return err
		}
		ensureApproved()
		n := 0
		for _, p := range cfg.Profiles() {
			proc, _ := cfg.Get(p, "credential_process")
			if !isKeyvaultProcess(proc) {
				continue
			}
			n++
			state := "MISSING from the keychain"
			if k, err := getAWSKey(p); err == nil {
				state = "key " + masked(k.AccessKeyID)
			} else if !errors.Is(err, keychain.ErrNotFound) {
				state = "error: " + err.Error()
			}
			fmt.Printf("  %-20s %s\n", p, state)
		}
		fmt.Printf("Profiles using keyvault: %d\n", n)
		var plain []string
		for _, p := range creds.Profiles() {
			if _, ok := creds.Get(p, "aws_secret_access_key"); ok {
				plain = append(plain, p)
			}
		}
		if len(plain) > 0 {
			fmt.Printf("Still plaintext in ~/.aws/credentials: %s (keyvault aws import --all)\n", strings.Join(plain, " "))
		} else {
			fmt.Println("No plaintext keys in ~/.aws/credentials.")
		}
		return nil
	},
}

var awsRestoreCmd = &cobra.Command{
	Use:   "restore <profile>",
	Short: "Write a profile's key back to ~/.aws/credentials (undo import)",
	Long: `Write the key back to ~/.aws/credentials as plaintext and remove credential_process
from ~/.aws/config. The keychain copy is kept; remove it with keyvault aws remove.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		p := args[0]
		ensureApproved()
		return withAWSProfile(cmd.Context(), p, func(cfgPath, credPath string) error {
			k, err := getAWSKey(p)
			if err != nil {
				return err
			}
			cfg, err := awsini.Load(cfgPath)
			if err != nil {
				return err
			}
			creds, err := awsini.Load(credPath)
			if err != nil {
				return err
			}
			creds.Set(p, awsini.CredentialsHeader(p), "aws_access_key_id", k.AccessKeyID)
			creds.Set(p, awsini.CredentialsHeader(p), "aws_secret_access_key", k.SecretAccessKey)
			if err := creds.Save(); err != nil {
				return err
			}
			cfg.Unset(p, "credential_process")
			if err := cfg.Save(); err != nil {
				return err
			}
			fmt.Printf("[%s] key %s written back to ~/.aws/credentials\n", p, masked(k.AccessKeyID))
			return nil
		})
	},
}

var awsRemoveCmd = &cobra.Command{
	Use:   "remove <profile>",
	Short: "Delete a profile's key from the keychain and its credential_process line",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		p := args[0]
		ensureApproved()
		return withAWSProfile(cmd.Context(), p, func(cfgPath, _ string) error {
			cfg, err := awsini.Load(cfgPath)
			if err != nil {
				return err
			}
			if err := keychain.Delete(awsName(p)); err != nil {
				return err
			}
			if proc, _ := cfg.Get(p, "credential_process"); isKeyvaultProcess(proc) {
				cfg.Unset(p, "credential_process")
				if err := cfg.Save(); err != nil {
					return err
				}
			}
			fmt.Printf("[%s] removed from the keychain. Deactivate the key itself in the AWS console if it is no longer needed.\n", p)
			return nil
		})
	},
}

func init() {
	awsImportCmd.Flags().Bool("all", false, "import every profile with a plaintext key")
	awsImportCmd.Flags().Bool("dry-run", false, "only check, change nothing")
	awsSetCmd.Flags().Bool("stdin", false, "read the key as JSON from stdin")
	awsSetCmd.Flags().Bool("no-verify", false, "do not check the key with AWS STS")
	awsSetCmd.Flags().String("region", "us-east-1", "region for the check, and for the profile if it has none")
	awsCmd.AddCommand(awsImportCmd, awsCredentialCmd, awsSetCmd, awsGetCmd, awsListCmd, awsRestoreCmd, awsRemoveCmd)
	rootCmd.AddCommand(awsCmd)
}
