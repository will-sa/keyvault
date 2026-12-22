# keyvault

[中文说明](README.zh-CN.md)

keyvault keeps AWS access keys out of plaintext files such as `~/.aws/credentials`. On macOS it also stores other secrets in a dedicated keychain. On Ubuntu, including Ubuntu desktops in Amazon WorkSpaces, the `keyvault aws` commands use the desktop keyring.

## Ubuntu

Use a terminal inside your Ubuntu desktop session. keyvault uses the user's D-Bus Secret Service and its default keyring, typically provided by GNOME Keyring. The desktop keyring must be available and unlocked for AWS CLI to read a credential.

### Homebrew

```bash
brew install will-sa/tap/keyvault
keyvault aws set work
keyvault aws doctor work
```

Homebrew installs the matching prebuilt Linux binary and the `libsecret` dependency that provides `secret-tool`.

### Manual install

Download the archive for your architecture from [GitHub Releases](https://github.com/will-sa/keyvault/releases). Choose `linux-amd64` for `x86_64` or `linux-arm64` for `aarch64` (`uname -m`). Extract it and run the commands below from the directory containing the extracted `keyvault`. To build from source instead, run `make install` with Go 1.26.2+.

```bash
sudo apt install libsecret-tools
install -Dm755 ./keyvault "$HOME/.local/bin/keyvault"
export PATH="$HOME/.local/bin:$PATH"
keyvault aws set work                     # enter the access key in the terminal
aws sts get-caller-identity --profile work
```

Use `keyvault aws import work` if the profile already has a long-lived access key in `~/.aws/credentials`. Both commands configure `credential_process` for that profile. In Amazon WorkSpaces, run them as your desktop user. Headless sessions need access to that user's Secret Service and an unlocked keyring.

Run `keyvault aws doctor work` to check `secret-tool`, the profile's keyring entry, and the configured `credential_process`. The command prints statuses only and exits with a nonzero status when any check fails. Use `aws sts get-caller-identity --profile work` to verify the credentials with AWS.

## macOS

- **Auto-locks.** The keychain locks itself after 15 minutes idle and when the Mac sleeps.
- **Trusts only keyvault.** Other programs, including `/usr/bin/security`, must ask before reading its items.
- **Touch ID.** Unlock with Touch ID or Apple Watch instead of typing the keychain password. Concurrent requests share one prompt.
- **Drop-in for AWS.** AWS CLI and SDKs fetch keys through `credential_process`. Profile names, scripts and tools stay the same.
- **Any secret.** `keyvault get/set` for database passwords, API tokens and the like.

## How it works

```
aws / SDK ──credential_process──▶ keyvault aws credential prod ──▶ keyvault.keychain (locked?)
                                                                      │
                                                     Touch ID ──▶ unlock with the password
                                                                  kept in the login keychain
```

- Secrets live in `~/Library/Keychains/keyvault.keychain-db`, in one item whose access list trusts only keyvault.
- With Touch ID on, the keychain's password is kept in your login keychain, in an item that also trusts only keyvault. keyvault reads it only after Touch ID succeeds.

## What it protects, and what it does not

**It protects against:**
- plaintext keys leaking through file sharing, sync, backups or a copied home directory;
- other programs reading the keychain directly;
- anyone using the Mac while the keychain is locked.

**It does not protect against:**
- a program running as you while the keychain is unlocked, which can run `keyvault get`;
- a compromised account.

Keep keys least-privileged regardless.

## Requirements

- macOS on Apple silicon or Intel, with Touch ID or an Apple Watch for Touch ID unlock.
- To build: Go 1.26+ and the Xcode Command Line Tools (`xcode-select --install`). keyvault uses the Security and LocalAuthentication frameworks through cgo.

## Install

### Homebrew (recommended)

```bash
brew install will-sa/tap/keyvault
brew upgrade keyvault        # later updates
```

The Homebrew package is a pre-built universal binary (Apple silicon and Intel) signed with the project's certificate. Your keychain trusts keyvault by that certificate, so after `brew upgrade` the new version needs approving once with the keychain password. keyvault asks for it by itself the next time you run it in a terminal; see [Updating keyvault](#updating-keyvault).

`brew install --HEAD will-sa/tap/keyvault` builds the latest source instead. Source builds are not signed, so after every upgrade macOS asks once; choose **Always Allow**.

### From source

1. **Create a code-signing certificate (once, recommended).** Open Keychain Access and choose **Keychain Access → Certificate Assistant → Create a Certificate…** with these values:
   - Name: `keyvault`
   - Identity Type: **Self Signed Root**
   - Certificate Type: **Code Signing**
2. **Build and install** (links `~/.local/bin/keyvault`; put `~/.local/bin` on your `PATH`):

   ```bash
   make install SIGN_ID=keyvault
   ```

   The first signing asks whether `codesign` may use the certificate's key; choose **Always Allow**.

## Quick start

```bash
keyvault setup                       # create the keychain; choose a password DIFFERENT from your login password
keyvault touchid enable              # type that password once, then touch the sensor
keyvault aws import --all --dry-run  # see what would move
keyvault aws import --all            # move ~/.aws/credentials into the keychain
aws sts get-caller-identity --profile prod   # works as before
```

Use a keychain password that differs from your Mac login password. When the two match, macOS silently unlocks the keychain whenever your login keychain is unlocked, and auto-lock does nothing.

## AWS

| Command | What it does |
|---|---|
| `keyvault aws import [profile...] \| --all [--dry-run]` | Move plaintext keys into the keychain. Each profile is checked through the keychain before its plaintext is removed; failures are undone. |
| `keyvault aws set <profile> [--stdin]` | Store a new key: type it, or pipe JSON `{"AccessKeyId":"…","SecretAccessKey":"…"}`. The key is checked with STS unless `--no-verify`. |
| `keyvault aws list` | Profiles that use keyvault, and profiles still in plaintext. |
| `keyvault aws get <profile>` | The key as JSON, for other programs. |
| `keyvault aws restore <profile>` | Write the key back to `~/.aws/credentials` (undo). |
| `keyvault aws remove <profile>` | Delete the key and its `credential_process` line. |

After import, each profile in `~/.aws/config` looks like this:

```ini
[profile prod]
region = us-east-1
credential_process = /Users/you/.local/bin/keyvault aws credential prod
```

## Other secrets

```bash
keyvault set myapp/db-password                 # typed without echo
printf '%s' "$TOKEN" | keyvault set ci/token   # or from stdin
keyvault get myapp/db-password
keyvault list                                  # names only
keyvault delete ci/token
```

Programs can call `keyvault get <name>`. Exit codes:
- `0`: success
- `2`: no such secret
- `3`: the keychain has not been created yet
- `1`: any other error

Names starting with `aws/` belong to the `aws` commands.

## Updating keyvault

macOS records which builds may read a keychain item by their code hash, and every new build has a new one. After an update, approve the new build once with the keychain password:

```bash
keyvault approve
```

When keyvault runs in a terminal and finds it is not approved, it asks for the password and approves itself. When called in the background (for example by the AWS CLI), macOS shows a dialog once instead; choose **Always Allow**.

Without a signing certificate, the trust is tied to each build's hash alone, so approving is not enough after a rebuild and macOS will ask again. Sign your builds.

Note: `security set-generic-password-partition-list` does not work for this keychain. Because it is not in the keychain search list, the tool applies the password to the login keychain instead. Use `keyvault approve`.

## Status and troubleshooting

```bash
keyvault status          # locked? Touch ID on? this build approved? (never prompts)
keyvault status --json
```

- **A password dialog appears for every request.** This build is not approved yet: run `keyvault approve`.
- **The keychain never seems to lock.** Its password equals your login password. Change it:

  ```bash
  security set-keychain-password ~/Library/Keychains/keyvault.keychain-db
  ```

  Then run `keyvault touchid enable` again.
- **Unattended jobs** (cron, launchd) cannot read secrets while the keychain is locked. Nobody is there to touch the sensor.

## Uninstall

Restore every profile with `keyvault aws restore <profile>` (or `aws configure`), then:

```bash
keyvault touchid disable
security delete-keychain ~/Library/Keychains/keyvault.keychain-db
rm ~/.local/bin/keyvault      # or: brew uninstall keyvault
```

## Releasing (maintainers)

Tag a version and push the tag; [the release workflow](.github/workflows/release.yml) does the rest:
- tests;
- builds a signed universal macOS archive (`make dist`) and Ubuntu archives for amd64 and arm64 (`make dist-linux`);
- publishes the GitHub release;
- updates `Formula/keyvault.rb` in `will-sa/homebrew-tap` from [the template](packaging/homebrew/keyvault.rb.tmpl).

```bash
git tag v0.2.0 && git push origin v0.2.0
```

The workflow needs the signing certificate as a secret (see the comments in the workflow). **Always sign releases with the same certificate.** Users' keychains trust keyvault by it; a new certificate would mean every user answering a macOS dialog.

## Development

```bash
make test   # tests use throwaway keychains and never touch yours
make hooks  # once per clone: check for private information before every commit
```

`scripts/check-private.sh` rejects e-mail addresses, AWS access keys and account numbers, private keys, real home directories and a commit author that is not a GitHub noreply address. CI runs it on every push. Add your own words (company or account names) to `.git/info/private-words`, one per line. Git never commits or pushes that file.

## License

[Apache License 2.0](LICENSE)
