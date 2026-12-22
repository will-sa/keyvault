#!/bin/sh
set -eu

keyvault_bin=$(realpath "${1:-bin/keyvault}")
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
mkdir -m 700 "$test_dir/bin" "$test_dir/runtime"
ln -s "$keyvault_bin" "$test_dir/bin/keyvault"

env -i HOME="$HOME" PATH="$test_dir/bin:$PATH" XDG_RUNTIME_DIR="$test_dir/runtime" \
  XDG_DATA_HOME="$test_dir/data" XDG_CACHE_HOME="$test_dir/cache" \
  AWS_CONFIG_FILE="$test_dir/config" AWS_SHARED_CREDENTIALS_FILE="$test_dir/credentials" \
  AWS_EC2_METADATA_DISABLED=true dbus-run-session -- sh -eu <<'SESSION'
printf '%s' 'temporary-test-password' | gnome-keyring-daemon --unlock --components=secrets

store() {
  printf '{"AccessKeyId":"%s","SecretAccessKey":"%s"}\n' "$1" "$2" |
    keyvault aws set work --stdin --no-verify
}

check() {
  aws configure export-credentials --profile work --format process |
    python3 -c 'import json, sys
assert json.load(sys.stdin) == dict(Version=1, AccessKeyId=sys.argv[1], SecretAccessKey=sys.argv[2])' "$1" "$2"
}

doctor() {
  expected_code=$1
  expected_message=$2
  code=0
  doctor_log="$XDG_RUNTIME_DIR/doctor.log"
  keyvault aws doctor work > "$doctor_log" 2>&1 || code=$?
  if grep -Eq 'dummy-(id|secret)|replacement-(id|secret)|plaintext-(id|secret)|diagnostics-leak-marker' "$doctor_log"; then
    echo "doctor exposed credential material or the configured command" >&2
    exit 1
  fi
  if [ "$code" -ne "$expected_code" ] || ! grep -Fq "$expected_message" "$doctor_log"; then
    printf 'Expected exit %s with diagnostic %s\n' "$expected_code" "$expected_message" >&2
    cat "$doctor_log" >&2
    exit 1
  fi
}

doctor 1 'profile entry is missing'
store 'dummy-id' 'dummy-secret'
check 'dummy-id' 'dummy-secret'
doctor 0 'profile entry exists and is unlocked'
DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/no-session" doctor 1 'cannot connect to the session D-Bus'

cp "$AWS_CONFIG_FILE" "$AWS_CONFIG_FILE.working"
keyvault_path=$(command -v keyvault)
printf '[profile work]\nregion = us-east-1\n' > "$AWS_CONFIG_FILE"
doctor 1 'credential_process is missing'
printf '[profile work]\ncredential_process = "%s" aws credential "work"\n' "$keyvault_path" > "$AWS_CONFIG_FILE"
doctor 0 'profile selects this keyvault installation'
check 'dummy-id' 'dummy-secret'
printf '[profile work]\ncredential_process = %s aws credential other\n' "$keyvault_path" > "$AWS_CONFIG_FILE"
doctor 1 'credential_process requests a different profile'
printf '[profile work]\ncredential_process = %s/missing aws credential work\n' "$XDG_RUNTIME_DIR" > "$AWS_CONFIG_FILE"
doctor 1 'executable is missing or cannot be executed'

probe="$XDG_RUNTIME_DIR/diagnostics-leak-marker"
printf '%s\n' '#!/bin/sh' 'touch "$XDG_RUNTIME_DIR/doctor-ran-command"' > "$probe"
chmod 700 "$probe"
printf '[profile work]\ncredential_process = %s aws credential work\n' "$probe" > "$AWS_CONFIG_FILE"
doctor 1 'credential_process points to a different executable'
test ! -e "$XDG_RUNTIME_DIR/doctor-ran-command"
mv "$AWS_CONFIG_FILE.working" "$AWS_CONFIG_FILE"
printf '%s\n' '[work]' 'aws_access_key_id = plaintext-id' \
  'aws_secret_access_key = plaintext-secret' > "$AWS_SHARED_CREDENTIALS_FILE"
doctor 1 'static AWS credentials are also configured'
: > "$AWS_SHARED_CREDENTIALS_FILE"

store 'replacement-id' 'replacement-secret'
check 'replacement-id' 'replacement-secret'
test ! -s "$AWS_SHARED_CREDENTIALS_FILE"
keyvault aws list | grep -q 'work .*key \.\.\.'

keyvault aws remove work
if aws configure get credential_process --profile work; then
  echo "credential_process was not removed" >&2
  exit 1
fi
code=0
keyvault aws credential work > /dev/null || code=$?
test "$code" -eq 2

# A profile selecting a different source must keep its original config
# and plaintext credentials when keyvault cannot verify the new process.
printf '%s\n' '[profile work]' 'aws_access_key_id = configured-id' \
  'aws_secret_access_key = configured-secret' > "$AWS_CONFIG_FILE"
printf '%s\n' '[work]' 'aws_access_key_id = plaintext-id' \
  'aws_secret_access_key = plaintext-secret' > "$AWS_SHARED_CREDENTIALS_FILE"
cp "$AWS_CONFIG_FILE" "$AWS_CONFIG_FILE.original"
cp "$AWS_SHARED_CREDENTIALS_FILE" "$AWS_SHARED_CREDENTIALS_FILE.original"
if store 'dummy-id' 'dummy-secret'; then
  echo "keyvault accepted a profile that bypasses credential_process" >&2
  exit 1
fi
cmp "$AWS_CONFIG_FILE" "$AWS_CONFIG_FILE.original"
cmp "$AWS_SHARED_CREDENTIALS_FILE" "$AWS_SHARED_CREDENTIALS_FILE.original"
code=0
keyvault aws credential work > /dev/null || code=$?
test "$code" -eq 2

# Lock the throwaway collection after the other checks so the fixture never
# needs to show an unlock prompt.
: > "$AWS_CONFIG_FILE"
: > "$AWS_SHARED_CREDENTIALS_FILE"
store 'dummy-id' 'dummy-secret'
collection=$(dbus-send --session --print-reply --dest=org.freedesktop.secrets \
  /org/freedesktop/secrets org.freedesktop.Secret.Service.ReadAlias string:default |
  awk -F'"' '/object path/ { print $2 }')
test -n "$collection"
dbus-send --session --print-reply --dest=org.freedesktop.secrets \
  /org/freedesktop/secrets org.freedesktop.Secret.Service.Lock "array:objpath:$collection" > /dev/null
doctor 1 'profile entry is locked'
SESSION
