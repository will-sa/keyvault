#!/bin/sh
# Refuse to commit (or, in CI, to accept) private information:
# e-mail addresses, AWS access keys and account numbers, private keys,
# real home directories, and a non-noreply commit author.
#
#   scripts/check-private.sh            check the staged changes (pre-commit)
#   scripts/check-private.sh --all      check every tracked file (CI)
#
# Extra words of your own (company names, account names...) go one per line
# in .git/info/private-words, which git never commits or pushes.
set -eu
cd "$(git rev-parse --show-toplevel)"

if [ "${1:-}" = "--all" ]; then
  files=$(git ls-files)
else
  files=$(git diff --cached --name-only --diff-filter=ACMR)
  email=$(git config user.email || true)
  case "$email" in
    *@users.noreply.github.com) ;;
    *) echo "check-private: commit author e-mail '$email' is not a GitHub noreply address"; exit 1 ;;
  esac
fi
[ -n "$files" ] || exit 0

# Generic patterns. Allowed exceptions are filtered out below.
pattern='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|(AKIA|ASIA)[0-9A-Z]{16}|(^|[^0-9A-Za-z])[0-9]{12}([^0-9]|$)|BEGIN [A-Z ]*PRIVATE KEY|/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+'
allowed='noreply@anthropic\.com|users\.noreply\.github\.com|/Users/you\b|/home/runner\b|go\.sum:'

words=.git/info/private-words
if [ -f "$words" ]; then
  extra=$(grep -v '^[[:space:]]*$' "$words" | grep -v '^#' | paste -sd'|' -)
  [ -n "$extra" ] && pattern="$pattern|$extra"
fi

found=$(printf '%s\n' "$files" | grep -v -e '^LICENSE$' -e '^go\.sum$' | while IFS= read -r f; do
  [ -f "$f" ] || continue
  if [ "${1:-}" = "--all" ]; then
    grep -nIiE "$pattern" "$f" 2>/dev/null | sed "s|^|$f:|"
  else
    git show ":$f" 2>/dev/null | grep -nIiE "$pattern" | sed "s|^|$f:|"
  fi
done | grep -viE "$allowed" || true)

if [ -n "$found" ]; then
  echo "check-private: possible private information:"
  printf '%s\n' "$found" | sed 's/^/  /'
  echo "Remove it, or if it is safe, add an exception to scripts/check-private.sh."
  exit 1
fi
