// Package keychain stores secrets in a dedicated macOS keychain
// (keyvault.keychain) that locks itself when idle and on sleep. All secrets
// live in one item whose access list trusts only this program; Touch ID can
// unlock the keychain instead of its password.
package keychain
