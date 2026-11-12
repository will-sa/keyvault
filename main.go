// Command keyvault keeps AWS access keys and other secrets in a dedicated,
// auto-locking macOS keychain instead of plaintext files.
package main

import "github.com/will-sa/keyvault/cmd"

var version = "dev"

func main() { cmd.Execute(version) }
