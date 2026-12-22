// Command keyvault stores AWS access keys in the system keyring.
package main

import "github.com/will-sa/keyvault/cmd"

var version = "dev"

func main() { cmd.Execute(version) }
