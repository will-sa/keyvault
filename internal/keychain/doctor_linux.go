package keychain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const secretService = "org.freedesktop.Secret.Service"

// CheckSecretTool reports whether the helper used to read keys is executable.
func CheckSecretTool() error {
	if _, err := exec.LookPath(secretTool); err != nil {
		return errors.New("cannot execute /usr/bin/secret-tool; check the libsecret-tools package")
	}
	return nil
}

// CheckEntry inspects Secret Service metadata without retrieving or unlocking
// the item. Keep bus errors out of the report because the service controls them.
func CheckEntry(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	address := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if address == "" || address == "autolaunch:" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Geteuid())
		}
		address = "unix:path=" + dbus.EscapeBusAddressValue(filepath.Join(runtimeDir, "bus"))
	}
	// Inspect only a local desktop session. Avoid D-Bus autolaunch and TCP.
	for _, candidate := range strings.Split(address, ";") {
		if candidate != "" && !strings.HasPrefix(candidate, "unix:") {
			return errors.New("no local D-Bus session address; run as your Ubuntu desktop user")
		}
	}
	bus, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		return errors.New("cannot connect to the session D-Bus; run as your Ubuntu desktop user")
	}
	defer bus.Close()

	service := bus.Object("org.freedesktop.secrets", "/org/freedesktop/secrets")
	attrs := map[string]string{secretAppAttr: secretApplication, secretNameAttr: name}
	var unlocked, locked []dbus.ObjectPath
	err = service.CallWithContext(ctx, secretService+".SearchItems", 0, attrs).Store(&unlocked, &locked)
	switch {
	case err != nil:
		return errors.New("Secret Service did not respond to the keyring query; check GNOME Keyring in this session")
	case len(unlocked) > 1:
		return errors.New("multiple unlocked keyring entries match this profile")
	case len(unlocked) == 1:
		return nil
	case len(locked) != 0:
		return errors.New("profile entry is locked; unlock your desktop keyring and retry")
	}

	var collection dbus.ObjectPath
	err = service.CallWithContext(ctx, secretService+".ReadAlias", 0, "default").Store(&collection)
	if err != nil {
		return errors.New("profile entry is missing and the default keyring could not be checked")
	}
	if collection == "/" {
		return errors.New("profile entry is missing and Secret Service has no default keyring")
	}
	return errors.New("profile entry is missing; add it with keyvault aws set or import")
}
