//go:build darwin && cgo

package keychain

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static OSStatus kcOpen(const char *path, SecKeychainRef *kc) {
	return SecKeychainOpen(path, kc);
}

static OSStatus kcUserDefault(SecKeychainRef *kc) {
	return SecKeychainCopyDomainDefault(kSecPreferencesDomainUser, kc);
}

static OSStatus kcStatus(SecKeychainRef kc, SecKeychainStatus *st) {
	return SecKeychainGetStatus(kc, st);
}

static OSStatus kcUnlock(SecKeychainRef kc, const void *pw, UInt32 len) {
	return SecKeychainUnlock(kc, len, pw, TRUE);
}

static OSStatus kcLock(SecKeychainRef kc) {
	return SecKeychainLock(kc);
}

// kcFind returns the password data and the item; free the data with
// SecKeychainItemFreeContent and release the item.
static OSStatus kcFind(SecKeychainRef kc, const char *svc, const char *acc,
                       void **data, UInt32 *len, SecKeychainItemRef *item) {
	return SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc,
		(UInt32)strlen(acc), acc, len, data, item);
}

static OSStatus kcModify(SecKeychainItemRef item, const void *data, UInt32 len) {
	return SecKeychainItemModifyAttributesAndData(item, NULL, len, data);
}

static void kcFree(void *data) {
	if (data) SecKeychainItemFreeContent(NULL, data);
}

static OSStatus kcDelete(SecKeychainItemRef item) {
	return SecKeychainItemDelete(item);
}

static void kcRelease(CFTypeRef ref) {
	if (ref) CFRelease(ref);
}

static void kcReleaseKeychain(SecKeychainRef kc) { kcRelease(kc); }
static void kcReleaseItem(SecKeychainItemRef item) { kcRelease(item); }

// kcAdd creates a generic password whose access list trusts only the
// calling program (no other application can read it without asking).
static OSStatus kcAdd(SecKeychainRef kc, const char *svc, const char *acc,
                      const char *label, const void *data, UInt32 len) {
	SecTrustedApplicationRef self = NULL;
	OSStatus st = SecTrustedApplicationCreateFromPath(NULL, &self);
	if (st) return st;
	CFArrayRef apps = CFArrayCreate(NULL, (const void **)&self, 1, &kCFTypeArrayCallBacks);
	CFStringRef desc = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
	SecAccessRef access = NULL;
	st = SecAccessCreate(desc, apps, &access);
	if (st == 0) {
		SecKeychainAttribute attrs[] = {
			{ kSecServiceItemAttr, (UInt32)strlen(svc), (void *)svc },
			{ kSecAccountItemAttr, (UInt32)strlen(acc), (void *)acc },
			{ kSecLabelItemAttr, (UInt32)strlen(label), (void *)label },
		};
		SecKeychainAttributeList list = { 3, attrs };
		st = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &list,
			len, data, kc, access, NULL);
	}
	kcRelease(access);
	kcRelease(desc);
	kcRelease(apps);
	kcRelease(self);
	return st;
}

static char *kcMessage(OSStatus st) {
	CFStringRef s = SecCopyErrorMessageString(st, NULL);
	if (!s) return NULL;
	CFIndex n = CFStringGetMaximumSizeForEncoding(CFStringGetLength(s), kCFStringEncodingUTF8) + 1;
	char *buf = malloc(n);
	if (!CFStringGetCString(s, buf, n, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(s);
	return buf;
}
*/
import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"unsafe"

	"github.com/will-sa/keyvault/internal/filelock"
)

const (
	errSecItemNotFound   = -25300
	errSecNoSuchKeychain = -25294

	// Service is the keychain service of keyvault's items.
	Service = "keyvault"
	// bundleAccount is the one item that holds every secret, so a rebuilt
	// (re-signed) program needs approving once, not once per secret.
	bundleAccount = "all-secrets"
	// unlockService/unlockAccount name the login-keychain item that holds the
	// keyvault keychain's password, used after Touch ID succeeds.
	unlockService = "keyvault.unlock"
	unlockAccount = "keyvault.keychain"
)

var (
	// ErrNotFound means no secret has that name.
	ErrNotFound = errors.New("no such secret")
	// ErrNoKeychain means the keyvault keychain has not been created.
	ErrNoKeychain = errors.New("the keyvault keychain does not exist yet; run: keyvault setup")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// CheckName validates a secret name such as "aws/prod" or "myapp/db-password".
func CheckName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q (letters, digits, . _ @ + -, parts separated by /)", name)
	}
	return nil
}

// KeychainPath is the keychain that holds the secrets.
func KeychainPath() string {
	if p := os.Getenv("KEYVAULT_KEYCHAIN"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Keychains", "keyvault.keychain-db")
}

// Authenticate asks the user to confirm with Touch ID (or Apple Watch).
// Tests replace it.
var Authenticate = touchID

func osErr(op string, st C.OSStatus) error {
	msg := ""
	if m := C.kcMessage(st); m != nil {
		msg = C.GoString(m)
		C.free(unsafe.Pointer(m))
	}
	return fmt.Errorf("%s failed (%d %s)", op, int(st), msg)
}

func openPath(path string) (C.SecKeychainRef, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, ErrNoKeychain
	}
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var kc C.SecKeychainRef
	if st := C.kcOpen(cpath, &kc); st != 0 {
		return 0, osErr("opening the keychain", st)
	}
	var status C.SecKeychainStatus
	if st := C.kcStatus(kc, &status); st != 0 {
		C.kcReleaseKeychain(kc)
		if st == errSecNoSuchKeychain {
			return 0, ErrNoKeychain
		}
		return 0, osErr("opening the keychain", st)
	}
	return kc, nil
}

func open() (C.SecKeychainRef, error) { return openPath(KeychainPath()) }

// openUnlockStore opens the keychain that keeps keyvault's keychain password:
// the login keychain, or KEYVAULT_UNLOCK_KEYCHAIN in tests.
func openUnlockStore() (C.SecKeychainRef, error) {
	if p := os.Getenv("KEYVAULT_UNLOCK_KEYCHAIN"); p != "" {
		return openPath(p)
	}
	var kc C.SecKeychainRef
	if st := C.kcUserDefault(&kc); st != 0 {
		return 0, osErr("opening the login keychain", st)
	}
	return kc, nil
}

func release(kc C.SecKeychainRef) { C.kcReleaseKeychain(kc) }

// --- generic items -------------------------------------------------------

func findItem(kc C.SecKeychainRef, svc, acc string) ([]byte, bool, error) {
	csvc, cacc := C.CString(svc), C.CString(acc)
	defer C.free(unsafe.Pointer(csvc))
	defer C.free(unsafe.Pointer(cacc))
	var data unsafe.Pointer
	var n C.UInt32
	var item C.SecKeychainItemRef
	st := C.kcFind(kc, csvc, cacc, &data, &n, &item)
	if st == errSecItemNotFound {
		return nil, false, nil
	}
	if st != 0 {
		return nil, false, osErr("reading the keychain", st)
	}
	defer C.kcReleaseItem(item)
	defer C.kcFree(data)
	return C.GoBytes(data, C.int(n)), true, nil
}

// itemExists checks for an item without reading its data, so it never asks
// for access.
func itemExists(kc C.SecKeychainRef, svc, acc string) (bool, error) {
	csvc, cacc := C.CString(svc), C.CString(acc)
	defer C.free(unsafe.Pointer(csvc))
	defer C.free(unsafe.Pointer(cacc))
	var item C.SecKeychainItemRef
	st := C.kcFind(kc, csvc, cacc, nil, nil, &item)
	if st == errSecItemNotFound {
		return false, nil
	}
	if st != 0 {
		return false, osErr("looking up a keychain item", st)
	}
	C.kcReleaseItem(item)
	return true, nil
}

// putItem replaces an item's data, or creates it trusting only this program.
func putItem(kc C.SecKeychainRef, svc, acc, label string, data []byte) error {
	csvc, cacc := C.CString(svc), C.CString(acc)
	defer C.free(unsafe.Pointer(csvc))
	defer C.free(unsafe.Pointer(cacc))
	cdata := C.CBytes(data)
	defer C.free(cdata)
	var item C.SecKeychainItemRef
	st := C.kcFind(kc, csvc, cacc, nil, nil, &item)
	switch {
	case st == 0:
		defer C.kcReleaseItem(item)
		if st := C.kcModify(item, cdata, C.UInt32(len(data))); st != 0 {
			return osErr("writing the keychain", st)
		}
		return nil
	case st != errSecItemNotFound:
		return osErr("looking up a keychain item", st)
	}
	clabel := C.CString(label)
	defer C.free(unsafe.Pointer(clabel))
	if st := C.kcAdd(kc, csvc, cacc, clabel, cdata, C.UInt32(len(data))); st != 0 {
		return osErr("writing the keychain", st)
	}
	return nil
}

func deleteItem(kc C.SecKeychainRef, svc, acc string) error {
	csvc, cacc := C.CString(svc), C.CString(acc)
	defer C.free(unsafe.Pointer(csvc))
	defer C.free(unsafe.Pointer(cacc))
	var item C.SecKeychainItemRef
	st := C.kcFind(kc, csvc, cacc, nil, nil, &item)
	if st == errSecItemNotFound {
		return nil
	}
	if st != 0 {
		return osErr("looking up a keychain item", st)
	}
	defer C.kcReleaseItem(item)
	if st := C.kcDelete(item); st != 0 {
		return osErr("deleting a keychain item", st)
	}
	return nil
}

// --- locking -------------------------------------------------------------

func lockedKC(kc C.SecKeychainRef) (bool, error) {
	var status C.SecKeychainStatus
	if st := C.kcStatus(kc, &status); st != 0 {
		return false, osErr("reading the keychain status", st)
	}
	return status&1 == 0, nil // kSecUnlockStateStatus = 1
}

// Locked reports whether the keyvault keychain is locked. It never asks.
func Locked() (bool, error) {
	kc, err := open()
	if err != nil {
		return false, err
	}
	defer release(kc)
	return lockedKC(kc)
}

// WithEntryLock serializes a multi-step edit without blocking readers, which
// can include the credential_process used to verify the staged value.
func WithEntryLock(ctx context.Context, name string, fn func() error) error {
	if err := CheckName(name); err != nil {
		return err
	}
	vault, err := filepath.EvalSymlinks(KeychainPath())
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoKeychain
	}
	if err != nil {
		return err
	}
	// Keep the lock beside the vault so replacement of the database file
	// does not change the lock identity.
	filename := fmt.Sprintf("%x.lock", sha256.Sum256([]byte(name)))
	path := filepath.Join(vault+".locks", filename)
	return filelock.With(ctx, []string{path}, fn)
}

// withFileLock runs fn while holding a lock shared by every keyvault process,
// so concurrent requests unlock the keychain (and ask for Touch ID) only
// once, and writes do not race.
func withFileLock(fn func() error) error {
	dir := os.Getenv("KEYVAULT_LOCK_DIR")
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return fn()
		}
		dir = filepath.Join(cache, "keyvault")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fn()
	}
	f, err := os.OpenFile(filepath.Join(dir, "keychain.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fn()
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fn()
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// ensureUnlocked unlocks a locked keychain with Touch ID when that is set up.
// Otherwise (or if Touch ID fails) it does nothing, and reading makes macOS
// ask for the keychain password as usual.
func ensureUnlocked(kc C.SecKeychainRef) {
	if locked, err := lockedKC(kc); err != nil || !locked {
		return
	}
	_ = withFileLock(func() error {
		if locked, err := lockedKC(kc); err != nil || !locked {
			return nil // another process unlocked it while we waited
		}
		store, err := openUnlockStore()
		if err != nil {
			return err
		}
		defer release(store)
		if ok, err := itemExists(store, unlockService, unlockAccount); err != nil || !ok {
			return err // Touch ID unlock not set up
		}
		if err := Authenticate("unlock the keyvault keychain"); err != nil {
			fmt.Fprintf(os.Stderr, "keyvault: Touch ID not used (%v); asking for the keychain password instead.\n", err)
			return err
		}
		pw, found, err := findItem(store, unlockService, unlockAccount)
		if err != nil || !found {
			return err
		}
		cpw := C.CBytes(pw)
		defer C.free(cpw)
		if st := C.kcUnlock(kc, cpw, C.UInt32(len(pw))); st != 0 {
			return osErr("unlocking the keychain", st)
		}
		return nil
	})
}

// unlockWith unlocks the keychain with its password.
func unlockWith(kc C.SecKeychainRef, password string) error {
	cpw := C.CBytes([]byte(password))
	defer C.free(cpw)
	if st := C.kcUnlock(kc, cpw, C.UInt32(len(password))); st != 0 {
		return errors.New("wrong password: the keyvault keychain did not unlock")
	}
	return nil
}

// --- the secret bundle ---------------------------------------------------

func loadBundle(kc C.SecKeychainRef) (map[string]string, error) {
	data, found, err := findItem(kc, Service, bundleAccount)
	if err != nil || !found {
		return map[string]string{}, err
	}
	b := map[string]string{}
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, errors.New("the keychain item is not in keyvault's format")
	}
	return b, nil
}

func saveBundle(kc C.SecKeychainRef, b map[string]string) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return putItem(kc, Service, bundleAccount, "keyvault secrets", data)
}

// Get reads a secret. A locked keychain is unlocked with Touch ID when set
// up, else macOS asks for the keychain password.
func Get(name string) (string, error) {
	if err := CheckName(name); err != nil {
		return "", err
	}
	kc, err := open()
	if err != nil {
		return "", err
	}
	defer release(kc)
	ensureUnlocked(kc)
	b, err := loadBundle(kc)
	if err != nil {
		return "", err
	}
	v, ok := b[name]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set stores or replaces a secret. Only this program is trusted to read it.
func Set(name, value string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	if value == "" {
		return errors.New("empty secret")
	}
	kc, err := open()
	if err != nil {
		return err
	}
	defer release(kc)
	ensureUnlocked(kc)
	err = withFileLock(func() error {
		b, err := loadBundle(kc)
		if err != nil {
			return err
		}
		b[name] = value
		return saveBundle(kc, b)
	})
	if err != nil {
		return err
	}
	if got, err := Get(name); err != nil || got != value {
		return fmt.Errorf("the secret could not be read back after writing it: %v", err)
	}
	return nil
}

// Delete removes a secret. A missing secret is not an error.
func Delete(name string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	kc, err := open()
	if err != nil {
		return err
	}
	defer release(kc)
	ensureUnlocked(kc)
	return withFileLock(func() error {
		b, err := loadBundle(kc)
		if err != nil {
			return err
		}
		if _, ok := b[name]; !ok {
			return nil
		}
		delete(b, name)
		return saveBundle(kc, b)
	})
}

// Names lists the secret names, sorted. Reading them needs the keychain
// unlocked like any read.
func Names() ([]string, error) {
	kc, err := open()
	if err != nil {
		return nil, err
	}
	defer release(kc)
	ensureUnlocked(kc)
	b, err := loadBundle(kc)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(b))
	for n := range b {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// --- Touch ID setup ------------------------------------------------------

// EnableTouchID stores the keyvault keychain's password in the login keychain
// (readable only by this program) after checking that it unlocks the
// keyvault keychain. The keychain is locked and unlocked to check it.
func EnableTouchID(password string) error {
	if password == "" {
		return errors.New("empty password")
	}
	if err := Authenticate("turn on Touch ID unlock for keyvault"); err != nil {
		return fmt.Errorf("Touch ID failed: %w", err)
	}
	kc, err := open()
	if err != nil {
		return err
	}
	defer release(kc)
	if st := C.kcLock(kc); st != 0 {
		return osErr("locking the keychain", st)
	}
	if err := unlockWith(kc, password); err != nil {
		return err
	}
	store, err := openUnlockStore()
	if err != nil {
		return err
	}
	defer release(store)
	return putItem(store, unlockService, unlockAccount, "keyvault: keychain password", []byte(password))
}

// DisableTouchID removes the stored password.
func DisableTouchID() error {
	store, err := openUnlockStore()
	if err != nil {
		return err
	}
	defer release(store)
	return deleteItem(store, unlockService, unlockAccount)
}

// TouchIDEnabled reports whether Touch ID unlock is set up. It never asks.
func TouchIDEnabled() (bool, error) {
	store, err := openUnlockStore()
	if err != nil {
		return false, err
	}
	defer release(store)
	return itemExists(store, unlockService, unlockAccount)
}
