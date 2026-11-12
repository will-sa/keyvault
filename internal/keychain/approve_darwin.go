//go:build darwin && cgo

package keychain

/*
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Exported by Security.framework (SecKeychainItemPriv.h), not in public headers.
extern OSStatus SecKeychainItemSetAccessWithPassword(SecKeychainItemRef itemRef,
	SecAccessRef accessRef, UInt32 passwordLength, const void *password);
// Exported by Security.framework (SecTrustedApplicationPriv.h).
extern OSStatus SecTrustedApplicationCopyRequirement(SecTrustedApplicationRef appRef,
	SecRequirementRef *requirement);

// selfCDHash writes this program's code-directory hash as 40 hex digits.
static OSStatus selfCDHash(char out[41]) {
	SecCodeRef code = NULL;
	OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &code);
	if (st) return st;
	SecStaticCodeRef sc = NULL;
	st = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &sc);
	CFRelease(code);
	if (st) return st;
	CFDictionaryRef info = NULL;
	st = SecCodeCopySigningInformation(sc, kSecCSDefaultFlags, &info);
	CFRelease(sc);
	if (st) return st;
	CFDataRef u = CFDictionaryGetValue(info, kSecCodeInfoUnique);
	if (!u || CFDataGetLength(u) < 20) { CFRelease(info); return errSecParam; }
	const UInt8 *b = CFDataGetBytePtr(u);
	for (int i = 0; i < 20; i++) sprintf(out + 2*i, "%02x", b[i]);
	out[40] = 0;
	CFRelease(info);
	return 0;
}

static CFStringRef hexOf(CFDataRef d) {
	CFIndex n = CFDataGetLength(d);
	const UInt8 *b = CFDataGetBytePtr(d);
	char *s = malloc(2*n + 1);
	for (CFIndex i = 0; i < n; i++) sprintf(s + 2*i, "%02x", b[i]);
	s[2*n] = 0;
	CFStringRef r = CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
	free(s);
	return r;
}

static CFDataRef dataOfHex(CFStringRef h) {
	CFIndex len = CFStringGetLength(h);
	char *s = malloc(len + 1);
	if (!CFStringGetCString(h, s, len + 1, kCFStringEncodingUTF8)) { free(s); return NULL; }
	CFIndex n = len / 2;
	UInt8 *b = malloc(n);
	for (CFIndex i = 0; i < n; i++) { unsigned v; sscanf(s + 2*i, "%2x", &v); b[i] = (UInt8)v; }
	CFDataRef d = CFDataCreate(NULL, b, n);
	free(s); free(b);
	return d;
}

// selfRequirement returns this program's designated requirement as text,
// e.g. `cdhash H"..."` for an unsigned build. The caller frees it.
static char *selfRequirement(void) {
	SecCodeRef code = NULL;
	if (SecCodeCopySelf(kSecCSDefaultFlags, &code)) return NULL;
	SecRequirementRef req = NULL;
	OSStatus st = SecCodeCopyDesignatedRequirement(code, kSecCSDefaultFlags, &req);
	CFRelease(code);
	if (st) return NULL;
	CFStringRef text = NULL;
	st = SecRequirementCopyString(req, kSecCSDefaultFlags, &text);
	CFRelease(req);
	if (st || !text) return NULL;
	CFIndex n = CFStringGetMaximumSizeForEncoding(CFStringGetLength(text), kCFStringEncodingUTF8) + 1;
	char *buf = malloc(n);
	if (!CFStringGetCString(text, buf, n, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(text);
	return buf;
}

// decryptTrusts reports (1/0) whether the item's decrypt rules allow a
// program with requirement req without asking: a rule open to any program,
// or one listing a program with that requirement. -1 on error.
static int decryptTrusts(SecKeychainItemRef item, const char *req) {
	SecAccessRef access = NULL;
	if (SecKeychainItemCopyAccess(item, &access)) return -1;
	CFArrayRef dec = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
	int ok = (dec && CFArrayGetCount(dec) > 0) ? 0 : 1;
	CFStringRef want = CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8);
	for (CFIndex i = 0; dec && i < CFArrayGetCount(dec) && !ok; i++) {
		SecACLRef d = (SecACLRef)CFArrayGetValueAtIndex(dec, i);
		CFArrayRef apps = NULL; CFStringRef desc = NULL; SecKeychainPromptSelector sel = 0;
		if (SecACLCopyContents(d, &apps, &desc, &sel) != 0) continue;
		if (!apps) ok = 1;
		for (CFIndex j = 0; apps && j < CFArrayGetCount(apps) && !ok; j++) {
			SecTrustedApplicationRef app = (SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, j);
			SecRequirementRef r = NULL;
			if (SecTrustedApplicationCopyRequirement(app, &r) == 0 && r) {
				CFStringRef t = NULL;
				if (SecRequirementCopyString(r, kSecCSDefaultFlags, &t) == 0 && t) {
					if (CFStringCompare(t, want, 0) == kCFCompareEqualTo) ok = 1;
					CFRelease(t);
				}
				CFRelease(r);
			}
		}
		if (apps) CFRelease(apps);
		if (desc) CFRelease(desc);
	}
	CFRelease(want);
	if (dec) CFRelease(dec);
	CFRelease(access);
	return ok;
}

// approveItem adds partition to the item's partition list (the programs
// allowed without asking), authorised by the keychain password.
static OSStatus approveItem(SecKeychainItemRef item, const char *partition, const char *req, const void *pw, UInt32 pwlen) {
	int changed = 0;
	SecAccessRef access = NULL;
	OSStatus st = SecKeychainItemCopyAccess(item, &access);
	if (st) return st;

	// 1. Partition list (present on items written by signed programs).
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
	if (acls && CFArrayGetCount(acls) > 0) {
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, 0);
		CFArrayRef apps = NULL; CFStringRef desc = NULL; SecKeychainPromptSelector sel = 0;
		st = SecACLCopyContents(acl, &apps, &desc, &sel);
		if (st == 0) {
			CFMutableArrayRef parts = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
			if (desc) {
				CFDataRef raw = dataOfHex(desc);
				if (raw) {
					CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, raw, kCFPropertyListImmutable, NULL, NULL);
					if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) {
						CFArrayRef old = CFDictionaryGetValue(pl, CFSTR("Partitions"));
						if (old) CFArrayAppendArray(parts, old, CFRangeMake(0, CFArrayGetCount(old)));
					}
					if (pl) CFRelease(pl);
					CFRelease(raw);
				}
			}
			CFStringRef want = CFStringCreateWithCString(NULL, partition, kCFStringEncodingUTF8);
			if (!CFArrayContainsValue(parts, CFRangeMake(0, CFArrayGetCount(parts)), want)) {
				CFArrayAppendValue(parts, want);
				changed = 1;
			}
			const void *k[] = { CFSTR("Partitions") };
			const void *v[] = { parts };
			CFDictionaryRef dict = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			CFDataRef xml = CFPropertyListCreateData(NULL, dict, kCFPropertyListXMLFormat_v1_0, 0, NULL);
			CFStringRef newDesc = hexOf(xml);
			st = SecACLSetContents(acl, apps, newDesc, sel);
			CFRelease(newDesc); CFRelease(xml); CFRelease(dict); CFRelease(want); CFRelease(parts);
			if (apps) CFRelease(apps);
			if (desc) CFRelease(desc);
		}
	}
	if (acls) CFRelease(acls);

	// 2. Decrypt rules: trust this program when they do not already (signed
	// builds match by certificate; unsigned ones only by their code hash).
	if (st == 0 && decryptTrusts(item, req) == 0) {
		changed = 1;
		SecTrustedApplicationRef self = NULL;
		st = SecTrustedApplicationCreateFromPath(NULL, &self);
		if (st == 0) {
			CFArrayRef dec = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
			for (CFIndex i = 0; dec && i < CFArrayGetCount(dec) && st == 0; i++) {
				SecACLRef d = (SecACLRef)CFArrayGetValueAtIndex(dec, i);
				CFArrayRef dApps = NULL; CFStringRef dDesc = NULL; SecKeychainPromptSelector dSel = 0;
				if (SecACLCopyContents(d, &dApps, &dDesc, &dSel) != 0) continue;
				if (dApps) { // NULL means any application: leave it
					CFArrayRef only = CFArrayCreate(NULL, (const void **)&self, 1, &kCFTypeArrayCallBacks);
					st = SecACLSetContents(d, only, dDesc, dSel);
					CFRelease(only);
					CFRelease(dApps);
				}
				if (dDesc) CFRelease(dDesc);
			}
			if (dec) CFRelease(dec);
			CFRelease(self);
		}
	}

	if (st == 0 && changed) st = SecKeychainItemSetAccessWithPassword(item, access, pwlen, pw);
	CFRelease(access);
	return st;
}

// partitionHas reports (1/0) whether the item's partition list contains
// partition, or 1 when the item has no partition list. It reads only the
// access settings, never the secret, so it never asks the user.
static int partitionHas(SecKeychainItemRef item, const char *partition) {
	SecAccessRef access = NULL;
	if (SecKeychainItemCopyAccess(item, &access)) return -1;
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
	int has = 1;
	if (acls && CFArrayGetCount(acls) > 0) {
		has = 0;
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, 0);
		CFArrayRef apps = NULL; CFStringRef desc = NULL; SecKeychainPromptSelector sel = 0;
		if (SecACLCopyContents(acl, &apps, &desc, &sel) == 0 && desc) {
			CFDataRef raw = dataOfHex(desc);
			if (raw) {
				CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, raw, kCFPropertyListImmutable, NULL, NULL);
				if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) {
					CFArrayRef parts = CFDictionaryGetValue(pl, CFSTR("Partitions"));
					CFStringRef want = CFStringCreateWithCString(NULL, partition, kCFStringEncodingUTF8);
					if (parts && CFArrayContainsValue(parts, CFRangeMake(0, CFArrayGetCount(parts)), want)) has = 1;
					CFRelease(want);
				}
				if (pl) CFRelease(pl);
				CFRelease(raw);
			}
		}
		if (apps) CFRelease(apps);
		if (desc) CFRelease(desc);
	}
	if (acls) CFRelease(acls);
	CFRelease(access);
	return has;
}

// copyItems returns every generic password of service svc in kc.
static OSStatus copyItems(SecKeychainRef kc, const char *svc, CFArrayRef *out) {
	CFStringRef s = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	CFArrayRef list = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
	const void *keys[] = { kSecClass, kSecAttrService, kSecMatchSearchList, kSecMatchLimit, kSecReturnRef };
	const void *vals[] = { kSecClassGenericPassword, s, list, kSecMatchLimitAll, kCFBooleanTrue };
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFTypeRef r = NULL;
	OSStatus st = SecItemCopyMatching(q, &r);
	CFRelease(q); CFRelease(list); CFRelease(s);
	if (st == 0) *out = (CFArrayRef)r;
	return st;
}

static CFIndex arrayCount(CFArrayRef a) { return CFArrayGetCount(a); }
static SecKeychainItemRef arrayItem(CFArrayRef a, CFIndex i) { return (SecKeychainItemRef)CFArrayGetValueAtIndex(a, i); }
static void releaseArray(CFArrayRef a) { if (a) CFRelease(a); }
*/
import "C"

import (
	"errors"
	"unsafe"
)

// SelfFingerprint is this program's code hash as keychain partition lists
// record it, e.g. "cdhash:363f...".
func SelfFingerprint() (string, error) {
	var buf [41]C.char
	if st := C.selfCDHash(&buf[0]); st != 0 {
		return "", osErr("reading this program's signature", st)
	}
	return "cdhash:" + C.GoString(&buf[0]), nil
}

// Approved reports whether this build may read every secret without
// asking. It never asks the user.
func Approved() (bool, error) {
	fp, err := SelfFingerprint()
	if err != nil {
		return false, err
	}
	kc, err := open()
	if err != nil {
		return false, err
	}
	defer release(kc)
	csvc := C.CString(Service)
	defer C.free(unsafe.Pointer(csvc))
	var items C.CFArrayRef
	st := C.copyItems(kc, csvc, &items)
	if st == errSecItemNotFound {
		return true, nil
	}
	if st != 0 {
		return false, osErr("listing keychain items", st)
	}
	defer C.releaseArray(items)
	cfp := C.CString(fp)
	defer C.free(unsafe.Pointer(cfp))
	creq := C.selfRequirement()
	if creq == nil {
		return false, errors.New("reading this program's signing requirement failed")
	}
	defer C.free(unsafe.Pointer(creq))
	for i := 0; i < int(C.arrayCount(items)); i++ {
		item := C.arrayItem(items, C.CFIndex(i))
		for _, r := range []C.int{C.partitionHas(item, cfp), C.decryptTrusts(item, creq)} {
			switch r {
			case 0:
				return false, nil
			case -1:
				return false, errors.New("reading an item's access settings failed")
			}
		}
	}
	return true, nil
}

// ApproveSelf lets this build read every key in the dedicated keychain
// without asking, using the keychain password. A rebuilt program has a new
// fingerprint; this replaces one prompt per item. It returns the number of
// items updated.
func ApproveSelf(password string) (int, error) {
	if password == "" {
		return 0, errors.New("empty password")
	}
	fp, err := SelfFingerprint()
	if err != nil {
		return 0, err
	}
	kc, err := open()
	if err != nil {
		return 0, err
	}
	defer release(kc)
	if err := unlockWith(kc, password); err != nil {
		return 0, err
	}
	cpw := C.CBytes([]byte(password))
	defer C.free(cpw)
	csvc := C.CString(Service)
	defer C.free(unsafe.Pointer(csvc))
	var items C.CFArrayRef
	st := C.copyItems(kc, csvc, &items)
	if st == errSecItemNotFound {
		return 0, nil
	}
	if st != 0 {
		return 0, osErr("listing keychain items", st)
	}
	defer C.releaseArray(items)
	cfp := C.CString(fp)
	defer C.free(unsafe.Pointer(cfp))
	creq := C.selfRequirement()
	if creq == nil {
		return 0, errors.New("reading this program's signing requirement failed")
	}
	defer C.free(unsafe.Pointer(creq))
	n := int(C.arrayCount(items))
	for i := 0; i < n; i++ {
		if st := C.approveItem(C.arrayItem(items, C.CFIndex(i)), cfp, creq, cpw, C.UInt32(len(password))); st != 0 {
			if st == -25293 {
				return i, errors.New("macOS does not let an unsigned build of keyvault be approved with the password; read a secret and choose Always Allow in the dialog instead (signed builds avoid this)")
			}
			return i, osErr("changing an item's access settings", st)
		}
	}
	return n, nil
}
