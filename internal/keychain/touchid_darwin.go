//go:build darwin && cgo

package keychain

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework LocalAuthentication -framework Foundation
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdlib.h>
#include <string.h>

// laAuthenticate shows the system Touch ID / Apple Watch prompt and waits
// for the answer. It returns 0 on success; otherwise *msg (malloc'ed)
// explains why.
static int laAuthenticate(const char *reason, char **msg) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		LAPolicy policy = LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch;
		NSError *err = nil;
		if (![ctx canEvaluatePolicy:policy error:&err]) {
			*msg = strdup(err ? err.localizedDescription.UTF8String : "Touch ID is not available");
			return -1;
		}
		__block int ok = 0;
		__block char *fail = NULL;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		[ctx evaluatePolicy:policy
		    localizedReason:[NSString stringWithUTF8String:reason]
		              reply:^(BOOL success, NSError *e) {
			ok = success ? 1 : 0;
			if (!success) fail = strdup(e ? e.localizedDescription.UTF8String : "cancelled");
			dispatch_semaphore_signal(done);
		}];
		dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
		if (!ok) {
			*msg = fail;
			return -2;
		}
		return 0;
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// touchID asks the user to confirm with Touch ID or Apple Watch.
func touchID(reason string) error {
	creason := C.CString(reason)
	defer C.free(unsafe.Pointer(creason))
	var msg *C.char
	if C.laAuthenticate(creason, &msg) != 0 {
		text := "Touch ID failed"
		if msg != nil {
			text = C.GoString(msg)
			C.free(unsafe.Pointer(msg))
		}
		return errors.New(text)
	}
	return nil
}
