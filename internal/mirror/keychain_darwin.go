package mirror

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

// login_keychain opens the login keychain of the user credlock runs as, at
// the path the user database gives. Never by HOME, the default keychain or
// the search list: any program running as that user can point those at a
// keychain whose password it knows, and read or plant the key there. A login
// keychain that isn't there is an error, never a fallback.
static OSStatus login_keychain(SecKeychainRef *kc) {
	*kc = NULL;
	struct passwd pw, *found = NULL;
	char buf[4096];
	if (getpwuid_r(getuid(), &pw, buf, sizeof buf, &found) != 0 || !found || !pw.pw_dir) return errSecNoSuchKeychain;
	char path[PATH_MAX];
	if (snprintf(path, sizeof path, "%s/Library/Keychains/login.keychain-db", pw.pw_dir) >= (int)sizeof path) return errSecParam;
	OSStatus st = SecKeychainOpen(path, kc);
	if (st) return st;
	SecKeychainStatus status = 0;
	st = SecKeychainGetStatus(*kc, &status);
	if (st) {
		CFRelease(*kc);
		*kc = NULL;
	}
	return st;
}

// query names the item, in the login keychain alone: as the keychain to add
// it to when adding, or as the only one searched.
static OSStatus query(const char *service, const char *account, int adding, CFMutableDictionaryRef *out) {
	*out = NULL;
	SecKeychainRef kc = NULL;
	OSStatus st = login_keychain(&kc);
	if (st) return st;
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFRelease(s);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(a);
	if (adding) {
		CFDictionarySetValue(q, kSecUseKeychain, kc);
	} else {
		CFArrayRef list = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
		CFDictionarySetValue(q, kSecMatchSearchList, list);
		CFRelease(list);
	}
	CFRelease(kc);
	*out = q;
	return errSecSuccess;
}

// kc_read copies the item's data into out, which holds cap bytes. It never
// shows a dialog: a read that would need one fails instead.
static OSStatus kc_read(const char *service, const char *account, unsigned char *out, long cap, long *n) {
	SecKeychainSetUserInteractionAllowed(false);
	*n = 0;
	CFMutableDictionaryRef q = NULL;
	OSStatus st = query(service, account, 0, &q);
	if (st) return st;
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFDictionarySetValue(q, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
	CFTypeRef found = NULL;
	st = SecItemCopyMatching(q, &found);
	CFRelease(q);
	if (st == errSecSuccess && found) {
		CFDataRef d = (CFDataRef)found;
		*n = CFDataGetLength(d);
		if (*n <= cap) memcpy(out, CFDataGetBytePtr(d), *n);
		CFRelease(found);
	}
	return st;
}

// kc_update changes the item's data in place.
static OSStatus kc_update(const char *service, const char *account, const unsigned char *data, long n) {
	SecKeychainSetUserInteractionAllowed(false);
	CFMutableDictionaryRef q = NULL;
	OSStatus st = query(service, account, 0, &q);
	if (st) return st;
	CFDataRef d = CFDataCreate(NULL, data, n);
	CFMutableDictionaryRef change = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(change, kSecValueData, d);
	st = SecItemUpdate(q, change);
	CFRelease(change);
	CFRelease(q);
	CFRelease(d);
	return st;
}

// kc_add_open adds the item open to any application, so its partition list
// alone decides who reads it: the build that last wrote it, without asking.
// Any other build is refused, or would be asked for the keychain's password,
// which credlock never lets happen. An item that lists trusted applications
// instead can't be deleted by another build, so an upgrade couldn't replace
// it.
static OSStatus kc_add_open(const char *service, const char *account, const unsigned char *data, long n) {
	SecKeychainSetUserInteractionAllowed(false);
	SecAccessRef access = NULL;
	OSStatus st = SecAccessCreate(CFSTR("credlock mirror key"), NULL, &access);
	if (st) return st;
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
	if (acls) {
		for (CFIndex i = 0; i < CFArrayGetCount(acls) && st == errSecSuccess; i++) {
			SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
			CFArrayRef apps = NULL;
			CFStringRef desc = NULL;
			SecKeychainPromptSelector sel = 0;
			st = SecACLCopyContents(acl, &apps, &desc, &sel);
			if (st == errSecSuccess) st = SecACLSetContents(acl, NULL, desc, sel);
			if (apps) CFRelease(apps);
			if (desc) CFRelease(desc);
		}
		CFRelease(acls);
	}
	CFMutableDictionaryRef q = NULL;
	if (st == errSecSuccess) st = query(service, account, 1, &q);
	if (st == errSecSuccess) {
		CFDataRef d = CFDataCreate(NULL, data, n);
		CFDictionarySetValue(q, kSecValueData, d);
		CFDictionarySetValue(q, kSecAttrLabel, CFSTR("credlock mirror key"));
		CFDictionarySetValue(q, kSecAttrAccess, access);
		st = SecItemAdd(q, NULL);
		CFRelease(q);
		CFRelease(d);
	}
	CFRelease(access);
	return st;
}

static OSStatus kc_delete(const char *service, const char *account) {
	SecKeychainSetUserInteractionAllowed(false);
	CFMutableDictionaryRef q = NULL;
	OSStatus st = query(service, account, 0, &q);
	if (st) return st;
	st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

static char *kc_message(OSStatus st) {
	CFStringRef s = SecCopyErrorMessageString(st, NULL);
	if (!s) return NULL;
	char buf[512];
	if (!CFStringGetCString(s, buf, sizeof buf, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(s);
	return strdup(buf);
}
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"
)

// The key's item in the login keychain, found there alone: never through the
// default keychain or the search list, which any program running as you can
// change. Another program running as you can see these names, delete the item
// and write one in its place, but never get credlock to use what it wrote:
// the item is readable without a dialog only by the build that last wrote it,
// and credlock never reads it with one.
const (
	keychainService = "credlock mirror"
	keychainAccount = "key"
)

// Status codes from Security.framework.
const (
	errSecItemNotFound          = -25300
	errSecAuthFailed            = -25293
	errSecInteractionNotAllowed = -25308
	errSecInvalidOwnerEdit      = -25244
)

// Keychain keeps the key in the login keychain.
type Keychain struct {
	// Service and Account name the item; empty for credlock's own. Tests use
	// names of their own.
	Service, Account string
}

// SystemKeys is this system's keystore.
func SystemKeys() (Keys, error) { return Keychain{}, nil }

func (k Keychain) names() (*C.char, *C.char) {
	service, account := k.Service, k.Account
	if service == "" {
		service, account = keychainService, keychainAccount
	}
	return C.CString(service), C.CString(account)
}

// Load reads the key, never asking. An item this build can't read silently
// is ErrOtherBuild: another build of credlock wrote it, or another program.
func (k Keychain) Load() (Key, error) {
	data, st := k.read()
	switch st {
	case 0:
		return decodeKey(data)
	case errSecItemNotFound:
		return Key{}, ErrNoKey
	case errSecAuthFailed:
		return Key{}, ErrOtherBuild
	case errSecInteractionNotAllowed:
		return Key{}, ErrKeystoreLocked
	}
	return Key{}, keychainError("reading the mirror's key from the login keychain", st)
}

func (k Keychain) read() ([]byte, C.OSStatus) {
	service, account := k.names()
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(account))
	buf := make([]byte, 64)
	var n C.long
	st := C.kc_read(service, account, (*C.uchar)(unsafe.Pointer(&buf[0])), C.long(len(buf)), &n)
	if st != 0 {
		return nil, st
	}
	if int(n) > len(buf) {
		return buf[:0], 0 // too long to be a key: decodeKey says so
	}
	return buf[:n], 0
}

// Save writes the key over the one this build loaded. An item that has gone
// since is ErrNoKey, never added again: the key has already sealed the file,
// so it goes nowhere but the item it came from, and the copies count as lost.
func (k Keychain) Save(key Key) error {
	service, account := k.names()
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(account))
	data := encodeKey(key)
	switch st := C.kc_update(service, account, (*C.uchar)(unsafe.Pointer(&data[0])), C.long(len(data))); st {
	case 0:
		return nil
	case errSecItemNotFound:
		return ErrNoKey
	case errSecInteractionNotAllowed:
		return ErrKeystoreLocked
	default:
		return keychainError("storing the mirror's key in the login keychain", st)
	}
}

// Replace deletes whatever item has the key's name and adds a new one, then
// reads it back: credlock seals only with a key it made and can read.
func (k Keychain) Replace(key Key) error {
	if err := k.Delete(); err != nil {
		return err
	}
	service, account := k.names()
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(account))
	data := encodeKey(key)
	if st := C.kc_add_open(service, account, (*C.uchar)(unsafe.Pointer(&data[0])), C.long(len(data))); st != 0 {
		return keychainError("storing a new mirror key in the login keychain", st)
	}
	got, err := k.Load()
	if err != nil {
		return fmt.Errorf("reading back the new mirror key: %w", err)
	}
	if got != key {
		return errors.New("the new mirror key reads back differently from what credlock stored, so credlock won't use it")
	}
	return nil
}

// Delete removes the key. Any program running as you can remove credlock's,
// which loses the copies and reveals nothing. One that another program made
// in its place may be its alone to remove.
func (k Keychain) Delete() error {
	service, account := k.names()
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(account))
	switch st := C.kc_delete(service, account); st {
	case 0, errSecItemNotFound:
		return nil
	case errSecInteractionNotAllowed:
		return ErrKeystoreLocked
	case errSecInvalidOwnerEdit:
		return errors.New("the login keychain's \"credlock mirror\" item wasn't made by credlock, and only the program that made it may remove it: " +
			"delete it in Keychain Access, then try again")
	default:
		return keychainError("deleting the mirror's key from the login keychain", st)
	}
}

// keychainErr is a Security.framework failure, with its status.
type keychainErr struct {
	doing  string
	status int
}

func (e *keychainErr) Error() string {
	msg := C.kc_message(C.OSStatus(e.status))
	if msg == nil {
		return fmt.Sprintf("%s: error %d", e.doing, e.status)
	}
	defer C.free(unsafe.Pointer(msg))
	return fmt.Sprintf("%s: %s (%d)", e.doing, C.GoString(msg), e.status)
}

func keychainError(doing string, st C.OSStatus) error {
	return &keychainErr{doing: doing, status: int(st)}
}

func encodeKey(k Key) []byte {
	data := make([]byte, 40)
	copy(data, k.Secret[:])
	binary.BigEndian.PutUint64(data[32:], k.Counter)
	return data
}

func decodeKey(data []byte) (Key, error) {
	var k Key
	if len(data) != 40 {
		// Readable, but not a key credlock wrote: treat it as another's,
		// so the next save replaces it.
		return k, ErrOtherBuild
	}
	copy(k.Secret[:], data)
	k.Counter = binary.BigEndian.Uint64(data[32:])
	return k, nil
}
