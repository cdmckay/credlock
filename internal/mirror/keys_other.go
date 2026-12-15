//go:build !darwin

package mirror

import "errors"

// errUnsupported says what's missing: a keystore credlock can use here.
var errUnsupported = errors.New("the mirror keeps its key in the Mac's login keychain; on Linux it needs the Secret Service, which credlock can't use yet")

// SystemKeys is this system's keystore: none yet.
func SystemKeys() (Keys, error) { return nil, errUnsupported }
