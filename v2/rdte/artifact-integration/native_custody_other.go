//go:build !linux

package artifactintegration

import (
 "errors"
 "os"
)

var ErrCryptoCustodyBusy=errors.New("native_crypto_custody_busy")
var ErrCryptoCustodyUnsafe=errors.New("native_crypto_custody_unsupported")

// No silent unguarded fallback on an unqualified OS.
func acquireNativeCryptoCustody(path string)(*os.File,error){return nil,ErrCryptoCustodyUnsafe}
