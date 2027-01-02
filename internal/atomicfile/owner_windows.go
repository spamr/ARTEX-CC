package atomicfile

import "os"

// keepModeAndOwner does nothing: on Windows f inherits its access from the
// directory, as old did.
func keepModeAndOwner(*os.File, os.FileInfo) error { return nil }
