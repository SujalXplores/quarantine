//go:build windows

package cas

// syncDir is a no-op on Windows: a directory handle opened through os.Open
// cannot be flushed, and the supported platforms for quarantine are Linux and
// macOS. Blob writes are still fsynced before the rename.
func syncDir(string) error { return nil }
