package vault

import (
	"golang.org/x/sys/windows"
	"os"
	"strings"
)

func secureMode(os.FileMode) bool { return true }

// MoveFileEx does not add long-path prefixes itself. Apply the extended
// form only to absolute paths already normalized by Restore.
func nativePath(p string) string {
	if strings.HasPrefix(p, `\\?\`) {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(p, `\\`)
	}
	return `\\?\` + p
}
func noReplace(src, dst string) error {
	s, err := windows.UTF16PtrFromString(nativePath(src))
	if err != nil {
		return err
	}
	d, err := windows.UTF16PtrFromString(nativePath(dst))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(s, d, windows.MOVEFILE_WRITE_THROUGH)
}
func syncDirectory(string) error { return nil }
