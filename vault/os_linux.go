package vault

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func secureMode(mode os.FileMode) bool { return mode.Perm()&0077 == 0 }
func noReplace(src, dst string) error {
	return unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
}
func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
