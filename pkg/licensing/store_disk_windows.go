//go:build windows

package licensing

import "errors"

// diskFreeBytes is not implemented on Windows; readiness falls back to ping.
func diskFreeBytes(dir string) (uint64, error) {
	return 0, errors.New("disk free space check not supported on windows")
}
