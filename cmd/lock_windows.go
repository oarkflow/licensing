//go:build windows

package main

import (
	"fmt"
	"os"
)

// Windows fallback: exclusive-create lock file. A stale file after a crash
// must be removed manually (the error says so).
func acquireInstanceLock(lockPath string) (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("instance lock %s exists (another process running, or stale after crash — remove it if no server is running): %w", lockPath, err)
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	f.Close()
	return func() { _ = os.Remove(lockPath) }, nil
}
