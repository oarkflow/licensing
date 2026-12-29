//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// acquireInstanceLock takes an exclusive non-blocking flock on lockPath so a
// second server process cannot open the same SQLite database (which would
// fork the audit chain and split in-process state). Set
// LICENSE_SERVER_ALLOW_MULTI_PROCESS=true to bypass (scheduler leases still
// prevent double billing runs, but audit/session state is per-process).
func acquireInstanceLock(lockPath string) (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another licensing-server process holds %s (set LICENSE_SERVER_ALLOW_MULTI_PROCESS=true only if you understand the audit/session implications): %w", lockPath, err)
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
