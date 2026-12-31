//go:build !windows

package rootkit

import (
	"errors"
	"syscall"
)

// alive probes a pid with signal 0. EPERM means it exists but belongs to
// someone else.
func alive(pid int) (ok, known bool) {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM), true
}
