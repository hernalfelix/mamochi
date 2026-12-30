//go:build !linux

package sensor

import "time"

// sensitiveOpen is not implemented on this OS yet: listing other
// processes' open files needs elevated, slow system calls here.
func sensitiveOpen([]Process, time.Duration) map[int32][]string { return nil }
