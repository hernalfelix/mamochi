package sensor

import (
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// sensitiveOpen finds processes holding credential or wallet files open,
// by reading /proc/<pid>/fd. It stops after budget so a busy machine never
// slows the scan down much.
func sensitiveOpen(procs []Process, budget time.Duration) map[int32][]string {
	out := map[int32][]string{}
	deadline := time.Now().Add(budget)
	for _, p := range procs {
		if time.Now().After(deadline) {
			break
		}
		if p.PID <= 2 || ExpectedOwner(p.Exe) {
			continue
		}
		dir := "/proc/" + strconv.Itoa(int(p.PID)) + "/fd"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || len(target) == 0 || target[0] != '/' {
				continue
			}
			if IsSensitive(target) {
				out[p.PID] = append(out[p.PID], target)
				if len(out[p.PID]) >= 10 {
					break
				}
			}
		}
	}
	return out
}
