//go:build linux || darwin

package sensor

import "golang.org/x/sys/unix"

func getxattr(path, name string) string {
	buf := make([]byte, 4096)
	n, err := unix.Getxattr(path, name, buf)
	if err != nil || n <= 0 {
		return ""
	}
	return string(buf[:n])
}
