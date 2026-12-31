//go:build windows

package rootkit

func alive(int) (ok, known bool) { return false, false }
