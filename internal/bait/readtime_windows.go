package bait

import (
	"os"
	"syscall"
	"time"
)

func readTime(path string) (time.Time, error) {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, st.Sys().(*syscall.Win32FileAttributeData).LastAccessTime.Nanoseconds()), nil
}
