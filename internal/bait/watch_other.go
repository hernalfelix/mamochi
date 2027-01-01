//go:build !linux

package bait

import (
	"errors"
	"os"
	"time"
)

// Other systems do not tell an ordinary program who opened a file. Mamochi
// looks at the last-read time instead: it sees that a bait was read, not by
// whom. Many Windows computers do not record that time at all, so Watch
// tests it first and says so rather than pretend to watch.

const baitPoll = 2 * time.Second

var errNoReadTimes = errors.New("this system does not record when files are read, so bait cannot work here yet")

// rewind sets the last-read time well before the last-write time, which
// makes the next read show up.
func rewind(path string) (time.Time, error) {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	if err := os.Chtimes(path, st.ModTime().Add(-48*time.Hour), st.ModTime()); err != nil {
		return time.Time{}, err
	}
	return readTime(path)
}

// Watch reports when one of the files is read until stop is closed.
func Watch(paths []string, stop <-chan struct{}) (<-chan Touch, error) {
	marks := map[string]time.Time{}
	var last error = errNoReadTimes
	for _, p := range paths {
		before, err := rewind(p)
		if err != nil {
			last = err
			continue
		}
		if _, err := os.ReadFile(p); err != nil {
			last = err
			continue
		}
		if after, err := readTime(p); err != nil || !after.After(before) {
			continue
		}
		if marks[p], err = rewind(p); err != nil {
			delete(marks, p)
		}
	}
	if len(marks) == 0 {
		return nil, last
	}
	out := make(chan Touch, 64)
	go func() {
		defer close(out)
		tick := time.NewTicker(baitPoll)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			for p, mark := range marks {
				now, err := readTime(p)
				if err != nil || !now.After(mark) {
					continue
				}
				select {
				case out <- Touch{Path: p, At: now}:
				default:
				}
				if m, err := rewind(p); err == nil {
					marks[p] = m
				} else {
					marks[p] = now
				}
			}
		}
	}()
	return out, nil
}
