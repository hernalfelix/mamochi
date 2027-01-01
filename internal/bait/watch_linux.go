package bait

import (
	"bytes"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"
)

// On Linux every bait file carries a write lease. When a program opens the
// file the kernel pauses it and tells us, so we can see exactly who it is
// before letting it continue. This needs no root rights.

type leased struct {
	path string
	f    *os.File
	held bool
}

// Watch reports every program that opens one of the files until stop is
// closed. The channel is closed when watching ends.
func Watch(paths []string, stop <-chan struct{}) (<-chan Touch, error) {
	var ls []*leased
	var last error
	for _, p := range paths {
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			last = err
			continue
		}
		if err := lease(f, unix.F_WRLCK); err != nil && err != unix.EAGAIN {
			f.Close()
			last = err
			continue
		} else {
			ls = append(ls, &leased{p, f, err == nil})
		}
	}
	if len(ls) == 0 {
		return nil, last
	}
	sig := make(chan os.Signal, 16)
	signal.Notify(sig, unix.SIGIO)
	out := make(chan Touch, 64)
	go func() {
		defer close(out)
		defer signal.Stop(sig)
		defer func() {
			for _, l := range ls {
				l.f.Close() // gives up the lease too
			}
		}()
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-sig:
			case <-tick.C:
			}
			for _, l := range ls {
				if !l.held {
					// Somebody still has it open; try again next time.
					l.held = lease(l.f, unix.F_WRLCK) == nil
					continue
				}
				if got, err := unix.FcntlInt(l.f.Fd(), unix.F_GETLEASE, 0); err == nil && got == unix.F_WRLCK {
					continue
				}
				for _, t := range l.caught() {
					select {
					case out <- t:
					default: // nobody is listening; never block the other program
					}
				}
			}
		}
	}()
	return out, nil
}

func lease(f *os.File, kind int) error {
	_, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, kind)
	return err
}

// caught identifies who is paused on the file, then lets them go.
func (l *leased) caught() []Touch {
	now := time.Now()
	// The kernel tells us a moment before the other program is fully
	// paused, longer on a busy computer, so look more than once.
	before := map[waiter]string{}
	seen := map[waiter]Touch{}
	for try := 0; try < 40 && (try < 2 || len(before) == 0); try++ {
		if try > 0 {
			time.Sleep(time.Duration(min(try*2, 15)) * time.Millisecond)
		}
		for _, w := range waiters() {
			if _, ok := before[w]; ok {
				continue
			}
			before[w] = w.reads()
			if int(w.pid) != os.Getpid() {
				seen[w] = describe(w.pid)
			}
		}
	}
	_ = lease(l.f, unix.F_UNLCK)
	l.held = false
	// Programs may be paused on other bait files too. Only the ones that
	// were waiting for this one can now hold it, read on or exit. Whether
	// they still look paused proves nothing: looking at a thread can wake it
	// for a moment, and a stealer may be paused on the next bait already.
	var out, sure []Touch
	self := false
	for try := 0; try < 40 && len(out) == 0 && !self && len(before) > 0; try++ {
		time.Sleep(3 * time.Millisecond)
		for w, n := range before {
			holds := w.holds(l.path)
			if w.reads() == n && !holds {
				continue
			}
			delete(before, w)
			if int(w.pid) == os.Getpid() {
				self = true
				continue
			}
			t := seen[w]
			t.Path, t.At = l.path, now
			if holds || t.names(l.path) {
				sure = append(sure, t)
			}
			out = append(out, t)
		}
	}
	if len(sure) > 0 {
		return sure
	}
	if len(out) > 1 {
		// Another program with its own file leases let somebody go at the
		// same moment. Better no name than the wrong one.
		return []Touch{{Path: l.path, At: now}}
	}
	if len(out) == 0 && !self && len(before) == 1 {
		for w := range before { // opened and closed it without reading
			t := seen[w]
			t.Path, t.At = l.path, now
			return []Touch{t}
		}
	}
	if len(out) == 0 && !self {
		// It belongs to another user, or did not wait.
		out = append(out, Touch{Path: l.path, At: now})
	}
	return out
}

// names tells whether the command line mentions the file.
func (t Touch) names(path string) bool {
	for _, a := range t.Args {
		if strings.Contains(a, path) {
			return true
		}
	}
	return false
}

type waiter struct {
	pid int32
	tid string
}

func (w waiter) read(name string) []byte {
	b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(int(w.pid)), "task", w.tid, name))
	return b
}

func (w waiter) paused() bool { return bytes.Contains(w.read("wchan"), []byte("break_lease")) }

// reads is how many read calls the thread made so far; it is empty once the
// thread is gone.
func (w waiter) reads() string {
	for _, line := range strings.Split(string(w.read("io")), "\n") {
		if strings.HasPrefix(line, "syscr:") {
			return line
		}
	}
	return ""
}

func (w waiter) holds(path string) bool {
	dir := filepath.Join("/proc", strconv.Itoa(int(w.pid)), "fd")
	fds, _ := os.ReadDir(dir)
	for _, fd := range fds {
		if to, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && to == path {
			return true
		}
	}
	return false
}

func waiters() []waiter {
	var out []waiter
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		tasks, _ := os.ReadDir(filepath.Join("/proc", p.Name(), "task"))
		for _, t := range tasks {
			if w := (waiter{int32(pid), t.Name()}); w.paused() {
				out = append(out, w)
			}
		}
	}
	return out
}

func describe(pid int32) Touch {
	t := Touch{PID: pid}
	p, err := process.NewProcess(pid)
	if err != nil {
		return t
	}
	t.Exe, _ = p.Exe()
	t.Args, _ = p.CmdlineSlice()
	t.Started, _ = p.CreateTime()
	for i := 0; i < 8; i++ {
		ppid, err := p.Ppid()
		if err != nil || ppid <= 1 {
			break
		}
		if p, err = process.NewProcess(ppid); err != nil {
			break
		}
		name, _ := p.Name()
		exe, _ := p.Exe()
		cmd, _ := p.Cmdline()
		t.Parents = append(t.Parents, Proc{name, exe, cmd})
	}
	return t
}
