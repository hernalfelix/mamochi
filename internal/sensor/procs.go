package sensor

import (
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

func processes() ([]Process, error) {
	ps, err := process.Processes()
	if err != nil {
		return nil, err
	}
	out := make([]Process, 0, len(ps))
	for _, p := range ps {
		name, _ := p.Name()
		exe, _ := p.Exe()
		user, _ := p.Username()
		cmd, _ := p.Cmdline()
		ppid, _ := p.Ppid()
		if len(cmd) > 500 {
			cmd = cmd[:500]
		}
		out = append(out, Process{PID: p.Pid, PPID: ppid, Name: name, Exe: exe, User: user, Cmdline: cmd})
	}
	return out, nil
}

func connections() ([]net.ConnectionStat, error) {
	return net.Connections("inet")
}

func exeOf(cache map[int32]string, pid int32) string {
	if pid <= 0 {
		return ""
	}
	if exe, ok := cache[pid]; ok {
		return exe
	}
	exe := ""
	if p, err := process.NewProcess(pid); err == nil {
		exe, _ = p.Exe()
	}
	cache[pid] = exe
	return exe
}

func listenersFrom(conns []net.ConnectionStat) []Listener {
	exes := map[int32]string{}
	seen := map[string]bool{}
	var out []Listener
	for _, c := range conns {
		if c.Status != "LISTEN" {
			continue
		}
		key := c.Laddr.IP + ":" + itoa(c.Laddr.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Listener{Addr: c.Laddr.IP, Port: c.Laddr.Port, PID: c.Pid, Exe: exeOf(exes, c.Pid)})
	}
	return out
}

func aiEgress(conns []net.ConnectionStat, ips map[string]string) []Egress {
	if len(ips) == 0 {
		return nil
	}
	exes := map[int32]string{}
	seen := map[string]bool{}
	var out []Egress
	for _, c := range conns {
		if c.Status != "ESTABLISHED" {
			continue
		}
		service, ok := ips[c.Raddr.IP]
		if !ok {
			continue
		}
		exe := exeOf(exes, c.Pid)
		key := exe + "|" + service
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Egress{PID: c.Pid, Exe: exe, Service: service, Remote: c.Raddr.IP + ":" + itoa(c.Raddr.Port)})
	}
	return out
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
