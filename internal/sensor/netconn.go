package sensor

import (
	"net/netip"

	"github.com/shirou/gopsutil/v4/net"
)

// Conn is an established connection between a local program and a public
// internet address.
type Conn struct {
	PID       int32  `json:"pid"`
	Exe       string `json:"exe,omitempty"`
	Remote    string `json:"remote"` // IP only
	Port      uint32 `json:"port"`
	LocalPort uint32 `json:"localPort"`
	Inbound   bool   `json:"inbound"` // the remote side connected to a port this device listens on
}

// MaxConns caps how many connections one snapshot keeps.
const MaxConns = 4000

// publicConns keeps established connections to public addresses.
func publicConns(conns []net.ConnectionStat) []Conn {
	listening := map[uint32]bool{}
	for _, c := range conns {
		if c.Status == "LISTEN" {
			listening[c.Laddr.Port] = true
		}
	}
	exes := map[int32]string{}
	seen := map[string]bool{}
	var out []Conn
	for _, c := range conns {
		if c.Status != "ESTABLISHED" || len(out) >= MaxConns {
			continue
		}
		ip, err := netip.ParseAddr(c.Raddr.IP)
		if err != nil || !IsPublic(ip) {
			continue
		}
		in := listening[c.Laddr.Port] && c.Laddr.Port < 32768
		key := ip.String() + "|" + itoa(c.Raddr.Port) + "|" + itoa(uint32(c.Pid))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Conn{PID: c.Pid, Exe: exeOf(exes, c.Pid), Remote: ip.Unmap().String(), Port: c.Raddr.Port, LocalPort: c.Laddr.Port, Inbound: in})
	}
	return out
}

// IsPublic reports whether ip is a routable internet address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsMulticast() && !ip.IsUnspecified() && !cgnat.Contains(ip)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
