package agent

import (
	"net"
	"strings"
)

func netFacts() map[string]any {
	var ips, macs []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "veth") || strings.HasPrefix(i.Name, "utun") || strings.HasPrefix(i.Name, "awdl") || strings.HasPrefix(i.Name, "llw") {
			continue
		}
		if m := i.HardwareAddr.String(); m != "" {
			macs = append(macs, m)
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP.String())
			}
		}
	}
	return map[string]any{"addresses": ips, "mac_addresses": macs}
}
