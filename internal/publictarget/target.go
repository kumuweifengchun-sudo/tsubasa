// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package publictarget checks resolved relay and subscription destinations.
package publictarget

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

var (
	sharedNet     = netip.MustParsePrefix("100.64.0.0/10")
	benchNet      = netip.MustParsePrefix("198.18.0.0/15")
	reservedV4Net = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellNet  = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalNet = netip.MustParsePrefix("64:ff9b:1::/48")
)

// Allowed reports whether a destination is public and does not belong to this host.
func Allowed(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() ||
		sharedNet.Contains(a) || benchNet.Contains(a) || reservedV4Net.Contains(a) ||
		nat64WellNet.Contains(a) || nat64LocalNet.Contains(a) || isHostInterfaceIP(a) {
		return false
	}
	return true
}

var (
	hostIPsMu    sync.Mutex
	hostIPsAt    time.Time
	hostIPsCache map[netip.Addr]struct{}
)

func isHostInterfaceIP(a netip.Addr) bool {
	now := time.Now()
	hostIPsMu.Lock()
	if hostIPsCache == nil || now.Sub(hostIPsAt) > 30*time.Second {
		m := make(map[netip.Addr]struct{})
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, ifa := range addrs {
				switch v := ifa.(type) {
				case *net.IPNet:
					if ip, ok := netip.AddrFromSlice(v.IP); ok {
						m[ip.Unmap()] = struct{}{}
					}
				case *net.IPAddr:
					if ip, ok := netip.AddrFromSlice(v.IP); ok {
						m[ip.Unmap()] = struct{}{}
					}
				}
			}
		}
		hostIPsCache = m
		hostIPsAt = now
	}
	_, ok := hostIPsCache[a]
	hostIPsMu.Unlock()
	return ok
}
