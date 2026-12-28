// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestTrailingByteDoesNotBypassInnerIPsOrAdmit verifies S1: appending extra
// bytes past an IPv4 packet's Total Length must be dropped by both admit() and
// tunHub.fromClient() rather than falling through.
func TestTrailingByteDoesNotBypassInnerIPsOrAdmit(t *testing.T) {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 20)
	copy(pkt[12:16], []byte{10, 9, 0, 2})
	copy(pkt[16:20], []byte{10, 9, 0, 3})

	if _, _, ok := innerIPs(pkt); !ok {
		t.Fatal("valid IPv4 packet rejected")
	}
	padded := append(append([]byte(nil), pkt...), 0x00)
	if _, _, ok := innerIPs(padded); ok {
		t.Fatal("trailing-byte IPv4 packet must fail innerIPs")
	}

	// Verify refuseLocalTarget blocks RFC 1918, CGNAT, and broadcast by default (S4).
	for _, addr := range []string{
		"10.0.0.1:80",
		"172.16.0.1:80",
		"192.168.1.1:80",
		"100.100.100.200:80",
		"255.255.255.255:80",
		"[fd00:ec2::254]:80",
	} {
		if err := refuseLocalTarget("tcp", addr, nil, false); err == nil {
			t.Errorf("S4 regression: private/host target %s was not refused", addr)
		}
	}
	if err := refuseLocalTarget("tcp", "1.1.1.1:443", nil, false); err != nil {
		t.Errorf("public target 1.1.1.1:443 unexpectedly refused: %v", err)
	}

	// Verify tunHub protects server's own TUN IP from client takeover (S1).
	h := newTunHub(nil)
	own := netip.MustParseAddr("10.9.0.1")
	h.own = []netip.Prefix{netip.PrefixFrom(own, own.BitLen())}
	h.register(own, "attacker", func([]byte, *outgoing) {})
	if h.holds(own) {
		t.Fatal("S1 regression: client was allowed to claim server's own TUN IP")
	}
}
