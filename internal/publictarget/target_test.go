// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package publictarget

import (
	"net/netip"
	"testing"
)

func TestDeniedDestinations(t *testing.T) {
	for _, ip := range []string{"::", "::1", "127.0.0.1", "::ffff:10.0.0.1", "169.254.1.2", "100.64.1.2", "198.19.0.2", "240.0.0.1", "255.255.255.255", "64:ff9b::a00:1", "64:ff9b:1::1", "fd00::1", "ff02::1"} {
		if Allowed(netip.MustParseAddr(ip)) {
			t.Errorf("accepted %s", ip)
		}
	}
}
