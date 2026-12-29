// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import (
	"context"
	"net"
)

func newServerReader(packetWire, context.Context) func(ctx context.Context, onPkt func(pkt []byte, addr *net.UDPAddr)) error {
	return nil
}
