// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

// coalesced is Linux's UDP_GRO; elsewhere datagrams are read one at a time.
func coalesced(c *net.UDPConn) wireConn { return c }

func unwrapGRO(wireConn) (*net.UDPConn, bool) { return nil, false }

func coalescedPacketWire(w packetWire) packetWire { return w }
