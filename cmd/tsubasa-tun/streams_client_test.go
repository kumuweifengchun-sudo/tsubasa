// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/AFK-in-RL/tsubasa/relay"
)

type fakeStreamOpener struct {
	streams bool
	udp     bool
}

func (f *fakeStreamOpener) StreamsAvailable() bool               { return f.streams }
func (f *fakeStreamOpener) DatagramsAvailable() bool             { return f.udp }
func (f *fakeStreamOpener) OpenStream(string) (net.Conn, error)  { return nil, errors.New("fake") }
func (f *fakeStreamOpener) OpenUDP(string) (relay.DatagramFlow, error) {
	return nil, errors.New("fake")
}

func makeIPv4TCPPacket(src, dst [4]byte, sp, dp uint16, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], sp)
	binary.BigEndian.PutUint16(pkt[22:24], dp)
	pkt[32] = 0x50
	pkt[33] = flags
	return pkt
}

func makeIPv4UDPPacket(src, dst [4]byte, sp, dp uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], sp)
	binary.BigEndian.PutUint16(pkt[22:24], dp)
	binary.BigEndian.PutUint16(pkt[24:26], 8)
	return pkt
}

func TestTunStreamRouterRouting(t *testing.T) {
	own4 := netip.MustParsePrefix("10.9.0.0/24")
	sr, err := newTunStreamRouter(1380, func([]byte) error { return nil }, own4, netip.Prefix{})
	if err != nil {
		t.Fatalf("newTunStreamRouter: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sr.run(ctx)
	defer func() {
		cancel()
		sr.close()
	}()

	sr.setClient(&fakeStreamOpener{streams: true, udp: true})

	// TCP SYN to external IP should be intercepted (returns false).
	synExt := makeIPv4TCPPacket([4]byte{10, 9, 0, 2}, [4]byte{1, 1, 1, 1}, 50000, 443, tcpFlagSYN)
	if sr.RouteOutbound(synExt) {
		t.Fatal("expected external TCP SYN to be routed to gVisor stream engine")
	}

	// TCP SYN to TUN own subnet stays as raw packets (returns true).
	synOwn := makeIPv4TCPPacket([4]byte{10, 9, 0, 2}, [4]byte{10, 9, 0, 1}, 50001, 80, tcpFlagSYN)
	if !sr.RouteOutbound(synOwn) {
		t.Fatal("expected TUN-subnet TCP SYN to stay in raw packet tunnel")
	}

	// Pre-existing TCP ACK without prior SYN stays in raw packet tunnel.
	ackOld := makeIPv4TCPPacket([4]byte{10, 9, 0, 2}, [4]byte{8, 8, 8, 8}, 50002, 443, tcpFlagACK)
	if !sr.RouteOutbound(ackOld) {
		t.Fatal("expected pre-existing TCP ACK to stay in raw packet tunnel")
	}

	// External UDP packet should be intercepted when DatagramsAvailable is true.
	udpExt := makeIPv4UDPPacket([4]byte{10, 9, 0, 2}, [4]byte{1, 1, 1, 1}, 50003, 443)
	if sr.RouteOutbound(udpExt) {
		t.Fatal("expected external UDP flow to be routed to gVisor datagram stream engine")
	}

	// ICMP packet stays in raw packet tunnel.
	icmp := make([]byte, 28)
	icmp[0] = 0x45
	icmp[9] = 1
	if !sr.RouteOutbound(icmp) {
		t.Fatal("expected ICMP packet to stay in raw packet tunnel")
	}
}
