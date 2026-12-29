// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"context"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/AFK-in-RL/tsubasa/ferry"
)

const serverRXBatch = 32

func newServerReader(conn packetWire, holding context.Context) func(ctx context.Context, onPkt func(pkt []byte, addr *net.UDPAddr)) error {
	// Only attach directly to standalone *net.UDPConn; PortSet sockets must go
	// through (*portSock).ReadFromUDP so source-port routing stays accurate.
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	// Enable UDP_GRO when supported to coalesce burst arrivals into fewer syscalls.
	groEnabled := false
	if rc, err := udp.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			groEnabled = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil
		})
	}
	if groEnabled {
		return func(ctx context.Context, onPkt func(pkt []byte, addr *net.UDPAddr)) error {
			buf := make([]byte, 1<<16)
			oob := make([]byte, 128)
			for ctx.Err() == nil && holding.Err() == nil {
				n, oobn, _, ap, err := udp.ReadMsgUDPAddrPort(buf, oob)
				if err != nil {
					if woken(conn, err) == errUpTimeout {
						continue
					}
					if ctx.Err() != nil || holding.Err() != nil {
						return nil
					}
					return err
				}
				addr := net.UDPAddrFromAddrPort(ap)
				left := buf[:n]
				size := n
				if seg := ferry.SegmentSize(oob[:oobn]); seg > 0 {
					size = seg
				}
				for len(left) > 0 {
					d := left[:min(size, len(left))]
					left = left[len(d):]
					onPkt(d, addr)
				}
			}
			return nil
		}
	}
	la, _ := udp.LocalAddr().(*net.UDPAddr)
	isV4 := la != nil && la.IP.To4() != nil
	msgs := make([]ipv4.Message, serverRXBatch)
	bufs := make([][]byte, serverRXBatch)
	for i := range serverRXBatch {
		bufs[i] = make([]byte, maxDatagram)
		msgs[i].Buffers = [][]byte{bufs[i]}
	}
	var p4 *ipv4.PacketConn
	var p6 *ipv6.PacketConn
	if isV4 {
		p4 = ipv4.NewPacketConn(udp)
	} else {
		p6 = ipv6.NewPacketConn(udp)
	}
	return func(ctx context.Context, onPkt func(pkt []byte, addr *net.UDPAddr)) error {
		for ctx.Err() == nil && holding.Err() == nil {
			var n int
			var err error
			if p4 != nil {
				n, err = p4.ReadBatch(msgs, 0)
			} else {
				n, err = p6.ReadBatch(msgs, 0)
			}
			for i := range n {
				addr, _ := msgs[i].Addr.(*net.UDPAddr)
				if addr != nil && msgs[i].N > 0 {
					onPkt(bufs[i][:msgs[i].N], addr)
				}
			}
			if err != nil {
				if woken(conn, err) == errUpTimeout {
					continue
				}
				if ctx.Err() != nil || holding.Err() != nil {
					return nil
				}
				return err
			}
		}
		return nil
	}
}
