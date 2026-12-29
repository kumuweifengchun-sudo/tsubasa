// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package relay

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	udpRecvMaxCoalescedSize = 3 // UDP_RECV_MAX_COALESCED_SIZE in ws2ipdef.h
	udpCoalescedInfo        = 3 // UDP_COALESCED_INFO in ws2ipdef.h
)

type winGROConn struct {
	sock
	buf  []byte
	left []byte
	size int
	oob  [128]byte
}

func coalesced(c sock) wireConn {
	rc, err := c.SyscallConn()
	if err != nil {
		return c
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) {
		setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, udpRecvMaxCoalescedSize, 65535)
	}); err != nil || setErr != nil {
		return c
	}
	return &winGROConn{sock: c, buf: make([]byte, 1<<16)}
}

func winSegmentSize(oob []byte) int {
	var hdr windows.WSACMSGHDR
	hdrSize := int(unsafe.Sizeof(hdr))
	dataOff := (hdrSize + 7) &^ 7
	for len(oob) >= hdrSize {
		h := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		if int(h.Len) < hdrSize || int(h.Len) > len(oob) {
			break
		}
		if h.Level == windows.IPPROTO_UDP && h.Type == udpCoalescedInfo && int(h.Len) >= dataOff+4 {
			return int(binary.LittleEndian.Uint32(oob[dataOff:]))
		}
		step := (int(h.Len) + 7) &^ 7
		if step <= 0 || step > len(oob) {
			break
		}
		oob = oob[step:]
	}
	return 0
}

func (g *winGROConn) Read(p []byte) (int, error) {
	if len(g.left) == 0 {
		n, oobn, _, _, err := g.ReadMsgUDPAddrPort(g.buf, g.oob[:])
		if err != nil {
			return 0, err
		}
		g.left, g.size = g.buf[:n], n
		if seg := winSegmentSize(g.oob[:oobn]); seg > 0 {
			g.size = seg
		}
	}
	d := g.left[:min(g.size, len(g.left))]
	g.left = g.left[len(d):]
	return copy(p, d), nil
}

func (g *winGROConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	return g.sock.ReadFromUDPAddrPort(p)
}
