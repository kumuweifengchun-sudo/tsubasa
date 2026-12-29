// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package relay

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	udpSendMsgSize = 2 // UDP_SEND_MSG_SIZE in ws2ipdef.h
	udpGSOMaxSegs  = 64
	udpGSOMaxBytes = 65000
	udpGSOMinSize  = 1000
)

type batchWriter struct {
	conn    *net.UDPConn
	noGSO   bool
	refused error
	long    int
	set     *PortSet
	per     []*batchWriter
}

func newBatchWriter(w packetWire) *batchWriter {
	switch w := w.(type) {
	case *PortSet:
		b := &batchWriter{set: w}
		for _, c := range w.socks {
			b.per = append(b.per, newBatchWriter(c))
		}
		return b
	case *net.UDPConn:
		return &batchWriter{conn: w}
	}
	return nil
}

func (b *batchWriter) write(bufs [][]byte, addrs []*net.UDPAddr, joined bool) error {
	if b.set != nil {
		for i := 0; i < len(bufs); {
			j := i + 1
			for j < len(bufs) && sameAddr(addrs[j], addrs[i]) {
				j++
			}
			w := b.per[b.set.sockFor(addrs[i])]
			if err := w.write(bufs[i:j], addrs[i:j], joined); err != nil {
				return err
			}
			i = j
		}
		return nil
	}
	if b.conn == nil || len(bufs) == 0 {
		return nil
	}
	for i := 0; i < len(bufs); {
		j := i + 1
		if !b.noGSO && len(bufs[i]) >= udpGSOMinSize {
			size, total := len(bufs[i]), len(bufs[i])
			for j < len(bufs) && j-i < udpGSOMaxSegs && sameAddr(addrs[j], addrs[i]) &&
				len(bufs[j]) <= size && len(bufs[j]) >= udpGSOMinSize && total+len(bufs[j]) <= udpGSOMaxBytes {
				total += len(bufs[j])
				j++
				if len(bufs[j-1]) < size {
					break
				}
			}
		}
		if j-i == 1 {
			if _, err := b.conn.WriteToUDP(bufs[i], addrs[i]); err != nil {
				return err
			}
			i = j
			continue
		}
		if err := b.sendCoalesced(bufs[i:j], addrs[i], len(bufs[i])); err != nil {
			b.noGSO, b.refused = true, err
			for k := i; k < j; k++ {
				if _, werr := b.conn.WriteToUDP(bufs[k], addrs[k]); werr != nil {
					return werr
				}
			}
		}
		i = j
	}
	return nil
}

func (b *batchWriter) sendCoalesced(bufs [][]byte, addr *net.UDPAddr, segSize int) error {
	var total int
	for _, buf := range bufs {
		total += len(buf)
	}
	payload := make([]byte, 0, total)
	for _, buf := range bufs {
		payload = append(payload, buf...)
	}
	var cmsgBuf [32]byte
	hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&cmsgBuf[0]))
	hdrSize := unsafe.Sizeof(*hdr)
	cmsgDataOff := (hdrSize + 7) &^ 7
	hdr.Len = cmsgDataOff + 4
	hdr.Level = windows.IPPROTO_UDP
	hdr.Type = udpSendMsgSize
	binary.LittleEndian.PutUint32(cmsgBuf[cmsgDataOff:], uint32(segSize))
	oob := cmsgBuf[:(hdr.Len+7)&^7]

	_, _, err := b.conn.WriteMsgUDP(payload, oob, addr)
	return err
}

func (b *batchWriter) takeRefusal() error {
	err := b.refused
	b.refused = nil
	return err
}

func (b *batchWriter) takeLong() int {
	n := b.long
	b.long = 0
	return n
}

func sameAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a == b || (a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone)
}

var _ = syscall.IPPROTO_UDP
