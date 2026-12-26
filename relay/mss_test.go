// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"encoding/binary"
	"testing"
)

func tcpChecksumV4(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0f) * 4
	tcp := pkt[ihl:]
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	sum += 6 + uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksumV6(pkt []byte) uint16 {
	tcp := pkt[40:]
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	sum += 6 + uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestClampTCPMSSIPv4AndIPv6(t *testing.T) {
	t.Run("IPv4 even and odd option offset", func(t *testing.T) {
		for _, pad := range []int{0, 1} {
			pkt := make([]byte, 20+28)
			pkt[0] = 0x45
			binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
			pkt[9] = 6
			copy(pkt[12:16], []byte{10, 9, 0, 2})
			copy(pkt[16:20], []byte{1, 1, 1, 1})
			tcp := pkt[20:]
			binary.BigEndian.PutUint16(tcp[0:2], 54321)
			binary.BigEndian.PutUint16(tcp[2:4], 443)
			tcp[12] = 7 << 4 // 28-byte TCP header
			tcp[13] = 0x02   // SYN
			off := 20
			if pad == 1 {
				tcp[off] = 1 // NOP -> odd MSS offset
				off++
			}
			tcp[off], tcp[off+1] = 2, 4
			binary.BigEndian.PutUint16(tcp[off+2:off+4], 1460)
			binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumV4(pkt))
			if tcpChecksumV4(pkt) != 0 {
				t.Fatalf("initial IPv4 checksum invalid")
			}

			clampTCPMSS(pkt, 1340) // maxMSS = 1300
			got := binary.BigEndian.Uint16(tcp[off+2 : off+4])
			if got != 1300 {
				t.Fatalf("pad=%d: MSS = %d, want 1300", pad, got)
			}
			if rem := tcpChecksumV4(pkt); rem != 0 {
				t.Fatalf("pad=%d: clamped IPv4 TCP checksum residual = %#x, want 0", pad, rem)
			}
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		pkt := make([]byte, 40+24)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], 24)
		pkt[6] = 6
		pkt[23] = 2
		pkt[39] = 1
		tcp := pkt[40:]
		tcp[12] = 6 << 4
		tcp[13] = 0x12 // SYN+ACK
		tcp[20], tcp[21] = 2, 4
		binary.BigEndian.PutUint16(tcp[22:24], 1440)
		binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumV6(pkt))
		if tcpChecksumV6(pkt) != 0 {
			t.Fatalf("initial IPv6 checksum invalid")
		}

		clampTCPMSS(pkt, 1340) // maxMSS = 1280
		if got := binary.BigEndian.Uint16(tcp[22:24]); got != 1280 {
			t.Fatalf("IPv6 MSS = %d, want 1280", got)
		}
		if rem := tcpChecksumV6(pkt); rem != 0 {
			t.Fatalf("clamped IPv6 TCP checksum residual = %#x, want 0", rem)
		}
	})
}
