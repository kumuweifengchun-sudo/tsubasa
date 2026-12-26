// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "encoding/binary"

// clampTCPMSS lowers the TCP Maximum Segment Size option on IPv4 and IPv6
// SYN / SYN-ACK packets so inner TCP segments fit inside a single tunnel
// datagram of maxPayload bytes without triggering 2x TypeFrag fragmentation.
// Operates in place with zero allocations and updates the TCP checksum
// incrementally per RFC 1624.
func clampTCPMSS(pkt []byte, maxPayload int) {
	if len(pkt) < 40 || maxPayload < 128 {
		return
	}
	var tcpOff, ipOverhead int
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 || pkt[9] != 6 {
			return
		}
		// Skip non-first IPv4 fragments.
		if (binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff) != 0 {
			return
		}
		tcpOff = ihl
		ipOverhead = ihl
	case 6:
		if len(pkt) < 60 || pkt[6] != 6 {
			return
		}
		tcpOff = 40
		ipOverhead = 40
	default:
		return
	}
	tcp := pkt[tcpOff:]
	if len(tcp) < 20 {
		return
	}
	// Only SYN (and SYN-ACK) packets carry an MSS option.
	if tcp[13]&0x02 == 0 {
		return
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff <= 20 || dataOff > len(tcp) {
		return
	}
	maxMSS := maxPayload - ipOverhead - 20
	if maxMSS < 536 {
		maxMSS = 536
	}
	if maxMSS > 0xffff {
		return
	}
	opts := tcp[20:dataOff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break // End of Option List
		}
		if kind == 1 {
			i++ // NOP
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 2 && optLen == 4 {
			oldMSS := binary.BigEndian.Uint16(opts[i+2 : i+4])
			newMSS := uint16(maxMSS)
			if oldMSS > newMSS {
				binary.BigEndian.PutUint16(opts[i+2:i+4], newMSS)
				// RFC 1624 incremental checksum update for one 16-bit word.
				// Options start at even offset 20; if i+2 is odd, rotate bytes.
				oldSum := binary.BigEndian.Uint16(tcp[16:18])
				var o, n uint32
				if (i+2)%2 == 0 {
					o, n = uint32(oldMSS), uint32(newMSS)
				} else {
					o = uint32(oldMSS<<8 | oldMSS>>8)
					n = uint32(newMSS<<8 | newMSS>>8)
				}
				sum := uint32(^oldSum) + (^o & 0xffff) + n
				for sum>>16 != 0 {
					sum = (sum & 0xffff) + (sum >> 16)
				}
				binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
			}
			return
		}
		i += optLen
	}
}
