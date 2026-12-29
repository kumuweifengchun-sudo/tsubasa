// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import "encoding/binary"

// Keep the receive-side IPv6 checks independent of the optimized checksum writer.
func sum16(p []byte, sum uint32) uint32 {
	for len(p) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) != 0 {
		sum += uint32(p[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
