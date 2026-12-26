// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

// Reassembler rebuilds messages that the sizing layer split into FRAG frames.
// It tolerates reordering and duplicate fragments, and bounds its memory by
// dropping incomplete messages once too many are in flight (lossy by design:
// the payload is UDP, which may be lost anyway).
// maxReasmBytes caps total memory buffered across all incomplete fragmented
// messages in a single Reassembler (2 MiB, preventing 512 x 64 KiB = 64 MiB DoS).
const maxReasmBytes = 2 << 20

type Reassembler struct {
	msgs  map[uint16]*partial
	cap   int
	bytes int // total len(buf) across all resident partial messages
}

type partial struct {
	seq     uint32
	buf     []byte
	covered []bool
	got     int
}

// NewReassembler returns a reassembler holding at most maxInFlight partial
// messages (<=0 selects a sane default).
func NewReassembler(maxInFlight int) *Reassembler {
	if maxInFlight <= 0 {
		maxInFlight = 512
	}
	return &Reassembler{msgs: make(map[uint16]*partial), cap: maxInFlight}
}

// Push feeds one FRAG frame. It returns the complete message and true once the
// last outstanding fragment for that message arrives; otherwise nil, false.
func (r *Reassembler) Push(f Frame) ([]byte, bool) {
	if f.Type != TypeFrag {
		return nil, false
	}
	if f.Total == 0 {
		// An empty datagram is complete by itself. Drop an older incomplete
		// message with the same wrapped MsgID so it cannot remain resident until
		// an unrelated capacity eviction.
		r.drop(f.MsgID)
		return []byte{}, true
	}
	p := r.msgs[f.MsgID]
	if p == nil || p.seq != f.Seq || len(p.buf) != int(f.Total) {
		if p != nil {
			r.drop(f.MsgID)
		}
		// New message, or a msgID reused after wrap. Seq is part of the partial
		// identity so stale fragments cannot mix into a fresh same-size message.
		p = &partial{
			seq:     f.Seq,
			buf:     make([]byte, f.Total),
			covered: make([]bool, f.Total),
		}
		r.msgs[f.MsgID] = p
		r.bytes += len(p.buf)
		r.evict(f.MsgID)
	}
	if int(f.Off)+len(f.Data) > len(p.buf) {
		return nil, false // out of bounds (cannot happen for our own splitter)
	}
	start := int(f.Off)
	for i := range f.Data {
		if !p.covered[start+i] {
			p.buf[start+i] = f.Data[i]
			p.covered[start+i] = true
			p.got++
		}
	}
	if p.got >= int(f.Total) {
		r.drop(f.MsgID)
		return p.buf, true
	}
	return nil, false
}

func (r *Reassembler) drop(id uint16) {
	if old, ok := r.msgs[id]; ok {
		r.bytes -= len(old.buf)
		delete(r.msgs, id)
	}
}

// evict drops arbitrary incomplete messages (other than keepID) until both
// count and total buffered byte caps are satisfied.
func (r *Reassembler) evict(keepID uint16) {
	for len(r.msgs) > r.cap || (r.bytes > maxReasmBytes && len(r.msgs) > 1) {
		for id := range r.msgs {
			if id == keepID && len(r.msgs) > 1 {
				continue
			}
			r.drop(id)
			break
		}
	}
}
