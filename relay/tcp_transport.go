// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
)

// This is a private datagram protocol over TCP, not a TLS session.
// After the preamble each application frame contains exactly one datagram.
const (
	tlsRecCCS       = 0x14
	tlsRecHandshake = 0x16
	tlsRecAppData   = 0x17
	tlsRecMajor     = 0x03
	tlsRecMinor10   = 0x01
	tlsRecMinor     = 0x03
	tlsMaxRecord    = 16384
	tcpFrameHdr     = 5
)

var tlsCCSRecord = []byte{tlsRecCCS, tlsRecMajor, tlsRecMinor, 0x00, 0x01, 0x01}

func tcpTLSTag(psk, random16 []byte) [16]byte {
	var out [16]byte
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("tsb-tcp-tls"))
	mac.Write(random16)
	copy(out[:], mac.Sum(nil))
	return out
}

func verifyTCPTLSTag(psk, random, sessionID []byte) bool {
	if len(psk) == 0 || len(random) < 16 || len(sessionID) != 32 {
		return false
	}
	want := tcpTLSTag(psk, random[:16])
	return hmac.Equal(sessionID[16:32], want[:])
}

func buildTLS13ClientHello(sni string, psk []byte) ([]byte, error) {
	var random [32]byte
	var sid [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	if len(psk) > 0 {
		tag := tcpTLSTag(psk, random[:16])
		copy(sid[16:32], tag[:])
	}

	var exts []byte
	if sni != "" {
		// server_name (0x0000)
		nameLen := len(sni)
		listLen := nameLen + 3
		exts = binary.BigEndian.AppendUint16(exts, 0x0000)
		exts = binary.BigEndian.AppendUint16(exts, uint16(listLen+2))
		exts = binary.BigEndian.AppendUint16(exts, uint16(listLen))
		exts = append(exts, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(nameLen))
		exts = append(exts, sni...)
	}
	// supported_versions (0x002b): TLS 1.3, TLS 1.2
	exts = append(exts, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03)
	// supported_groups (0x000a): x25519, secp256r1
	exts = append(exts, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17)
	// signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
	exts = append(exts, 0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04)
	// key_share (0x0033): x25519
	var ks [32]byte
	_, _ = rand.Read(ks[:])
	exts = append(exts, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, ks[:]...)

	var body []byte
	body = append(body, tlsRecMajor, tlsRecMinor) // legacy_version TLS 1.2
	body = append(body, random[:]...)
	body = append(body, byte(len(sid)))
	body = append(body, sid[:]...)
	// cipher_suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	// legacy_compression_methods: null
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, tcpFrameHdr+len(hs))
	rec[0] = tlsRecHandshake
	rec[1] = tlsRecMajor
	rec[2] = tlsRecMinor10
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec, nil
}

func parseTLSClientHello(hs []byte) (random, sessionID []byte, ok bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil, nil, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen+4 != len(hs) {
		return nil, nil, false
	}
	body := hs[4:]
	if body[0] != tlsRecMajor || body[1] != tlsRecMinor {
		return nil, nil, false
	}
	random = body[2:34]
	sidLen := int(body[34])
	if sidLen > 32 || 35+sidLen > len(body) {
		return nil, nil, false
	}
	sessionID = body[35 : 35+sidLen]
	return random, sessionID, true
}

func buildTLS13ServerHelloFlight(sessionID []byte) []byte {
	var random [32]byte
	var ks [32]byte
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(ks[:])

	var exts []byte
	// supported_versions: TLS 1.3
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share: x25519
	exts = append(exts, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, ks[:]...)

	var body []byte
	body = append(body, tlsRecMajor, tlsRecMinor)
	body = append(body, random[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x02 // ServerHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	var out []byte
	out = append(out, tlsRecHandshake, tlsRecMajor, tlsRecMinor, byte(len(hs)>>8), byte(len(hs)))
	out = append(out, hs...)
	out = append(out, tlsCCSRecord...)
	// Simulated EncryptedExtensions + Certificate + Finished flight.
	var encLenBuf [1]byte
	_, _ = rand.Read(encLenBuf[:])
	encLen := 128 + int(encLenBuf[0]%64)
	enc := make([]byte, encLen)
	_, _ = rand.Read(enc)
	out = append(out, tlsRecAppData, tlsRecMajor, tlsRecMinor, byte(encLen>>8), byte(encLen))
	out = append(out, enc...)
	return out
}

func readTLSRecord(r io.Reader) (typ byte, payload []byte, err error) {
	var hdr [tcpFrameHdr]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[1] != tlsRecMajor {
		return 0, nil, errors.New("relay: tcp transport received non-TLS record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > tlsMaxRecord+256 {
		return 0, nil, fmt.Errorf("relay: tcp transport invalid record length %d", recLen)
	}
	payload = make([]byte, recLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

// dialTCPWire opens the private datagram transport and completes its preamble.
func dialTCPWire(ctx context.Context, addr *net.UDPAddr, control func(network, address string, c syscall.RawConn) error, psk []byte, sni string) (wireConn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Control: control}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err = clientTLS13Preamble(c, psk, sni)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &tcpRecordConn{conn: c, remote: addr}, nil
}

func clientTLS13Preamble(c net.Conn, psk []byte, sni string) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()

	ch, err := buildTLS13ClientHello(sni, psk)
	if err != nil {
		return err
	}
	if _, err := c.Write(ch); err != nil {
		return err
	}
	// Expect ServerHello (0x16), optional ChangeCipherSpec (0x14), and the final preamble record (0x17).
	gotSH, gotFlight := false, false
	for !gotFlight {
		typ, _, err := readTLSRecord(c)
		if err != nil {
			return err
		}
		switch typ {
		case tlsRecHandshake:
			gotSH = true
		case tlsRecCCS:
			// Ignore middlebox compatibility CCS.
		case tlsRecAppData:
			if !gotSH {
				return errors.New("relay: tcp transport received app data before ServerHello")
			}
			gotFlight = true
		default:
			return fmt.Errorf("relay: tcp transport unexpected TLS record type 0x%02x", typ)
		}
	}
	if _, err := c.Write(tlsCCSRecord); err != nil {
		return err
	}
	return nil
}

type tcpRecordConn struct {
	conn   net.Conn
	remote *net.UDPAddr

	rmu    sync.Mutex
	reader tcpPacketReader
	wmu    sync.Mutex
	wbuf   []byte
}

// Preserve partial frames across read deadlines. A timed-out read can resume
// anywhere in the header or body.
type tcpPacketReader struct {
	hdr  [tcpFrameHdr]byte
	have int
	data []byte
}

func (r *tcpPacketReader) read(c net.Conn) ([]byte, error) {
	for {
		if r.have < tcpFrameHdr {
			n, err := io.ReadFull(c, r.hdr[r.have:])
			r.have += n
			if err != nil {
				return nil, err
			}
		}
		typ := r.hdr[0]
		size := int(binary.BigEndian.Uint16(r.hdr[3:]))
		if r.hdr[1] != tlsRecMajor || r.hdr[2] != tlsRecMinor || size == 0 ||
			(typ != tlsRecAppData && (typ != tlsRecCCS || size > 16)) {
			return nil, errors.New("relay: invalid TCP datagram header")
		}
		if cap(r.data) < size {
			r.data = make([]byte, size)
		}
		r.data = r.data[:size]
		n, err := io.ReadFull(c, r.data[r.have-tcpFrameHdr:])
		r.have += n
		if err != nil {
			return nil, err
		}
		r.have = 0
		if typ == tlsRecAppData {
			return r.data, nil
		}
	}
}

func copyTCPPacket(dst, src []byte) (int, error) {
	if len(dst) < len(src) {
		return 0, io.ErrShortBuffer
	}
	return copy(dst, src), nil
}

func (c *tcpRecordConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	data, err := c.reader.read(c.conn)
	if err != nil {
		return 0, err
	}
	return copyTCPPacket(p, data)
}

func writeTCPPacket(c net.Conn, buf *[]byte, p []byte) (int, error) {
	if len(p) == 0 || len(p) > maxDatagram {
		return 0, fmt.Errorf("relay: invalid TCP datagram length %d", len(p))
	}
	out := append((*buf)[:0], tlsRecAppData, tlsRecMajor, tlsRecMinor, byte(len(p)>>8), byte(len(p)))
	*buf = append(out, p...)
	n, err := c.Write(*buf)
	if err != nil || n != len(*buf) {
		// A partial frame cannot be retried on this stream.
		_ = c.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, err
	}
	return len(p), nil
}

func (c *tcpRecordConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeTCPPacket(c.conn, &c.wbuf, p)
}

func (c *tcpRecordConn) Close() error                       { return c.conn.Close() }
func (c *tcpRecordConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *tcpRecordConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
func (c *tcpRecordConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *tcpRecordConn) RemoteAddr() net.Addr               { return c.remote }

type tcpPacket struct {
	data []byte
	from *net.UDPAddr
}

// tcpServerWire adapts a standard net.TCPListener into the server's packetWire interface.
// Unauthenticated connections (including probes sending a real TLS ClientHello) are
// spliced raw with all buffered bytes to fallbackTarget.
type tcpPeerConn struct {
	c    net.Conn
	wmu  sync.Mutex
	wbuf []byte
}

type tcpServerWire struct {
	ln             net.Listener
	fallbackTarget string
	auth           func(random, sessionID []byte) bool

	mu      sync.Mutex
	conns   map[netip.AddrPort]*tcpPeerConn
	in      chan tcpPacket
	rdl     time.Time
	changed chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	pending chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func listenTCPWire(addr string) (*tcpServerWire, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	tw := &tcpServerWire{
		ctx: ctx, cancel: cancel, changed: make(chan struct{}), pending: make(chan struct{}, maxVisits),
		ln:     ln,
		conns:  make(map[netip.AddrPort]*tcpPeerConn),
		in:     make(chan tcpPacket, 1024),
		closed: make(chan struct{}),
	}
	go tw.acceptLoop()
	return tw, nil
}

func (tw *tcpServerWire) setConfig(fallbackTarget string, auth func(random, sessionID []byte) bool) {
	tw.mu.Lock()
	tw.fallbackTarget = fallbackTarget
	tw.auth = auth
	tw.mu.Unlock()
}

func (tw *tcpServerWire) setFallback(fallbackTarget string) {
	tw.mu.Lock()
	tw.fallbackTarget = fallbackTarget
	tw.mu.Unlock()
}

func (tw *tcpServerWire) acceptLoop() {
	for {
		c, err := tw.ln.Accept()
		if err != nil {
			select {
			case <-tw.closed:
				return
			default:
				continue
			}
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		select {
		case tw.pending <- struct{}{}:
			go tw.serveConn(c)
		default:
			_ = c.Close()
		}
	}
}

func (tw *tcpServerWire) serveConn(c net.Conn) {
	defer c.Close()
	defer context.AfterFunc(tw.ctx, func() { _ = c.Close() })()
	pending := true
	defer func() {
		if pending {
			<-tw.pending
		}
	}()
	ta, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	ap := unmapped(ta.AddrPort())
	ua := net.UDPAddrFromAddrPort(ap)

	var peek [tcpFrameHdr]byte
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, peek[:]); err != nil {
		return
	}
	if peek[0] != tlsRecHandshake || peek[1] != tlsRecMajor || peek[2] < tlsRecMinor10 || peek[2] > tlsRecMinor {
		_ = c.SetReadDeadline(time.Time{})
		tw.forwardFallback(c, peek[:])
		return
	}
	recLen := int(binary.BigEndian.Uint16(peek[3:5]))
	if recLen <= 0 || recLen > tlsMaxRecord {
		_ = c.SetReadDeadline(time.Time{})
		tw.forwardFallback(c, peek[:])
		return
	}
	hsBody := make([]byte, recLen)
	if _, err := io.ReadFull(c, hsBody); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	raw := make([]byte, tcpFrameHdr+len(hsBody))
	copy(raw, peek[:])
	copy(raw[tcpFrameHdr:], hsBody)

	random, sessionID, parsed := parseTLSClientHello(hsBody)
	tw.mu.Lock()
	auth := tw.auth
	tw.mu.Unlock()
	if !parsed || auth == nil || !auth(random, sessionID) {
		tw.forwardFallback(c, raw)
		return
	}

	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(buildTLS13ServerHelloFlight(sessionID)); err != nil {
		return
	}

	<-tw.pending
	pending = false
	pc := &tcpPeerConn{c: c}
	tw.mu.Lock()
	tw.conns[ap] = pc
	tw.mu.Unlock()
	defer func() {
		tw.mu.Lock()
		if tw.conns[ap] == pc {
			delete(tw.conns, ap)
		}
		tw.mu.Unlock()
	}()

	var reader tcpPacketReader
	for {
		buf, err := reader.read(c)
		if err != nil {
			return
		}
		reader.data = nil // ownership moves to the receiver
		select {
		case tw.in <- tcpPacket{data: buf, from: ua}:
		case <-tw.closed:
			return
		}
	}
}

func (tw *tcpServerWire) forwardFallback(c net.Conn, initial []byte) {
	tw.mu.Lock()
	target := tw.fallbackTarget
	tw.mu.Unlock()
	if target == "" {
		return
	}
	site, err := (&net.Dialer{Timeout: lookSiteDial}).DialContext(tw.ctx, "tcp", target)
	if err != nil {
		return
	}
	defer site.Close()
	defer context.AfterFunc(tw.ctx, func() { _ = site.Close() })()
	if len(initial) > 0 {
		if _, err := site.Write(initial); err != nil {
			return
		}
	}
	ferry.Join(c, site)
}

func (tw *tcpServerWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	for {
		tw.mu.Lock()
		dl, changed := tw.rdl, tw.changed
		tw.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			if !time.Now().Before(dl) {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(dl))
			timeout = timer.C
		}
		select {
		case pkt := <-tw.in:
			if timer != nil {
				timer.Stop()
			}
			n, err := copyTCPPacket(b, pkt.data)
			return n, pkt.from, err
		case <-tw.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			// A concurrent deadline change may already have superseded this timer.
		}
	}
}

func (tw *tcpServerWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	ap := unmapped(addr.AddrPort())
	tw.mu.Lock()
	pc := tw.conns[ap]
	tw.mu.Unlock()
	if pc == nil {
		return 0, net.ErrClosed
	}
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	if err := pc.c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, err
	}
	return writeTCPPacket(pc.c, &pc.wbuf, b)
}

func (tw *tcpServerWire) LocalAddr() net.Addr {
	ta, ok := tw.ln.Addr().(*net.TCPAddr)
	if ok {
		return &net.UDPAddr{IP: ta.IP, Port: ta.Port, Zone: ta.Zone}
	}
	return tw.ln.Addr()
}

func (tw *tcpServerWire) SetReadDeadline(t time.Time) error {
	tw.mu.Lock()
	tw.rdl = t
	close(tw.changed)
	tw.changed = make(chan struct{})
	tw.mu.Unlock()
	return nil
}

func (tw *tcpServerWire) Close() error {
	var err error
	tw.once.Do(func() {
		tw.cancel()
		close(tw.closed)
		err = tw.ln.Close()
		tw.mu.Lock()
		for _, pc := range tw.conns {
			_ = pc.c.Close()
		}
		clear(tw.conns)
		tw.mu.Unlock()
	})
	return err
}
