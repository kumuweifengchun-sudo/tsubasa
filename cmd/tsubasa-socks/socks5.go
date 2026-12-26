// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
)

const (
	socks5Version = 0x05

	authNoAuth   = 0x00
	authNoAccept = 0xff

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded           = 0x00
	repGeneralFailure      = 0x01
	repCommandNotSupported = 0x07
	repAddressNotSupported = 0x08

	handshakeTimeout = 10 * time.Second
	udpAssocIdle     = 2 * time.Minute
	udpMaxPacket     = 65535
	maxSOCKSConns    = 1024
	maxUDPFlows      = 256
)

var socksCopyPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// streamDialer is the subset of *relay.Client used by the SOCKS5 server.
type streamDialer interface {
	OpenStream(addr string) (net.Conn, error)
	OpenUDP(addr string) (relay.DatagramFlow, error)
}

type socks5Server struct {
	dialer  streamDialer
	verbose bool
}

func (s *socks5Server) Serve(ctx context.Context, ln net.Listener) error {
	sem := make(chan struct{}, maxSOCKSConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer func() { <-sem; wg.Done() }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *socks5Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	// 1. Greeting: VER | NMETHODS | METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	noAuthOK := false
	for _, m := range methods {
		if m == authNoAuth {
			noAuthOK = true
			break
		}
	}
	if !noAuthOK {
		_, _ = conn.Write([]byte{socks5Version, authNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, authNoAuth}); err != nil {
		return
	}

	// 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	if req[0] != socks5Version {
		return
	}
	target, _, err := readSocksAddr(conn, req[3])
	if err != nil {
		_ = writeSocksReply(conn, repAddressNotSupported, nil)
		return
	}

	_ = conn.SetDeadline(time.Time{})

	switch req[1] {
	case cmdConnect:
		s.handleConnect(conn, target)
	case cmdUDPAssociate:
		s.handleUDPAssociate(ctx, conn)
	default:
		_ = writeSocksReply(conn, repCommandNotSupported, nil)
	}
}

func (s *socks5Server) handleConnect(conn net.Conn, target string) {
	stream, err := s.dialer.OpenStream(target)
	if err != nil {
		if s.verbose {
			log.Printf("tsubasa-socks: tcp %s: %v", target, err)
		}
		_ = writeSocksReply(conn, repGeneralFailure, nil)
		return
	}
	defer stream.Close()

	if err := writeSocksReply(conn, repSucceeded, conn.LocalAddr()); err != nil {
		return
	}
	if s.verbose {
		log.Printf("tsubasa-socks: tcp %s", target)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // client -> tunnel stream
		defer wg.Done()
		bp := socksCopyPool.Get().(*[]byte)
		defer socksCopyPool.Put(bp)
		if _, err := io.CopyBuffer(stream, conn, *bp); err != nil {
			_ = stream.Close()
			return
		}
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = stream.Close()
		}
	}()
	go func() { // tunnel stream -> client
		defer wg.Done()
		bp := socksCopyPool.Get().(*[]byte)
		defer socksCopyPool.Put(bp)
		if _, err := io.CopyBuffer(conn, stream, *bp); err != nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	wg.Wait()
}

type udpEntry struct {
	flow     relay.DatagramFlow
	addrHdr  []byte // raw ATYP + DST.ADDR + DST.PORT for reply framing
	lastUsed atomic.Int64
}

func (s *socks5Server) handleUDPAssociate(ctx context.Context, tcpConn net.Conn) {
	bindIP := net.IPv4(127, 0, 0, 1)
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && len(ta.IP) > 0 && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		if s.verbose {
			log.Printf("tsubasa-socks: udp listen: %v", err)
		}
		_ = writeSocksReply(tcpConn, repGeneralFailure, nil)
		return
	}
	defer udpConn.Close()
	_ = udpConn.SetReadBuffer(4 << 20)
	_ = udpConn.SetWriteBuffer(4 << 20)

	var tcpPeerIP net.IP
	if ta, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok {
		tcpPeerIP = ta.IP
	}

	if err := writeSocksReply(tcpConn, repSucceeded, udpConn.LocalAddr()); err != nil {
		return
	}

	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// RFC 1928: UDP association terminates when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, tcpConn)
		cancel()
		_ = udpConn.Close()
	}()

	var (
		mu       sync.Mutex
		flows    = make(map[string]*udpEntry)
		peerAddr atomic.Pointer[net.UDPAddr]
		wg       sync.WaitGroup
	)
	defer func() {
		cancel()
		mu.Lock()
		for _, e := range flows {
			_ = e.flow.Close()
		}
		flows = nil
		mu.Unlock()
		wg.Wait()
	}()

	buf := make([]byte, udpMaxPacket)
	for {
		n, src, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// RFC 1928 §7: accept datagrams only from the TCP control peer's IP.
		if tcpPeerIP != nil && !src.IP.Equal(tcpPeerIP) {
			continue
		}
		if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue // invalid header or fragmented datagram (FRAG != 0)
		}
		hdrEnd, err := socksAddrLen(buf[3:n])
		if err != nil {
			continue
		}
		rawHdr := buf[3 : 3+hdrEnd]
		payload := buf[3+hdrEnd : n]

		peerAddr.Store(src)

		mu.Lock()
		if flows == nil {
			mu.Unlock()
			return
		}
		entry, ok := flows[string(rawHdr)] // Go compiler optimizes map[string] lookup with []byte to 0 allocs
		if !ok {
			if len(flows) >= maxUDPFlows {
				mu.Unlock()
				continue
			}
			target, _, perr := parseSocksAddrBytes(rawHdr)
			if perr != nil {
				mu.Unlock()
				continue
			}
			flow, derr := s.dialer.OpenUDP(target)
			if derr != nil {
				mu.Unlock()
				if s.verbose {
					log.Printf("tsubasa-socks: udp %s: %v", target, derr)
				}
				continue
			}
			addrHdr := append([]byte(nil), rawHdr...)
			key := string(addrHdr)
			entry = &udpEntry{flow: flow, addrHdr: addrHdr}
			entry.lastUsed.Store(time.Now().UnixNano())
			flows[key] = entry
			wg.Add(1)
			go func(k string, e *udpEntry) {
				defer wg.Done()
				defer func() {
					_ = e.flow.Close()
					mu.Lock()
					if flows != nil && flows[k] == e {
						delete(flows, k)
					}
					mu.Unlock()
				}()
				s.pumpUDPDown(assocCtx, udpConn, &peerAddr, e)
			}(key, entry)
		}
		mu.Unlock()

		entry.lastUsed.Store(time.Now().UnixNano())
		if err := entry.flow.SendDatagram(payload); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
			_ = entry.flow.Close()
		}
	}
}

func (s *socks5Server) pumpUDPDown(ctx context.Context, udpConn *net.UDPConn, peerAddr *atomic.Pointer[net.UDPAddr], e *udpEntry) {
	const tick = 15 * time.Second
	out := make([]byte, 0, 1500)
	var armed time.Time
	for {
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		if armed.IsZero() || armed.Sub(now) < tick/2 {
			armed = now.Add(tick)
			_ = e.flow.SetReadDeadline(armed)
		}
		data, err := e.flow.ReadDatagram()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				armed = time.Time{}
				if time.Since(time.Unix(0, e.lastUsed.Load())) >= udpAssocIdle {
					return
				}
				continue
			}
			return
		}
		e.lastUsed.Store(time.Now().UnixNano())
		dst := peerAddr.Load()
		if dst == nil {
			continue
		}
		need := 3 + len(e.addrHdr) + len(data)
		if cap(out) < need {
			out = make([]byte, need)
		} else {
			out = out[:need]
		}
		out[0], out[1], out[2] = 0, 0, 0
		copy(out[3:], e.addrHdr)
		copy(out[3+len(e.addrHdr):], data)
		if _, err := udpConn.WriteToUDP(out, dst); err != nil {
			return
		}
	}
}

func socksAddrLen(b []byte) (int, error) {
	if len(b) < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case atypIPv4:
		if len(b) < 7 {
			return 0, io.ErrUnexpectedEOF
		}
		return 7, nil
	case atypDomain:
		if len(b) < 2 {
			return 0, io.ErrUnexpectedEOF
		}
		n := 4 + int(b[1])
		if len(b) < n {
			return 0, io.ErrUnexpectedEOF
		}
		return n, nil
	case atypIPv6:
		if len(b) < 19 {
			return 0, io.ErrUnexpectedEOF
		}
		return 19, nil
	default:
		return 0, fmt.Errorf("unsupported ATYP %d", b[0])
	}
}

func readSocksAddr(r io.Reader, atyp byte) (string, []byte, error) {
	switch atyp {
	case atypIPv4:
		var b [4 + 2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", nil, err
		}
		ip := net.IP(b[:4]).String()
		port := binary.BigEndian.Uint16(b[4:6])
		raw := append([]byte{atyp}, b[:]...)
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), raw, nil
	case atypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", nil, err
		}
		n := int(lb[0])
		b := make([]byte, n+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", nil, err
		}
		host := string(b[:n])
		port := binary.BigEndian.Uint16(b[n : n+2])
		raw := make([]byte, 0, 2+len(b))
		raw = append(raw, atyp, lb[0])
		raw = append(raw, b...)
		return net.JoinHostPort(host, strconv.Itoa(int(port))), raw, nil
	case atypIPv6:
		var b [16 + 2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", nil, err
		}
		ip := net.IP(b[:16]).String()
		port := binary.BigEndian.Uint16(b[16:18])
		raw := append([]byte{atyp}, b[:]...)
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), raw, nil
	default:
		return "", nil, fmt.Errorf("unsupported ATYP %d", atyp)
	}
}

func parseSocksAddrBytes(b []byte) (target string, consumed int, err error) {
	if len(b) < 1 {
		return "", 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case atypIPv4:
		if len(b) < 1+4+2 {
			return "", 0, io.ErrUnexpectedEOF
		}
		ip := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 7, nil
	case atypDomain:
		if len(b) < 2 {
			return "", 0, io.ErrUnexpectedEOF
		}
		n := int(b[1])
		if len(b) < 2+n+2 {
			return "", 0, io.ErrUnexpectedEOF
		}
		host := string(b[2 : 2+n])
		port := binary.BigEndian.Uint16(b[2+n : 4+n])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), 4 + n, nil
	case atypIPv6:
		if len(b) < 1+16+2 {
			return "", 0, io.ErrUnexpectedEOF
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 19, nil
	default:
		return "", 0, fmt.Errorf("unsupported ATYP %d", b[0])
	}
}

func writeSocksReply(w io.Writer, rep byte, addr net.Addr) error {
	var ip net.IP
	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, port = a.IP, a.Port
	case *net.UDPAddr:
		ip, port = a.IP, a.Port
	}
	if ip4 := ip.To4(); ip4 != nil {
		var buf [10]byte
		buf[0], buf[1], buf[2], buf[3] = socks5Version, rep, 0x00, atypIPv4
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(port))
		_, err := w.Write(buf[:])
		return err
	}
	if len(ip) == net.IPv6len {
		var buf [22]byte
		buf[0], buf[1], buf[2], buf[3] = socks5Version, rep, 0x00, atypIPv6
		copy(buf[4:20], ip)
		binary.BigEndian.PutUint16(buf[20:22], uint16(port))
		_, err := w.Write(buf[:])
		return err
	}
	var buf [10]byte
	buf[0], buf[1], buf[2], buf[3] = socks5Version, rep, 0x00, atypIPv4
	_, err := w.Write(buf[:])
	return err
}
