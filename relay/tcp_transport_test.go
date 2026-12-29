// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

func TestTCPTransportTLSHandshakeAndFallback(t *testing.T) {
	psk := crypto.DerivePSK("tcp-tls-test-pw")

	// Start a mock HTTPS fallback site that echoes whatever raw bytes it receives.
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fallback listen: %v", err)
	}
	defer fbLn.Close()
	fbGot := make(chan []byte, 1)
	go func() {
		c, err := fbLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		fbGot <- append([]byte(nil), buf[:n]...)
		_, _ = c.Write([]byte("FALLBACK-OK"))
	}()

	tw, err := listenTCPWire("127.0.0.1:0")
	if err != nil {
		t.Fatalf("listenTCPWire: %v", err)
	}
	defer tw.Close()
	tw.setConfig(fbLn.Addr().String(), func(random, sessionID []byte) bool {
		return verifyTCPTLSTag(psk, random, sessionID)
	})

	addr := tw.LocalAddr().(*net.UDPAddr)

	// 1. Authenticated client uses the private preamble and exchanges packets.
	cw, err := dialTCPWire(context.Background(), addr, nil, psk, "example.com")
	if err != nil {
		t.Fatalf("dialTCPWire: %v", err)
	}
	defer cw.Close()

	want := []byte("hello-over-tls13-tcp")
	if _, err := cw.Write(want); err != nil {
		t.Fatalf("client write: %v", err)
	}
	rbuf := make([]byte, 2048)
	n, from, err := tw.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(rbuf[:n], want) {
		t.Fatalf("server got %q, want %q", rbuf[:n], want)
	}

	reply := []byte("world-reply")
	if _, err := tw.WriteToUDP(reply, from); err != nil {
		t.Fatalf("server write: %v", err)
	}
	n, err = cw.Read(rbuf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(rbuf[:n], reply) {
		t.Fatalf("client got %q, want %q", rbuf[:n], reply)
	}

	deadline := time.Now().Add(5 * time.Second)
	_ = tw.SetReadDeadline(deadline)
	_ = cw.SetReadDeadline(deadline)
	rbuf = make([]byte, maxDatagram)
	for _, size := range []int{16384, 16385, maxDatagram, 1} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		if n, err := cw.Write(payload); err != nil || n != size {
			t.Fatalf("client write %d: %d %v", size, n, err)
		}
		n, src, err := tw.ReadFromUDP(rbuf)
		if err != nil || !bytes.Equal(payload, rbuf[:n]) {
			t.Fatalf("server read %d: %d %v", size, n, err)
		}
		if n, err := tw.WriteToUDP(payload, src); err != nil || n != size {
			t.Fatalf("server write %d: %d %v", size, n, err)
		}
		n, err = cw.Read(rbuf)
		if err != nil || !bytes.Equal(payload, rbuf[:n]) {
			t.Fatalf("client read %d: %d %v", size, n, err)
		}
	}

	// Concurrent server writers must leave complete frames on the stream.
	const senders = 8
	done := make(chan error, senders)
	for id := range senders {
		go func() {
			_, err := tw.WriteToUDP(bytes.Repeat([]byte{byte(id)}, 20000), from)
			done <- err
		}()
	}
	seen := make(map[byte]bool)
	for range senders {
		n, err := cw.Read(rbuf)
		if err != nil || n != 20000 || rbuf[0] >= senders || seen[rbuf[0]] || !bytes.Equal(rbuf[:n], bytes.Repeat(rbuf[:1], n)) {
			t.Fatalf("invalid concurrent frame: n=%d err=%v", n, err)
		}
		seen[rbuf[0]] = true
	}
	for range senders {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}

	// 2. Unauthenticated TLS ClientHello probe is spliced raw (full ClientHello) to fallbackTarget.
	wrongPSK := crypto.DerivePSK("wrong-pw")
	fakeCH, err := buildTLS13ClientHello("example.com", wrongPSK)
	if err != nil {
		t.Fatalf("build fake CH: %v", err)
	}
	probe, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("probe dial: %v", err)
	}
	defer probe.Close()
	if _, err := probe.Write(fakeCH); err != nil {
		t.Fatalf("probe write: %v", err)
	}
	select {
	case got := <-fbGot:
		if !bytes.Equal(got, fakeCH) {
			t.Fatalf("fallback received %d bytes, want exact ClientHello (%d bytes)", len(got), len(fakeCH))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fallback to receive unauthenticated ClientHello")
	}
	resp, err := io.ReadAll(probe)
	if err != nil || string(resp) != "FALLBACK-OK" {
		t.Fatalf("probe got %q err=%v, want FALLBACK-OK", resp, err)
	}
}

func TestTCPTransportChangePendingDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tw := &tcpServerWire{in: make(chan tcpPacket, 1), changed: make(chan struct{}), closed: make(chan struct{})}
		result := make(chan error, 1)
		go func() { _, _, err := tw.ReadFromUDP(make([]byte, 1)); result <- err }()
		synctest.Wait()
		_ = tw.SetReadDeadline(time.Now().Add(time.Second))
		synctest.Wait()
		_ = tw.SetReadDeadline(time.Time{})
		time.Sleep(2 * time.Second)
		select {
		case err := <-result:
			t.Fatalf("cancelled deadline returned %v", err)
		default:
		}
		_ = tw.SetReadDeadline(time.Now())
		if err := <-result; err != os.ErrDeadlineExceeded {
			t.Fatalf("deadline: %v", err)
		}
		_ = tw.SetReadDeadline(time.Time{})
		tw.in <- tcpPacket{data: []byte{1}}
		if n, _, err := tw.ReadFromUDP(make([]byte, 1)); err != nil || n != 1 {
			t.Fatalf("after reset: %d %v", n, err)
		}
	})
}

func TestTCPTransportResumePartialRead(t *testing.T) {
	for _, cut := range []int{2, 6} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		cw := &tcpRecordConn{conn: a}
		frame := []byte{tlsRecAppData, tlsRecMajor, tlsRecMinor, 0, 3, 1, 2, 3}
		go func() { _, _ = b.Write(frame[:cut]); _ = a.SetReadDeadline(time.Now()) }()
		dst := make([]byte, 3)
		if _, err := cw.Read(dst); !os.IsTimeout(err) {
			t.Fatalf("cut %d: %v", cut, err)
		}
		_ = a.SetReadDeadline(time.Now().Add(time.Second))
		go func() { _, _ = b.Write(frame[cut:]) }()
		if n, err := cw.Read(dst); err != nil || !bytes.Equal(dst[:n], frame[5:]) {
			t.Fatalf("cut %d: %x %v", cut, dst[:n], err)
		}
	}
}

func TestTCPTransportCancelPendingPreamble(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := dialTCPWire(ctx, net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()), nil, nil, "example.com")
		if err == nil {
			_ = c.Close()
		}
		result <- err
	}()
	_ = ln.SetDeadline(time.Now().Add(3 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err != context.Canceled {
			t.Fatalf("cancelled dial: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel left preamble blocked")
	}
}

func TestTCPTransportStopFallback(t *testing.T) {
	site, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	tw, err := listenTCPWire("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tw.Close()
	tw.setFallback(site.Addr().String())
	peer, err := net.DialTimeout("tcp", tw.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := peer.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = site.SetDeadline(time.Now().Add(3 * time.Second))
	upstream, err := site.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(upstream, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []net.Conn{peer, upstream} {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatalf("fallback still open: %v", err)
		}
	}
}
