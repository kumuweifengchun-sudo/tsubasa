// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
)

type fakeDialer struct {
	openTCP func(addr string) (net.Conn, error)
	openUDP func(addr string) (relay.DatagramFlow, error)
}

func (f *fakeDialer) OpenStream(addr string) (net.Conn, error)       { return f.openTCP(addr) }
func (f *fakeDialer) OpenUDP(addr string) (relay.DatagramFlow, error) { return f.openUDP(addr) }

type fakeUDPFlow struct {
	ch       chan []byte
	closed   chan struct{}
	deadline time.Time
}

func newFakeUDPFlow() *fakeUDPFlow {
	return &fakeUDPFlow{ch: make(chan []byte, 8), closed: make(chan struct{})}
}

func (f *fakeUDPFlow) SendDatagram(p []byte) error {
	cp := append([]byte("echo:"), p...)
	select {
	case f.ch <- cp:
		return nil
	case <-f.closed:
		return net.ErrClosed
	}
}

func (f *fakeUDPFlow) ReadDatagram() ([]byte, error) {
	var timer <-chan time.Time
	if !f.deadline.IsZero() {
		d := time.Until(f.deadline)
		if d <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case p := <-f.ch:
		return p, nil
	case <-timer:
		return nil, os.ErrDeadlineExceeded
	case <-f.closed:
		return nil, net.ErrClosed
	}
}

func (f *fakeUDPFlow) SetReadDeadline(t time.Time) error { f.deadline = t; return nil }
func (f *fakeUDPFlow) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func TestSOCKS5ConnectAndUDPAssociate(t *testing.T) {
	var gotTCPTarget, gotUDPTarget string
	dialer := &fakeDialer{
		openTCP: func(addr string) (net.Conn, error) {
			gotTCPTarget = addr
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.Copy(c2, c2)
			}()
			return c1, nil
		},
		openUDP: func(addr string) (relay.DatagramFlow, error) {
			gotUDPTarget = addr
			return newFakeUDPFlow(), nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &socks5Server{dialer: dialer}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	t.Run("TCP CONNECT domain", func(t *testing.T) {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		// Greeting
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		var resp [2]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			t.Fatal(err)
		}
		if resp != [2]byte{0x05, 0x00} {
			t.Fatalf("greeting reply = %x", resp)
		}

		// CONNECT example.com:443
		host := "example.com"
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		req = binary.BigEndian.AppendUint16(req, 443)
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}

		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatal(err)
		}
		if rep[0] != 0x05 || rep[1] != 0x00 {
			t.Fatalf("connect reply = %x", rep)
		}
		if gotTCPTarget != "example.com:443" {
			t.Fatalf("target = %q, want example.com:443", gotTCPTarget)
		}

		msg := []byte("hello streams")
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	})

	t.Run("UDP ASSOCIATE domain", func(t *testing.T) {
		tcpConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer tcpConn.Close()

		if _, err := tcpConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		var greet [2]byte
		if _, err := io.ReadFull(tcpConn, greet[:]); err != nil {
			t.Fatal(err)
		}

		// UDP ASSOCIATE 0.0.0.0:0
		if _, err := tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(tcpConn, rep[:]); err != nil {
			t.Fatal(err)
		}
		if rep[0] != 0x05 || rep[1] != 0x00 || rep[3] != 0x01 {
			t.Fatalf("udp associate reply = %x", rep)
		}
		udpAddr := &net.UDPAddr{
			IP:   net.IP(rep[4:8]),
			Port: int(binary.BigEndian.Uint16(rep[8:10])),
		}

		uc, err := net.DialUDP("udp", nil, udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()

		host := "dns.google"
		pkt := []byte{0x00, 0x00, 0x00, 0x03, byte(len(host))}
		pkt = append(pkt, host...)
		pkt = binary.BigEndian.AppendUint16(pkt, 53)
		pkt = append(pkt, []byte("ping")...)
		if _, err := uc.Write(pkt); err != nil {
			t.Fatal(err)
		}

		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rbuf := make([]byte, 512)
		n, err := uc.Read(rbuf)
		if err != nil {
			t.Fatal(err)
		}
		if gotUDPTarget != "dns.google:53" {
			t.Fatalf("udp target = %q, want dns.google:53", gotUDPTarget)
		}
		wantHdr := pkt[:3+1+1+len(host)+2]
		if !bytes.HasPrefix(rbuf[:n], wantHdr) {
			t.Fatalf("reply header mismatch: got %x want prefix %x", rbuf[:n], wantHdr)
		}
		payload := rbuf[len(wantHdr):n]
		if string(payload) != "echo:ping" {
			t.Fatalf("udp payload = %q, want echo:ping", payload)
		}
	})

	cancel()
	_ = ln.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned %v", err)
	}
}

func TestSOCKS5EndToEndWithRelayStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local TCP echo target (via Config.Dial so loopback isn't refused by server's default dialer).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	// Local UDP echo target.
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("udp:"), buf[:n]...), from)
		}
	}()

	// Real tsubasa server with Streams enabled.
	srvConn, err := relay.ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	psk := crypto.DerivePSK("test-socks5-streams-secret")
	srvCfg := relay.Config{
		PSK:     psk,
		MaxWire: 1452,
		FEC:     relay.FECConfig{Enabled: true},
		Obfs:    true,
		Streams: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	srv := relay.NewServer(srvConn, udpTarget.LocalAddr().(*net.UDPAddr), srvCfg)
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Run(ctx) }()

	// Real tsubasa client with nullPacketIO.
	app := newNullPacketIO(ctx)
	defer app.Close()
	cliCfg := relay.Config{
		PSK:       psk,
		MaxWire:   1452,
		Calibrate: false,
		FEC:       relay.FECConfig{Enabled: true},
		Obfs:      true,
		Reorder:   true,
	}
	client := relay.NewPacketClient(app, []*net.UDPAddr{srvConn.LocalAddr().(*net.UDPAddr)}, cliCfg, 5*time.Second)
	if err := client.Start(ctx); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	if !client.StreamsAvailable() {
		t.Fatal("expected StreamsAvailable() == true")
	}
	if !client.DatagramsAvailable() {
		t.Fatal("expected DatagramsAvailable() == true")
	}

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	socks := &socks5Server{dialer: client}
	go func() { _ = socks.Serve(ctx, socksLn) }()

	// Test TCP through real tsubasa stream.
	tc, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if _, err := tc.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(tc, greet[:]); err != nil {
		t.Fatal(err)
	}
	ea := echoLn.Addr().(*net.TCPAddr)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ea.IP.To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(ea.Port))
	if _, err := tc.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(tc, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("TCP connect failed: %x", rep)
	}
	want := []byte("full-speed tsubasa stream over socks5!")
	if _, err := tc.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("TCP echo = %q, want %q", got, want)
	}

	// Test UDP ASSOCIATE through real tsubasa DatagramFlow.
	ucCtrl, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ucCtrl.Close()
	_, _ = ucCtrl.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(ucCtrl, greet[:])
	_, _ = ucCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(ucCtrl, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("UDP associate failed: %x", rep)
	}
	relayUDPAddr := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	uc, err := net.DialUDP("udp", nil, relayUDPAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	ua := udpTarget.LocalAddr().(*net.UDPAddr)
	pkt := []byte{0x00, 0x00, 0x00, 0x01}
	pkt = append(pkt, ua.IP.To4()...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(ua.Port))
	pkt = append(pkt, []byte("hello-udp")...)
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	rbuf := make([]byte, 512)
	n, err := uc.Read(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	if string(rbuf[10:n]) != "udp:hello-udp" {
		t.Fatalf("UDP echo = %q, want udp:hello-udp", rbuf[10:n])
	}

	cancel()
	_ = socksLn.Close()
	_ = srvConn.Close()
	<-srvDone
}
