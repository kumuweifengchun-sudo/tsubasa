// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

const (
	tunStreamNICID       = 1
	tunStreamDialTimeout = 10 * time.Second
	tunStreamUDPIdle     = 60 * time.Second
	tunStreamMaxUDPRelay = 2048
	tunStreamMaxFlows    = 65536

	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10

	tunFlowIdle    = 30 * time.Minute
	tunFlowClosing = time.Minute
	tunUDPFlowIdle = 2 * time.Minute
	tunFlowSweep   = 30 * time.Second
)

var (
	tunTCPCopyPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}
	tunUDPCopyPool = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
)

type streamClientOpener interface {
	StreamsAvailable() bool
	OpenStream(addr string) (net.Conn, error)
	DatagramsAvailable() bool
	OpenUDP(addr string) (relay.DatagramFlow, error)
}

type streamClientBox struct {
	streamClientOpener
}

type tunFlowKey struct {
	src, dst netip.AddrPort
	udp      bool
}

type tunFlowState struct {
	stream  bool
	closing bool
	last    time.Time
}

// tunStreamRouter terminates outbound TCP/UDP flows from the TUN in a tuned
// gVisor userspace stack and forwards them over tsubasa's reliable stream
// layer (OpenStream / OpenUDP). ICMP, non-initial packets of pre-existing
// flows, and traffic to the TUN's own subnet fall back to raw packets.
type tunStreamRouter struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	out    func([]byte) error
	client atomic.Pointer[streamClientBox]
	own4   netip.Prefix
	own6   netip.Prefix

	ctx       context.Context
	cancel    context.CancelFunc
	relayMu   sync.Mutex
	relays    sync.WaitGroup
	udpSem    chan struct{}
	closeOnce sync.Once

	flowMu    sync.Mutex
	flows     map[tunFlowKey]*tunFlowState
	lastSweep time.Time
	now       func() time.Time
}

func newTunStreamRouter(mtu uint32, out func([]byte) error, own4, own6 netip.Prefix) (*tunStreamRouter, error) {
	if mtu < 576 || mtu > 65535 {
		return nil, fmt.Errorf("invalid stream MTU %d", mtu)
	}
	if out == nil {
		return nil, errors.New("stream router requires packet output")
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(2048, mtu, "")
	keep := false
	defer func() {
		if !keep {
			ep.Close()
			s.Close()
		}
	}()
	if err := s.CreateNIC(tunStreamNICID, ep); err != nil {
		return nil, fmt.Errorf("gvisor create NIC: %s", err)
	}
	if err := s.SetPromiscuousMode(tunStreamNICID, true); err != nil {
		return nil, fmt.Errorf("gvisor promiscuous: %s", err)
	}
	if err := s.SetSpoofing(tunStreamNICID, true); err != nil {
		return nil, fmt.Errorf("gvisor spoofing: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunStreamNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunStreamNICID},
	})
	// Tune gVisor TCP for high-BDP paths: SACK + autotuned 8 MiB send/recv windows.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange)
	sndRange := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange)

	ctx, cancel := context.WithCancel(context.Background())
	r := &tunStreamRouter{
		stack:  s,
		ep:     ep,
		out:    out,
		own4:   own4,
		own6:   own6,
		ctx:    ctx,
		cancel: cancel,
		udpSem: make(chan struct{}, tunStreamMaxUDPRelay),
		flows:  make(map[tunFlowKey]*tunFlowState),
		now:    time.Now,
	}
	tcpFwd := tcp.NewForwarder(s, 0, 2048, r.onTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, r.onUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	keep = true
	return r, nil
}

func (r *tunStreamRouter) setClient(c streamClientOpener) {
	r.client.Store(&streamClientBox{c})
}

func (r *tunStreamRouter) run(ctx context.Context) {
	for {
		pkb := r.ep.ReadContext(ctx)
		if pkb == nil {
			return
		}
		buf := pkb.ToBuffer()
		_ = r.out(buf.Flatten())
		buf.Release()
		pkb.DecRef()
	}
}

func (r *tunStreamRouter) close() {
	r.closeOnce.Do(func() {
		r.relayMu.Lock()
		r.cancel()
		r.relayMu.Unlock()
		r.ep.Close()
		r.stack.Close()
		r.relays.Wait()
	})
}

func (r *tunStreamRouter) inject(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	r.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

func (r *tunStreamRouter) available(isUDP bool, dst netip.Addr) bool {
	b := r.client.Load()
	if b == nil {
		return false
	}
	if (r.own4.IsValid() && r.own4.Contains(dst)) || (r.own6.IsValid() && r.own6.Contains(dst)) {
		return false
	}
	if isUDP {
		return b.DatagramsAvailable()
	}
	return b.StreamsAvailable()
}

func (r *tunStreamRouter) RouteOutbound(pkt []byte) bool {
	k, flags, ok := parseTCPFlow(pkt)
	if !ok {
		var isUDP bool
		if k, isUDP = parseUDPFlow(pkt); !isUDP {
			return true // ICMP, IPv4 fragments, IPv6 extension headers stay in raw tunnel
		}
		flags = tcpFlagSYN
	}
	now := r.now()
	r.flowMu.Lock()
	f := r.flows[k]
	if f == nil {
		if flags&tcpFlagSYN == 0 || flags&tcpFlagACK != 0 {
			r.flowMu.Unlock()
			return true
		}
		if len(r.flows) >= tunStreamMaxFlows {
			r.sweepLocked(now)
			if len(r.flows) >= tunStreamMaxFlows {
				r.flowMu.Unlock()
				return true
			}
		}
		f = &tunFlowState{stream: r.available(k.udp, k.dst.Addr())}
		r.flows[k] = f
	}
	f.last = now
	if flags&(tcpFlagFIN|tcpFlagRST) != 0 {
		f.closing = true
	}
	useStream := f.stream
	if now.Sub(r.lastSweep) >= tunFlowSweep {
		r.sweepLocked(now)
	}
	r.flowMu.Unlock()
	if !useStream {
		return true
	}
	r.inject(pkt)
	return false
}

func (r *tunStreamRouter) RouteInbound([]byte) bool { return true }

func (r *tunStreamRouter) sweepLocked(now time.Time) {
	r.lastSweep = now
	for k, f := range r.flows {
		idle := now.Sub(f.last)
		if idle > tunFlowIdle || (f.closing && idle > tunFlowClosing) || (k.udp && idle > tunUDPFlowIdle) {
			delete(r.flows, k)
		}
	}
}

func (r *tunStreamRouter) onTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	var wq waiter.Queue
	ep, terr := req.CreateEndpoint(&wq)
	if terr != nil {
		req.Complete(true)
		return
	}
	req.Complete(false)
	go r.relayTCP(gonet.NewTCPConn(&wq, ep), id)
}

func (r *tunStreamRouter) onUDP(req *udp.ForwarderRequest) bool {
	select {
	case r.udpSem <- struct{}{}:
	default:
		return false
	}
	id := req.ID()
	var wq waiter.Queue
	ep, terr := req.CreateEndpoint(&wq)
	if terr != nil {
		<-r.udpSem
		return false
	}
	go func() {
		defer func() { <-r.udpSem }()
		r.relayUDP(gonet.NewUDPConn(&wq, ep), id)
	}()
	return true
}

func (r *tunStreamRouter) registerRelay() bool {
	r.relayMu.Lock()
	defer r.relayMu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.relays.Add(1)
	return true
}

func (r *tunStreamRouter) relayTCP(app net.Conn, id stack.TransportEndpointID) {
	if !r.registerRelay() {
		_ = app.Close()
		return
	}
	defer r.relays.Done()
	defer app.Close()
	stopApp := context.AfterFunc(r.ctx, func() { _ = app.Close() })
	defer stopApp()

	b := r.client.Load()
	if b == nil {
		return
	}
	remote, err := b.OpenStream(endpointDst(id))
	if err != nil {
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(r.ctx, func() { _ = remote.Close() })
	defer stopRemote()

	spliceStreams(app, remote)
}

func (r *tunStreamRouter) relayUDP(app net.Conn, id stack.TransportEndpointID) {
	if !r.registerRelay() {
		_ = app.Close()
		return
	}
	defer r.relays.Done()
	defer app.Close()
	stopApp := context.AfterFunc(r.ctx, func() { _ = app.Close() })
	defer stopApp()

	b := r.client.Load()
	if b == nil {
		return
	}
	flow, err := b.OpenUDP(endpointDst(id))
	if err != nil {
		return
	}
	defer flow.Close()
	stopFlow := context.AfterFunc(r.ctx, func() { _ = flow.Close() })
	defer stopFlow()

	remote := &tunDatagramConn{f: flow, remote: endpointDst(id)}
	spliceUDP(app, remote, tunStreamUDPIdle)
}

func spliceStreams(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		bp := tunTCPCopyPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		tunTCPCopyPool.Put(bp)
		if err != nil {
			_ = a.Close()
			_ = b.Close()
			done <- struct{}{}
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

func spliceUDP(a, b net.Conn, idle time.Duration) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		bp := tunUDPCopyPool.Get().(*[]byte)
		buf := *bp
		var deadline time.Time
		refresh := idle / 2
		for {
			now := time.Now()
			if deadline.IsZero() || deadline.Sub(now) < refresh {
				deadline = now.Add(idle)
				_ = src.SetReadDeadline(deadline)
			}
			n, err := src.Read(buf)
			if n > 0 || err == nil {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		tunUDPCopyPool.Put(bp)
		_ = dst.Close()
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

type tunDatagramConn struct {
	f      relay.DatagramFlow
	remote string
}

func (c *tunDatagramConn) Read(p []byte) (int, error) {
	b, err := c.f.ReadDatagram()
	if err != nil {
		return 0, err
	}
	return copy(p, b), nil
}

func (c *tunDatagramConn) Write(p []byte) (int, error) {
	if err := c.f.SendDatagram(p); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
		return 0, err
	}
	return len(p), nil
}

func (c *tunDatagramConn) Close() error                       { return c.f.Close() }
func (c *tunDatagramConn) LocalAddr() net.Addr                { return tunDGAddr("local") }
func (c *tunDatagramConn) RemoteAddr() net.Addr               { return tunDGAddr(c.remote) }
func (c *tunDatagramConn) SetDeadline(t time.Time) error      { return c.f.SetReadDeadline(t) }
func (c *tunDatagramConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *tunDatagramConn) SetWriteDeadline(t time.Time) error { return nil }

type tunDGAddr string

func (a tunDGAddr) Network() string { return "udp" }
func (a tunDGAddr) String() string  { return string(a) }

func endpointDst(id stack.TransportEndpointID) string {
	ip := net.IP(id.LocalAddress.AsSlice())
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort)))
}

func parseTCPFlow(pkt []byte) (k tunFlowKey, flags byte, ok bool) {
	if len(pkt) < 1 {
		return k, 0, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 6 {
			return k, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return k, 0, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 6 {
			return k, 0, false
		}
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return k, 0, false
	}
	if len(pkt) < off+14 {
		return k, 0, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return tunFlowKey{src: netip.AddrPortFrom(src, sp), dst: netip.AddrPortFrom(dst, dp)}, pkt[off+13], true
}

func parseUDPFlow(pkt []byte) (k tunFlowKey, ok bool) {
	if len(pkt) < 1 {
		return k, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 17 {
			return k, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return k, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 17 {
			return k, false
		}
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return k, false
	}
	if len(pkt) < off+8 {
		return k, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return tunFlowKey{src: netip.AddrPortFrom(src, sp), dst: netip.AddrPortFrom(dst, dp), udp: true}, true
}

var _ relay.PacketRouter = (*tunStreamRouter)(nil)
