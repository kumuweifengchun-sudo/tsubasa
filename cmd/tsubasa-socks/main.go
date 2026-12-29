// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-socks runs a local SOCKS5 proxy (TCP CONNECT + UDP ASSOCIATE)
// backed by tsubasa's reliable streams (OpenStream / OpenUDP). Point a proxy
// client such as FlClash, Mihomo, or sing-box at the listen address to carry
// TCP as streams at full speed over lossy paths, without needing a TUN device
// or root privileges.
//
//	tsubasa-socks -link 'tsubasa://PASSWORD@server.example:15300?obfs=tls'
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/subscribe"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "local SOCKS5 listen address (TCP + UDP ASSOCIATE)")
	linkURI := flag.String("link", "", "tsubasa:// share-link (or set TSUBASA_LINK env; overrides server/password/obfs/look/via)")
	server := flag.String("server", "", "tsubasa-tun server address(es), comma-separated for failover")
	via := flag.String("via", "", "first relay address(es) when reaching the server through a chain, comma-separated")
	viaPassword := flag.String("via-password", "", "password of the chain's first relay (prefer TSUBASA_VIA_PASSWORD env)")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	fecOn := flag.Bool("fec", false, "packet-layer FEC (off by default: streams repair themselves)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 0, "FEC minimum repairs per generation asked of the peer")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget")
	harq := flag.Bool("harq", true, "FEC HARQ")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' discovers it, 'none' disables")
	calibrate := flag.Bool("calibrate", true, "self-calibrate the drop window + path MTU")
	pmtu := flag.Bool("pmtu", true, "discover the path MTU during calibration")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation")
	obfsPrefix := flag.String("obfs-prefix", "tls", "obfs prefix: none|tls")
	look := flag.String("look", "", "wire disguise: '' or 'quic'")
	lookName := flag.String("look-name", "", "with -look quic: SNI server name")
	transport := flag.String("transport", "udp", "datagram transport: udp|tcp|faketcp|auto")
	paths := flag.Int("paths", 1, "UDP paths to open (1 is recommended on mobile and for streams)")
	keepalive := flag.Duration("keepalive", 15*time.Second, "keepalive interval (0 disables)")
	hop := flag.Duration("hop", 0, "re-handshake on fresh source ports after roughly this interval (0 disables)")
	maxRate := flag.String("max-rate", "", "upload rate cap for streams, e.g. 30M (empty: unlimited)")
	connWindow := flag.String("conn-window", "", "stream connection receive window, e.g. 16M (empty: default 32M)")
	dnsAddr := flag.String("dns", "", "optional fallback DNS server(s) for resolving a domain in -server/-link when system DNS is unavailable")
	metricsAddr := flag.String("metrics", "", "optional metrics HTTP address (e.g. 127.0.0.1:9300)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print version and exit")

	// When Termux's libtermux-exec launches a static Go binary via
	// /system/bin/linker64 on Android 10+, os.Args[0] may be the linker and
	// os.Args[1] the program path, causing flag.Parse() to stop early.
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		b0, b1 := filepath.Base(os.Args[0]), filepath.Base(os.Args[1])
		if b0 == "linker64" || b0 == "linker" || b1 == "tsubasa-socks" {
			os.Args = os.Args[1:]
		}
	}
	flag.Parse()

	if *showVersion {
		version.Print("tsubasa-socks")
		return
	}

	rawLink := strings.TrimSpace(*linkURI)
	if rawLink == "" {
		rawLink = strings.TrimSpace(os.Getenv("TSUBASA_LINK"))
	}

	srvSpec := *server
	viaSpec := *via
	pwStr := *password
	viaPwStr := *viaPassword
	if viaPwStr == "" {
		viaPwStr = os.Getenv("TSUBASA_VIA_PASSWORD")
	}
	useObfs := *obfsOn
	prefix := *obfsPrefix
	useLook := *look
	useLookName := *lookName
	useTransport := *transport
	var pubKey string

	if rawLink != "" {
		node, err := subscribe.ParseURI(rawLink)
		if err != nil {
			log.Fatalf("tsubasa-socks: parse -link: %v", err)
		}
		switch node.Transport {
		case "", "udp":
			useTransport = "udp"
		case "tcp", "faketcp":
			useTransport = node.Transport
		case "faketcp-auto":
			useTransport = "auto"
		default:
			log.Fatalf("tsubasa-socks: transport %q in link is not supported for datagram streams", node.Transport)
		}
		if node.Via != "" {
			viaSpec = node.Server
			viaPwStr = node.Via
			srvSpec = ""
		} else {
			srvSpec = node.Server
		}
		if node.Password != "" {
			pwStr = node.Password
		}
		pubKey = node.Pub
		useObfs = node.Obfs
		if node.ObfsPrefix != "" {
			prefix = node.ObfsPrefix
		}
		useLook = node.Look
		if node.SNI != "" {
			useLookName = node.SNI
		}
	}

	if srvSpec == "" && viaSpec == "" {
		log.Fatal("tsubasa-socks: -link (or TSUBASA_LINK) or -server is required")
	}

	pw, err := relay.Password(pwStr)
	if err != nil {
		log.Fatalf("tsubasa-socks: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-socks: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-socks: %v", err)
	}

	calOn := *calibrate
	if useLook != "" || useTransport == "tcp" {
		explicitCal := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "calibrate" {
				explicitCal = true
			}
		})
		if !explicitCal {
			calOn = false
		}
	}

	cfg := relay.Config{
		PSK:        crypto.DerivePSK(pw),
		Win:        win,
		MaxWire:    *mtu,
		Policy:     pol,
		Calibrate:  calOn,
		FEC:        relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		Obfs:       useObfs,
		ObfsPrefix: prefix,
		Look:       useLook,
		LookName:   useLookName,
		Transport:  useTransport,
		Reorder:    false,
		Paths:      *paths,
		Hop:        *hop,
	}
	if pubKey != "" {
		pub, err := crypto.ParseStaticPubKey(pubKey)
		if err != nil {
			log.Fatalf("tsubasa-socks: pub: %v", err)
		}
		cfg.PSK, err = crypto.MixStaticPSK(cfg.PSK, pub)
		if err != nil {
			log.Fatalf("tsubasa-socks: mix pub: %v", err)
		}
	}
	cfg.Calib.DiscoverMTU = *pmtu
	if *maxRate != "" {
		if cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {
			log.Fatalf("tsubasa-socks: -max-rate: %v", err)
		}
	}
	if *connWindow != "" {
		if cfg.ConnWindow, err = relay.ParseConnWindow(*connWindow); err != nil {
			log.Fatalf("tsubasa-socks: -conn-window: %v", err)
		}
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-socks ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	cfg.OnSession = func(srv string, streams bool) {
		if streams {
			log.Printf("tsubasa-socks: session up with %s (the exit takes streams)", srv)
		} else {
			log.Printf("tsubasa-socks: WARNING: %s does NOT have -streams enabled; start tsubasa-tun with -streams on the server", srv)
		}
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-socks: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := newNullPacketIO(ctx)
	defer app.Close()

	var client *relay.Client
	if viaSpec != "" {
		if viaPwStr == "" {
			log.Fatal("tsubasa-socks: -via requires -via-password or TSUBASA_VIA_PASSWORD (or via= in -link)")
		}
		relays, err := resolveUDPAddrs(ctx, viaSpec, *dnsAddr)
		if err != nil {
			log.Fatalf("tsubasa-socks: resolve -via: %v", err)
		}
		hopCfg, innerCfg := cfg, cfg
		hopCfg.PSK = crypto.DerivePSK(viaPwStr)
		innerCfg.MaxWire, _ = relay.CarriedSizes(cfg.MaxWire)
		client = relay.NewCarriedClientVia(app, relays, hopCfg, innerCfg, *keepalive)
		log.Printf("tsubasa-socks: connecting via relay %v | fec=%v obfs=%v look=%q", relays, *fecOn, useObfs, useLook)
	} else {
		servers, err := resolveUDPAddrs(ctx, srvSpec, *dnsAddr)
		if err != nil {
			log.Fatalf("tsubasa-socks: resolve -server: %v", err)
		}
		client = relay.NewPacketClient(app, servers, cfg, *keepalive)
		log.Printf("tsubasa-socks: connecting to %v | fec=%v obfs=%v look=%q", servers, *fecOn, useObfs, useLook)
	}

	if err := client.Start(ctx); err != nil {
		log.Fatalf("tsubasa-socks: start tunnel: %v", err)
	}

	if *metricsAddr != "" {
		stopMetrics, err := metrics.Serve(*metricsAddr, client.Stats, client.Hops)
		if err != nil {
			log.Fatalf("tsubasa-socks: metrics: %v", err)
		}
		defer stopMetrics()
		log.Printf("tsubasa-socks: metrics at http://%s/", *metricsAddr)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("tsubasa-socks: listen %s: %v", *listen, err)
	}
	defer ln.Close()
	context.AfterFunc(ctx, func() { _ = ln.Close() })

	if ta, ok := ln.Addr().(*net.TCPAddr); ok && !ta.IP.IsLoopback() {
		log.Printf("tsubasa-socks: WARNING: listening on non-loopback address %s without SOCKS5 authentication", ln.Addr())
	}
	log.Printf("tsubasa-socks: SOCKS5 listening on %s (TCP streams + UDP datagrams)", ln.Addr())

	srv := &socks5Server{
		dialer:  client,
		verbose: *verbose,
	}
	if err := srv.Serve(ctx, ln); err != nil && ctx.Err() == nil {
		log.Fatalf("tsubasa-socks: serve: %v", err)
	}
}

func resolveUDPAddrs(ctx context.Context, spec, fallbackDNS string) ([]*net.UDPAddr, error) {
	var out []*net.UDPAddr
	for _, s := range strings.Split(spec, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			if fa, ferr := resolveUDPWithFallback(ctx, s, fallbackDNS); ferr == nil {
				a, err = fa, nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no server address provided")
	}
	return out, nil
}

func resolveUDPWithFallback(ctx context.Context, addr, fallbackDNS string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ns := range strings.Split(fallbackDNS, ",") {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", ns)
			},
		}
		qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := r.LookupIPAddr(qctx, host)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range ips {
			if ip4 := ip.IP.To4(); ip4 != nil {
				return &net.UDPAddr{IP: ip4, Port: port}, nil
			}
		}
		if len(ips) > 0 {
			return &net.UDPAddr{IP: ips[0].IP, Port: port, Zone: ips[0].Zone}, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no IP found for %q", host)
	}
	return nil, lastErr
}

// nullPacketIO satisfies relay.PacketIO for a streams-only client that does
// not carry raw IP packets from a TUN device.
type nullPacketIO struct {
	ctx  context.Context
	done chan struct{}
	once sync.Once
}

func newNullPacketIO(ctx context.Context) *nullPacketIO {
	return &nullPacketIO{ctx: ctx, done: make(chan struct{})}
}

func (n *nullPacketIO) ReadPacket() ([]byte, error) {
	select {
	case <-n.done:
		return nil, net.ErrClosed
	case <-n.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (n *nullPacketIO) WritePacket([]byte) error { return nil }

func (n *nullPacketIO) Close() error {
	n.once.Do(func() { close(n.done) })
	return nil
}
