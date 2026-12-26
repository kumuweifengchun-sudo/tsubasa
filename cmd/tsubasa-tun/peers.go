// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// loadPeers reads the -peers file: one section per client, holding the client's
// own password and the inner addresses it may use.
//
//	[alice]
//	password = "a long random secret of her own"
//	ips = ["10.9.0.2"]
//
//	[bob]
//	password = "another"
//	ips = ["10.9.0.3", "10.9.1.0/24"]
//
//	[carol]
//	password = "a third"
//	ips = "none"
//
// An address without a prefix length is that one address. "none" says, as it
// has to be said, that the client has no inner address: it is served streams
// alone (-streams), and its inner packets are refused.
func loadPeers(path string) ([]relay.Peer, error) {
	d, err := conf.ParseFile(path)
	if err != nil {
		return nil, err
	}
	derived.Lock()
	defer derived.Unlock()
	if !derived.hasKey {
		_, _ = crand.Read(derived.macKey[:])
		derived.hasKey = true
	}
	mac := func(pw string) (tag [32]byte) {
		h := hmac.New(sha256.New, derived.macKey[:])
		_, _ = h.Write([]byte(pw))
		h.Sum(tag[:0])
		return tag
	}
	keys := map[[32]byte][]byte{}
	var fresh []string
	var freshTags [][32]byte
	peers, err := peersFromDoc(d, func(pw string) []byte {
		tag := mac(pw)
		if _, seen := keys[tag]; !seen {
			if keys[tag] = derived.keys[tag]; keys[tag] == nil {
				fresh = append(fresh, pw)
				freshTags = append(freshTags, tag)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(peers) > relay.MaxClients {
		return nil, fmt.Errorf("peers: %d clients, at most %d", len(peers), relay.MaxClients)
	}
	for i, k := range derivePSKs(fresh...) {
		keys[freshTags[i]] = k
	}
	derived.keys = keys
	return peersFromDoc(d, func(pw string) []byte { return keys[mac(pw)] })
}

// derived is the key of each password in the file as it was last read, keyed
// by a per-process random-keyed HMAC so plaintext passwords are not retained
// in heap memory across reloads.
var derived struct {
	sync.Mutex
	macKey [32]byte
	hasKey bool
	keys   map[[32]byte][]byte
}

var derivePSKs = crypto.DerivePSKs // tests count what it is asked for

// peersFromDoc is the file's clients, each under the key derive gives its password.
func peersFromDoc(d *conf.Doc, derive func(string) []byte) ([]relay.Peer, error) {
	var names []string
	seen := make(map[string]bool)
	for _, key := range d.Keys() {
		name, field, ok := strings.Cut(key, ".")
		if !ok {
			return nil, fmt.Errorf("peers: %q is outside any [client] section", key)
		}
		if field != "password" && field != "ips" && field != "refuse" {
			return nil, fmt.Errorf("peers: [%s] has an unknown key %q (want password, ips, refuse)", name, field)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("peers: no [client] sections")
	}
	peers := make([]relay.Peer, 0, len(names))
	for _, name := range names {
		pw := d.Str(name+".password", "")
		if pw == "" {
			return nil, fmt.Errorf("peers: [%s] has no password", name)
		}
		p := relay.Peer{Name: name, PSK: derive(pw), Refuse: strings.TrimSpace(d.Str(name+".refuse", ""))}
		ips := d.Strs(name + ".ips")
		if len(ips) == 1 && strings.TrimSpace(ips[0]) == "none" {
			p.StreamsOnly = true
			peers = append(peers, p)
			continue
		}
		for _, raw := range ips {
			raw = strings.TrimSpace(raw)
			if raw == "none" {
				return nil, fmt.Errorf("peers: [%s]: \"none\" stands alone, for a client served streams only, not beside addresses", name)
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				addr, aerr := netip.ParseAddr(raw)
				if aerr != nil {
					return nil, fmt.Errorf("peers: [%s]: %q is neither an address nor a CIDR", name, raw)
				}
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
			if pfx != pfx.Masked() {
				return nil, fmt.Errorf("peers: [%s]: %s has bits set beyond its prefix length (did you mean %s?)", name, raw, pfx.Masked())
			}
			p.AllowedIPs = append(p.AllowedIPs, pfx)
		}
		if len(p.AllowedIPs) == 0 {
			return nil, fmt.Errorf("peers: [%s] has no ips: a client with a key of its own is bound to its inner addresses, or has ips = \"none\" to be served streams only (-streams)", name)
		}
		peers = append(peers, p)
	}
	return peers, nil
}
