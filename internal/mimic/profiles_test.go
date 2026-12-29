// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	mrand "math/rand/v2"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

func TestBrowserProfilesHandshake(t *testing.T) {
	psk := crypto.DerivePSK("profiles-test-pw")
	cases := []struct {
		name     string
		wantName string
		wantSize int
	}{
		{"", "chrome", 1250},
		{"chrome", "chrome", 1250},
		{"edge", "edge", 1250},
	}

	srv := NewServer([][]byte{psk}, DefaultShape)
	for _, tc := range cases {
		t.Run(tc.wantName+"_"+tc.name, func(t *testing.T) {
			prof := ProfileFor(tc.name)
			if prof.Name != tc.wantName {
				t.Fatalf("got profile %q, want %q", prof.Name, tc.wantName)
			}
			if prof.Shape.Datagram != tc.wantSize {
				t.Fatalf("got datagram size %d, want %d", prof.Shape.Datagram, tc.wantSize)
			}
			tmpl, err := prof.Template()
			if err != nil {
				t.Fatalf("template: %v", err)
			}
			rng := mrand.New(mrand.NewPCG(1, 2))
			hs, flight, err := tmpl.Open(Opening{
				PSK:        psk,
				ServerName: "developer.mozilla.org",
				QUICParams: prof.Params(rng),
				Shape:      prof.Shape,
				Rand:       rng,
				Caps:       crypto.Capabilities,
			})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if len(flight) == 0 || len(flight[0]) != tc.wantSize {
				t.Fatalf("flight[0] len = %d, want %d", len(flight[0]), tc.wantSize)
			}
			ans, srvSess, _, err := srv.Answer(flight, make([]byte, connIDLen))
			if err != nil {
				t.Fatalf("server answer: %v", err)
			}
			var cliSess *crypto.Session
			for _, d := range ans {
				s, err := hs.Receive(d)
				if err != nil {
					t.Fatalf("client receive: %v", err)
				}
				if s != nil {
					cliSess = s
					break
				}
			}
			if cliSess == nil || srvSess == nil {
				t.Fatal("handshake did not complete")
			}
			wire := cliSess.Seal([]byte("hello"))
			got, err := srvSess.Open(wire)
			if err != nil || string(got) != "hello" {
				t.Fatalf("roundtrip failed: got=%q err=%v", got, err)
			}
		})
	}
}
