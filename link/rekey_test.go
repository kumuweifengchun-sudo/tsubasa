// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestUnnegotiatedFieldRekeyIgnored(t *testing.T) {
	psk := crypto.DerivePSK("link-rekey-test")
	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	init.Announce(crypto.Capabilities &^ crypto.CapPQ)
	resp := crypto.NewResponder(psk)
	resp.Announce(crypto.Capabilities &^ crypto.CapPQ)

	initW, err := init.Hello()
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	respW, srvSess, err := resp.Accept(initW)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	cliSess, err := init.Finish(respW)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}

	win := sizing.Window{Lo: 0, Hi: 0}
	cli, err := New(cliSess, win, 1400, sizing.Auto)
	if err != nil {
		t.Fatalf("new cli link: %v", err)
	}
	srv, err := New(srvSess, win, 1400, sizing.Auto)
	if err != nil {
		t.Fatalf("new srv link: %v", err)
	}

	// Default Capabilities exclude CapRekey: incoming FieldRekey must be ignored.
	var genBuf [4]byte
	binary.BigEndian.PutUint32(genBuf[:], 1)
	pl := frame.Join([]byte{0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 'h', 'e', 'l', 'l', 'o'}, frame.AppendField(nil, frame.FieldRekey, genBuf[:]))
	wire, _ := cli.sealAs(nil, 0, pl, 0, true, false, time.Now())
	evs, err := srv.Decode(wire)
	if err != nil || len(evs) == 0 || string(evs[0].Data) != "hello" {
		t.Fatalf("decode failed: evs=%+v err=%v", evs, err)
	}
	if srvSess.EpochGen() != 0 {
		t.Fatalf("unnegotiated FieldRekey mutated epoch to %d, want 0", srvSess.EpochGen())
	}
}
