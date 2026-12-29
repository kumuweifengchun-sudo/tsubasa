// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"testing"
	"time"
)

func TestSessionRekeyRoundTrip(t *testing.T) {
	psk := DerivePSK("rekey-test-pw")
	init, err := NewInitiator(psk)
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	resp := NewResponder(psk)

	initWire, err := init.Hello()
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	respWire, srv, err := resp.Accept(initWire)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	cli, err := init.Finish(respWire)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}

	// Pre-rekey packet sealed before transition (simulates in-flight packet).
	oldWire := cli.Seal([]byte("in-flight"))
	oldWireIn := append([]byte(nil), oldWire...)

	now := time.Now()
	if err := cli.Ratchet(nil, now); err != nil {
		t.Fatalf("cli ratchet: %v", err)
	}
	if cli.EpochGen() != 1 {
		t.Fatalf("cli epoch = %d, want 1", cli.EpochGen())
	}
	newWire := cli.Seal([]byte("post-rekey"))

	// Peer adopts epoch 1, then receives both the new packet and the delayed old packet.
	if err := srv.AdoptRekey(1, now); err != nil {
		t.Fatalf("srv adopt: %v", err)
	}
	gotNew, err := srv.Open(newWire)
	if err != nil || string(gotNew) != "post-rekey" {
		t.Fatalf("open new failed: got=%q err=%v", gotNew, err)
	}
	gotOld, err := srv.Open(oldWire)
	if err != nil || string(gotOld) != "in-flight" {
		t.Fatalf("open in-flight old failed: got=%q err=%v", gotOld, err)
	}

	// OpenPacketIn must also recover a delayed previous-epoch packet without clearing ciphertext.
	oldWire2 := cli.Seal([]byte("in-flight-2"))
	if err := cli.Ratchet(nil, now); err != nil {
		t.Fatalf("cli ratchet 2: %v", err)
	}
	if err := srv.AdoptRekey(2, now); err != nil {
		t.Fatalf("srv adopt 2: %v", err)
	}
	gotOld2, _, err := srv.OpenPacketIn(oldWire2)
	if err != nil || string(gotOld2) != "in-flight-2" {
		t.Fatalf("OpenPacketIn in-flight old failed: got=%q err=%v", gotOld2, err)
	}
	_ = oldWireIn

	// CapRekey must not collide with CapNamed and must not be enabled in default Capabilities.
	if CapRekey == CapNamed {
		t.Fatal("CapRekey collides with CapNamed")
	}
	if Capabilities&CapRekey != 0 {
		t.Fatal("CapRekey should be excluded from default Capabilities until two-phase rekey is complete")
	}

	// Bogus huge targetGen jump must be rejected.
	if err := srv.AdoptRekey(100, now); err == nil {
		t.Fatal("expected error for excessive rekey jump")
	}

	// Reverse direction after ratchet must also work seamlessly.
	replyWire := srv.Seal([]byte("srv-reply"))
	gotReply, err := cli.Open(replyWire)
	if err != nil || string(gotReply) != "srv-reply" {
		t.Fatalf("open reply failed: got=%q err=%v", gotReply, err)
	}
}
