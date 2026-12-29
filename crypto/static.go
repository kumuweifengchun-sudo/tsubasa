// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// StaticKeyPair is an optional server X25519 identity keypair for Noise IK-style
// server authentication and resistance against shared-PSK MITM / KCI attacks.
type StaticKeyPair struct {
	Priv [pubSize]byte
	Pub  [pubSize]byte
}

// GenerateStaticKeyPair generates a fresh X25519 identity keypair.
func GenerateStaticKeyPair() (StaticKeyPair, error) {
	var kp StaticKeyPair
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return kp, err
	}
	copy(kp.Priv[:], priv.Bytes())
	copy(kp.Pub[:], priv.PublicKey().Bytes())
	return kp, nil
}

// ParseStaticPubKey decodes a 32-byte base64url (with or without padding) X25519 public key.
func ParseStaticPubKey(s string) ([pubSize]byte, error) {
	var out [pubSize]byte
	if s == "" {
		return out, errors.New("crypto: empty static public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.StdEncoding.DecodeString(s)
	}
	if err != nil || len(b) != pubSize {
		return out, fmt.Errorf("crypto: invalid static public key length %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}

// FormatStaticPubKey encodes a 32-byte X25519 public key for share URIs.
func FormatStaticPubKey(pub [pubSize]byte) string {
	return base64.RawURLEncoding.EncodeToString(pub[:])
}

// MixStaticPSK derives a deployment-scoped PSK mixed with the server's static public key.
// Both client (holding server pubkey) and server derive the identical effective PSK without
// breaking wire compatibility with legacy PSK-only deployments when pub is omitted.
func MixStaticPSK(basePSK []byte, serverPub [pubSize]byte) ([]byte, error) {
	prk, err := hkdf.Extract(sha256.New, serverPub[:], basePSK)
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(sha256.New, prk, "tsubasa-static-psk-v1|", PSKSize)
}
