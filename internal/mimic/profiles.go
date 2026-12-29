// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	mrand "math/rand/v2"
	"strings"
)

// BrowserProfile binds a client's ClientHello template, QUIC transport
// parameters, and handshake datagram size together so wire fingerprints stay
// internally consistent with an actual browser capture.
type BrowserProfile struct {
	Name     string
	Shape    Shape
	Params   func(*mrand.Rand) []byte
	Template func() (*Template, error)
}

// ProfileFor returns the authentic Chrome 158 BrowserProfile.
// Synthetic Firefox/Safari profiles using the Chrome ClientHello were removed
// to avoid emitting mismatched Frankenstein fingerprints.
func ProfileFor(name string) BrowserProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "edge":
		return BrowserProfile{
			Name:     "edge",
			Shape:    DefaultShape,
			Params:   ChromeTransportParams,
			Template: ChromeQUIC,
		}
	default:
		return BrowserProfile{
			Name:     "chrome",
			Shape:    DefaultShape,
			Params:   ChromeTransportParams,
			Template: ChromeQUIC,
		}
	}
}
