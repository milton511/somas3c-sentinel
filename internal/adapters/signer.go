package adapters

import "net/http"

// Signer mutates an outgoing request to add authentication.
type Signer interface {
	Sign(req *http.Request, body []byte) error
}

// NoAuthSigner is used for unauthenticated probes.
type NoAuthSigner struct{}

func (NoAuthSigner) Sign(_ *http.Request, _ []byte) error { return nil }
