package vaid

import (
	"bytes"
	"encoding/base64"
	"io"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func base64urlDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Role reports the vector role of a document for tests that need to tell a
// root from an intermediate without relying on vector metadata: a root names
// no parent. Intermediates and leaves both name one, so tests that need the
// finer distinction keep their own bookkeeping.
func (d *Document) Role() string {
	if d.ParentVaid == nil {
		return "root"
	}
	return "child"
}
