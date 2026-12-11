package vaid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/gowebpki/jcs"
)

// SigningDigest returns the 32-byte digest the kernel signature covers:
// the presented document with kernel_signature set to JSON null (the key
// stays, encoding.md E.5), canonicalised per RFC 8785, hashed with SHA-256.
//
// The digest is independent of the signature value, so an unsigned document
// and the same document once signed produce the same digest.
func SigningDigest(d *Document) ([32]byte, error) {
	var digest [32]byte
	canon, err := canonicalSigningBytes(d)
	if err != nil {
		return digest, err
	}
	return sha256.Sum256(canon), nil
}

// SigningDigestHex is SigningDigest as lowercase hex, the form the frozen
// vectors carry.
func SigningDigestHex(d *Document) (string, error) {
	digest, err := SigningDigest(d)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest[:]), nil
}

func canonicalSigningBytes(d *Document) ([]byte, error) {
	m := d.Presented()
	m["kernel_signature"] = nil
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("vaid: serialising for canonicalisation: %w", err)
	}
	canon, err := jcs.Transform(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("vaid: canonicalising: %w", err)
	}
	return canon, nil
}

// signatureVerifies reports whether kernelSignature is a pure Ed25519
// signature by key over the document's signing digest as the raw message
// (E.2: not Ed25519ph, not Ed25519ctx, no second hash).
func signatureVerifies(key ed25519.PublicKey, d *Document) bool {
	if len(key) != ed25519.PublicKeySize || len(d.KernelSignature) != ed25519.SignatureSize {
		return false
	}
	digest, err := SigningDigest(d)
	if err != nil {
		return false
	}
	return ed25519.Verify(key, digest[:], d.KernelSignature)
}
