package vaid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gowebpki/jcs"
)

// RequestAuth is the per-request proof of possession a holder sends with its
// VAID in the x-synthera-* headers: the request as the holder signed it. The
// signed payload (RequestAuthPayload) is camelCase on the wire, unlike the
// document itself: that is the contract of the standard's vaid-pop packages.
type RequestAuth struct {
	// Method and Path are the request line as sent.
	Method string
	Path   string
	// Body is the request body; the payload carries its SHA-256 as lowercase
	// hex (bodySha256), never the body itself. A verifier that sits away from
	// the request, and is handed the hash rather than the body, sets
	// BodySHA256 instead; when both are set the hash of Body must equal it.
	Body       []byte
	BodySHA256 string
	// Timestamp is x-synthera-timestamp and Nonce is x-synthera-nonce, both
	// verbatim: they are signed as presented.
	Timestamp string
	Nonce     string
	// Signature is x-synthera-signature: standard base64 (with padding) of
	// the 64-byte Ed25519 signature.
	Signature string
}

// RequestAuthDigest returns the digest the holder's signature covers: the
// payload {vaidId, method, path, bodySha256, tenantId, timestamp,
// clientNonce} canonicalised per RFC 8785 and hashed with SHA-256. vaidId
// and tenantId come from the document the request was made under, so a
// signature made under one badge does not verify under another.
func RequestAuthDigest(d *Document, r RequestAuth) ([32]byte, error) {
	var digest [32]byte
	bodyHex, err := r.bodyHex()
	if err != nil {
		return digest, err
	}
	payload := map[string]any{
		"vaidId":      d.VaidID,
		"method":      r.Method,
		"path":        r.Path,
		"bodySha256":  bodyHex,
		"tenantId":    d.TenantID,
		"timestamp":   r.Timestamp,
		"clientNonce": r.Nonce,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return digest, fmt.Errorf("vaid: serialising request payload: %w", err)
	}
	canon, err := jcs.Transform(buf.Bytes())
	if err != nil {
		return digest, fmt.Errorf("vaid: canonicalising request payload: %w", err)
	}
	return sha256.Sum256(canon), nil
}

// bodyHex is the lowercase-hex SHA-256 the payload carries: computed from
// Body when it is present, taken from BodySHA256 otherwise, and refused when
// the two are both present and disagree or when the forwarded hash is not a
// 32-byte hex string.
func (r RequestAuth) bodyHex() (string, error) {
	forwarded := strings.ToLower(strings.TrimSpace(r.BodySHA256))
	if forwarded != "" {
		if b, err := hex.DecodeString(forwarded); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("vaid: body hash is not a 32-byte hex string")
		}
	}
	if r.Body == nil {
		if forwarded == "" {
			// An empty body hashes like any other; only an absent body with
			// no forwarded hash is the hash of nothing.
			sum := sha256.Sum256(nil)
			return hex.EncodeToString(sum[:]), nil
		}
		return forwarded, nil
	}
	sum := sha256.Sum256(r.Body)
	computed := hex.EncodeToString(sum[:])
	if forwarded != "" && forwarded != computed {
		return "", fmt.Errorf("vaid: body and forwarded body hash disagree")
	}
	return computed, nil
}

// VerifyRequestAuth reports whether the request signature is a pure Ed25519
// signature by the document's holder key (public_key_der) over
// RequestAuthDigest. It establishes possession of the holder key and
// nothing more: the document's own standing is VerifyStanding's question,
// and freshness (the timestamp window, nonce reuse) is a deployment's own
// policy applied to the same fields.
func VerifyRequestAuth(d *Document, r RequestAuth) bool {
	if d == nil || len(d.PublicKey) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	digest, err := RequestAuthDigest(d, r)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(d.PublicKey), digest[:], sig)
}
