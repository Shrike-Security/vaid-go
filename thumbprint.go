package vaid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ThumbprintURIPrefix is the RFC 9278 prefix a kernel_key_thumbprint carries
// (encoding.md E.16). The value after it is the RFC 7638 thumbprint,
// base64url without padding.
const ThumbprintURIPrefix = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

// Thumbprint returns the RFC 9278 thumbprint URI of an Ed25519 public key:
// SHA-256 over the OKP JWK with exactly the members crv, kty and x, in that
// order and with no whitespace (RFC 7638 section 3, RFC 8037 section 2),
// then base64url without padding, behind ThumbprintURIPrefix. The member
// order is the lexicographic order RFC 7638 requires, so the literal below
// is already the canonical form.
func Thumbprint(key ed25519.PublicKey) string {
	jwk := `{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"}`
	sum := sha256.Sum256([]byte(jwk))
	return ThumbprintURIPrefix + base64.RawURLEncoding.EncodeToString(sum[:])
}

// A KeyResolver answers which kernel key a document's kernel_key_thumbprint
// names, or nil when it names none the caller holds. Returning a key is the
// caller's statement that the key is one it has pinned; the package
// documentation says where a pin comes from.
type KeyResolver interface {
	ResolveKey(thumbprint string) ed25519.PublicKey
}

// SingleKey resolves exactly one key, by its own recomputed thumbprint.
type SingleKey struct {
	key        ed25519.PublicKey
	thumbprint string
}

// NewSingleKey wraps one public key as a KeyResolver.
func NewSingleKey(key ed25519.PublicKey) SingleKey {
	return SingleKey{key: key, thumbprint: Thumbprint(key)}
}

// ResolveKey implements KeyResolver.
func (s SingleKey) ResolveKey(thumbprint string) ed25519.PublicKey {
	if thumbprint != s.thumbprint || len(s.key) != ed25519.PublicKeySize {
		return nil
	}
	return s.key
}

// KeyMap holds the keys of a published key map that were both pinned by the
// caller and recomputed to match their pin. Keys the caller did not pin are
// not kept, so they never resolve.
type KeyMap struct {
	keys map[string]ed25519.PublicKey
}

// Len is the number of pinned keys held.
func (m *KeyMap) Len() int {
	if m == nil {
		return 0
	}
	return len(m.keys)
}

// ResolveKey implements KeyResolver.
func (m *KeyMap) ResolveKey(thumbprint string) ed25519.PublicKey {
	if m == nil {
		return nil
	}
	return m.keys[thumbprint]
}

// publishedKeyMap is the shape of kernel-keys.json: a map from thumbprint
// URI to an OKP JWK carrying further descriptive members, which are not
// read here.
type publishedKeyMap struct {
	Version int `json:"version"`
	Keys    map[string]struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
	} `json:"keys"`
}

// ErrKeyMap is wrapped by every error LoadKeyMap returns.
var ErrKeyMap = errors.New("vaid: key map")

// LoadKeyMap reads a published key map and keeps the keys named by pins.
// Every pin must be present in the map, and each kept key must be an
// Ed25519 OKP key whose recomputed thumbprint equals its pin; on any other
// condition no map is returned. A pin is a thumbprint URI the caller
// obtained somewhere other than the key map itself (trust-anchor.md); with
// no pins there is nothing to compare against, so an empty pin list is an
// error rather than a map that resolves everything.
func LoadKeyMap(raw []byte, pins []string) (*KeyMap, error) {
	if len(pins) == 0 {
		return nil, fmt.Errorf("%w: no pinned thumbprints", ErrKeyMap)
	}
	var published publishedKeyMap
	if err := json.Unmarshal(raw, &published); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyMap, err)
	}
	m := &KeyMap{keys: make(map[string]ed25519.PublicKey, len(pins))}
	for _, pin := range pins {
		entry, ok := published.Keys[pin]
		if !ok {
			return nil, fmt.Errorf("%w: pinned thumbprint %s is not in the map", ErrKeyMap, pin)
		}
		if entry.Kty != "OKP" || entry.Crv != "Ed25519" {
			return nil, fmt.Errorf("%w: %s is not an Ed25519 OKP key", ErrKeyMap, pin)
		}
		x, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: %s has a malformed x member", ErrKeyMap, pin)
		}
		key := ed25519.PublicKey(x)
		if Thumbprint(key) != pin {
			return nil, fmt.Errorf("%w: the key filed under %s does not hash to it", ErrKeyMap, pin)
		}
		m.keys[pin] = key
	}
	return m, nil
}
