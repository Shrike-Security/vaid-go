package vaid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// popHolder is a holder key made from a fixed seed, and a document carrying
// its public half. The request signature binds only vaid_id, tenant_id and
// the holder key, so these tests need no kernel-signed document.
func popHolder() (ed25519.PrivateKey, *Document) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize))
	doc := &Document{
		VaidID:    "c0000000-0000-0000-0000-000000000003",
		TenantID:  "tenant-a",
		PublicKey: priv.Public().(ed25519.PublicKey),
	}
	return priv, doc
}

func popRequest() RequestAuth {
	return RequestAuth{
		Method:    "POST",
		Path:      "/v1/act?q=a<b>&c",
		Body:      []byte(`{"action":"read"}`),
		Timestamp: "2026-06-04T18:00:00Z",
		Nonce:     "nonce-1",
	}
}

func popSign(t *testing.T, priv ed25519.PrivateKey, d *Document, r RequestAuth) RequestAuth {
	t.Helper()
	digest, err := RequestAuthDigest(d, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, digest[:]))
	return r
}

// TestRequestAuthDigestWireForm pins the signed payload: camelCase member
// names, RFC 8785 member order, the body carried as its lowercase-hex
// SHA-256, and no HTML escaping of the path.
func TestRequestAuthDigestWireForm(t *testing.T) {
	_, doc := popHolder()
	r := popRequest()
	body := sha256.Sum256(r.Body)
	canonical := `{"bodySha256":"` + hex.EncodeToString(body[:]) + `",` +
		`"clientNonce":"nonce-1",` +
		`"method":"POST",` +
		`"path":"/v1/act?q=a<b>&c",` +
		`"tenantId":"tenant-a",` +
		`"timestamp":"2026-06-04T18:00:00Z",` +
		`"vaidId":"c0000000-0000-0000-0000-000000000003"}`
	want := sha256.Sum256([]byte(canonical))
	got, err := RequestAuthDigest(doc, r)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("digest %x, want the SHA-256 of %s", got, canonical)
	}
}

// TestRequestAuthBodyHash covers the two ways the body reaches the digest:
// the body itself, or its hash forwarded by a verifier that sits away from
// the request.
func TestRequestAuthBodyHash(t *testing.T) {
	_, doc := popHolder()
	r := popRequest()
	base, err := RequestAuthDigest(doc, r)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(r.Body)
	forwarded := hex.EncodeToString(sum[:])

	hashOnly := r
	hashOnly.Body = nil
	hashOnly.BodySHA256 = strings.ToUpper(forwarded)
	if got, err := RequestAuthDigest(doc, hashOnly); err != nil || got != base {
		t.Fatalf("forwarded hash: digest differs or error %v", err)
	}

	both := r
	both.BodySHA256 = forwarded
	if got, err := RequestAuthDigest(doc, both); err != nil || got != base {
		t.Fatalf("body and matching hash: digest differs or error %v", err)
	}

	for name, h := range map[string]string{
		"disagrees": strings.Repeat("0", 64),
		"not-hex":   strings.Repeat("z", 64),
		"too-short": forwarded[:62],
	} {
		bad := r
		bad.BodySHA256 = h
		if _, err := RequestAuthDigest(doc, bad); err == nil {
			t.Fatalf("%s: a bad forwarded hash was accepted", name)
		}
	}

	// An absent body and an empty body are the same request.
	absent, empty := r, r
	absent.Body = nil
	empty.Body = []byte{}
	a, errA := RequestAuthDigest(doc, absent)
	e, errE := RequestAuthDigest(doc, empty)
	if errA != nil || errE != nil || a != e {
		t.Fatal("absent and empty bodies digest differently")
	}
}

// TestVerifyRequestAuth checks that the signature verifies only for the
// request exactly as signed, under the document it was signed under.
func TestVerifyRequestAuth(t *testing.T) {
	priv, doc := popHolder()
	signed := popSign(t, priv, doc, popRequest())
	if !VerifyRequestAuth(doc, signed) {
		t.Fatal("a correctly signed request did not verify")
	}

	changed := map[string]func(*RequestAuth){
		"method":    func(r *RequestAuth) { r.Method = "GET" },
		"path":      func(r *RequestAuth) { r.Path = "/v1/act" },
		"body":      func(r *RequestAuth) { r.Body = []byte(`{"action":"write"}`) },
		"timestamp": func(r *RequestAuth) { r.Timestamp = "2026-06-04T18:00:01Z" },
		"nonce":     func(r *RequestAuth) { r.Nonce = "nonce-2" },
	}
	for name, change := range changed {
		r := signed
		change(&r)
		if VerifyRequestAuth(doc, r) {
			t.Fatalf("a request with a changed %s verified", name)
		}
	}

	otherBadge := *doc
	otherBadge.VaidID = "c0000000-0000-0000-0000-000000000004"
	otherTenant := *doc
	otherTenant.TenantID = "tenant-b"
	otherHolder := *doc
	otherHolder.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for name, d := range map[string]*Document{"badge": &otherBadge, "tenant": &otherTenant, "holder-key": &otherHolder} {
		if VerifyRequestAuth(d, signed) {
			t.Fatalf("the signature verified under a different %s", name)
		}
	}

	sig, _ := base64.StdEncoding.DecodeString(signed.Signature)
	encodings := map[string]string{
		"unpadded":  base64.RawStdEncoding.EncodeToString(sig),
		"url-safe":  base64.URLEncoding.EncodeToString(sig),
		"truncated": base64.StdEncoding.EncodeToString(sig[:63]),
		"empty":     "",
	}
	for name, s := range encodings {
		r := signed
		r.Signature = s
		if name == "url-safe" && s == signed.Signature {
			continue // this signature has no '+' or '/', so the encodings coincide
		}
		if VerifyRequestAuth(doc, r) {
			t.Fatalf("a %s signature verified", name)
		}
	}

	if VerifyRequestAuth(nil, signed) {
		t.Fatal("verified without a document")
	}
	shortKey := *doc
	shortKey.PublicKey = doc.PublicKey[:31]
	if VerifyRequestAuth(&shortKey, signed) {
		t.Fatal("verified with a malformed holder key")
	}
}
