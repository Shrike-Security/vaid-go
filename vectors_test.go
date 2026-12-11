package vaid

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The frozen conformance vectors are the test suite. They are copied
// verbatim from github.com/solara-associates/vaid (Apache-2.0), see NOTICE.

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", name))
	if err != nil {
		t.Fatalf("reading vector %s: %v", name, err)
	}
	return raw
}

// rawJSON re-serialises a decoded vector member so it can be parsed as a
// presented document. The vectors carry documents as JSON objects, not text.
func rawJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-serialising: %v", err)
	}
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func mustInstant(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("instant %q: %v", s, err)
	}
	return ts
}

// signedDocument sets a vector document's kernel_signature from signature_hex
// and parses the result, so an unsigned vector document can be verified.
func signedDocument(t *testing.T, document map[string]any, signatureHex string) *Document {
	t.Helper()
	sig := mustHex(t, signatureHex)
	arr := make([]any, len(sig))
	for i, b := range sig {
		arr[i] = json.Number(itoa(int(b)))
	}
	document["kernel_signature"] = arr
	d, err := Parse(rawJSON(t, document))
	if err != nil {
		t.Fatalf("parsing signed vector document: %v", err)
	}
	return d
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [4]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func decodeVector(t *testing.T, name string, into any) {
	t.Helper()
	dec := json.NewDecoder(bytesReader(readVector(t, name)))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
}

// TestRFC8037ThumbprintVector checks the thumbprint against the published
// RFC 8037 Appendix A.3 vector, the one test here that is against the
// standard rather than against the reference implementation.
func TestRFC8037ThumbprintVector(t *testing.T) {
	x := "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	key, err := base64urlDecode(x)
	if err != nil {
		t.Fatal(err)
	}
	got := Thumbprint(ed25519.PublicKey(key))
	want := ThumbprintURIPrefix + "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	if got != want {
		t.Fatalf("thumbprint: got %s want %s", got, want)
	}
}

func TestMintVector(t *testing.T) {
	var v struct {
		Digest  string `json:"digest_sha256_hex"`
		Ed25519 struct {
			Seed      string `json:"kernel_private_key_seed_hex"`
			Public    string `json:"kernel_public_key_hex"`
			Signature string `json:"signature_hex"`
		} `json:"ed25519"`
		Input map[string]any `json:"input"`
	}
	decodeVector(t, "mint_v1.json", &v)

	unsigned, err := Parse(rawJSON(t, v.Input))
	if err != nil {
		t.Fatalf("parsing mint_v1 input: %v", err)
	}
	digest, err := SigningDigestHex(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if digest != v.Digest {
		t.Fatalf("digest: got %s want %s", digest, v.Digest)
	}

	priv := ed25519.NewKeyFromSeed(mustHex(t, v.Ed25519.Seed))
	pub := priv.Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != v.Ed25519.Public {
		t.Fatalf("kernel public key from seed: got %x want %s", pub, v.Ed25519.Public)
	}
	d, _ := SigningDigest(unsigned)
	sig := ed25519.Sign(priv, d[:])
	if hex.EncodeToString(sig) != v.Ed25519.Signature {
		t.Fatalf("signature: got %x want %s", sig, v.Ed25519.Signature)
	}
	if Thumbprint(pub) != unsigned.KernelKeyThumbprint {
		t.Fatalf("thumbprint: got %s want %s", Thumbprint(pub), unsigned.KernelKeyThumbprint)
	}
	if unsigned.LineageHash != ExpectedLineageHash(unsigned.ParentVaid, unsigned.AgentID) {
		t.Fatalf("lineage hash does not recompute")
	}

	signed := signedDocument(t, v.Input, v.Ed25519.Signature)
	if got := VerifyAuthenticity(pub, signed); got != Valid {
		t.Fatalf("authenticity of the signed mint vector: got %s", got)
	}
	if got := VerifyAuthenticity(pub, unsigned); got != Inauthentic {
		t.Fatalf("authenticity of the unsigned mint vector: got %s want inauthentic", got)
	}
}

func TestVerdictVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name           string `json:"name"`
			Surface        string `json:"surface"`
			DocumentJSON   string `json:"document_json"`
			ExpectedReason string `json:"expected_reason"`
			ExpectedValid  bool   `json:"expected_valid"`
			Revocation     string `json:"revocation"`
			ParentScope    []any  `json:"parent_scope"`
			ChildScope     []any  `json:"child_scope"`
		} `json:"cases"`
		Ed25519 struct {
			Seed string `json:"kernel_private_key_seed_hex"`
		} `json:"ed25519"`
	}
	decodeVector(t, "verdict_v1.json", &v)
	if v.Ed25519.Seed == "" {
		t.Fatal("verdict_v1 carries no kernel seed")
	}
	pub := ed25519.NewKeyFromSeed(mustHex(t, v.Ed25519.Seed)).Public().(ed25519.PublicKey)
	now := time.Now().UTC()

	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			switch c.Surface {
			case "standing":
				var rev RevocationStatus
				switch c.Revocation {
				case "not_revoked":
					rev = NotRevoked
				case "revoked":
					rev = Revoked
				case "unavailable":
					rev = Unavailable
				default:
					t.Fatalf("unknown revocation input %q", c.Revocation)
				}
				got := VerifyStandingJSON(pub, []byte(c.DocumentJSON), now, rev)
				if string(got) != c.ExpectedReason {
					t.Fatalf("standing: got %s want %s", got, c.ExpectedReason)
				}
				if got.IsValid() != c.ExpectedValid {
					t.Fatalf("standing validity: got %v want %v", got.IsValid(), c.ExpectedValid)
				}
			case "attenuation":
				parent := scopeEntries(t, c.ParentScope)
				child := scopeEntries(t, c.ChildScope)
				got := ScopeAttenuation(parent, child)
				if string(got) != c.ExpectedReason {
					t.Fatalf("attenuation: got %s want %s", got, c.ExpectedReason)
				}
				if (got == Attenuated) != c.ExpectedValid {
					t.Fatalf("attenuation validity: got %v want %v", got == Attenuated, c.ExpectedValid)
				}
			default:
				t.Fatalf("unknown surface %q", c.Surface)
			}
		})
	}
}

// scopeEntries parses a bare boundary (a vector's parent_scope or
// child_scope) through the same entry rule a document uses.
func scopeEntries(t *testing.T, raw []any) []ScopeEntry {
	t.Helper()
	out := make([]ScopeEntry, 0, len(raw))
	for _, e := range raw {
		entry, err := parseScopeEntry(e)
		if err != nil {
			t.Fatalf("vector boundary entry: %v", err)
		}
		out = append(out, entry)
	}
	return out
}

func TestScopeVectors(t *testing.T) {
	for _, name := range []string{"scope_v1.json", "scope_kinds_v1.json"} {
		var v map[string]any
		decodeVector(t, name, &v)
		for section, body := range v {
			cases, ok := body.([]any)
			if !ok {
				continue
			}
			for i, raw := range cases {
				c, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				caseName, _ := c["name"].(string)
				t.Run(name+"/"+section+"/"+caseName, func(t *testing.T) {
					if boundary, has := c["boundary"]; has {
						resource, _ := c["resource"].(string)
						entries := scopeEntries(t, boundary.([]any))
						want, _ := c["expected"].(bool)
						if got := ScopeContains(entries, resource); got != want {
							t.Fatalf("case %d contains: got %v want %v", i, got, want)
						}
						if reason, has := c["expected_reason"].(string); has {
							var got string
							switch {
							case !BoundaryIsEvaluable(entries):
								got = "unknown_scope_kind"
							case ScopeContains(entries, resource):
								got = "contained"
							default:
								got = "not_contained"
							}
							if got != reason {
								t.Fatalf("case %d reason: got %s want %s", i, got, reason)
							}
						}
						return
					}
					if parentRaw, has := c["parent_scope"]; has {
						parent := scopeEntries(t, parentRaw.([]any))
						child := scopeEntries(t, c["child_scope"].([]any))
						got := ScopeAttenuation(parent, child)
						if want, has := c["expected_valid"].(bool); has && (got == Attenuated) != want {
							t.Fatalf("case %d attenuation validity: got %s want %v", i, got, want)
						}
						if reason, has := c["expected_reason"].(string); has && string(got) != reason {
							t.Fatalf("case %d attenuation reason: got %s want %s", i, got, reason)
						}
					}
				})
			}
		}
	}
}

type chainVectorEntry struct {
	Role         string         `json:"_role"`
	Digest       string         `json:"digest_sha256_hex"`
	Document     map[string]any `json:"document"`
	SignatureHex string         `json:"signature_hex"`
}

// chainDocuments parses a vector chain into signed documents, checking each
// per-document digest on the way, and returns the leaf and the bundle.
func chainDocuments(t *testing.T, entries []chainVectorEntry) (*Document, Bundle) {
	t.Helper()
	var leaf *Document
	var ancestors []*Document
	for _, e := range entries {
		d := signedDocument(t, e.Document, e.SignatureHex)
		if digest, _ := SigningDigestHex(d); digest != e.Digest {
			t.Fatalf("%s digest: got %s want %s", e.Role, digest, e.Digest)
		}
		if e.Role == "leaf" {
			leaf = d
		} else {
			ancestors = append(ancestors, d)
		}
	}
	if leaf == nil {
		t.Fatal("chain vector has no leaf")
	}
	return leaf, NewBundle(ancestors...)
}

func TestChainVector(t *testing.T) {
	var v struct {
		Chain   []chainVectorEntry `json:"chain"`
		Ed25519 struct {
			Seed string `json:"kernel_private_key_seed_hex"`
		} `json:"ed25519"`
		Expected struct {
			Lineage      []string `json:"assembled_lineage"`
			Verification string   `json:"verification"`
			Instant      string   `json:"verification_instant"`
		} `json:"expected"`
	}
	decodeVector(t, "chain_v1.json", &v)
	pub := ed25519.NewKeyFromSeed(mustHex(t, v.Ed25519.Seed)).Public().(ed25519.PublicKey)
	leaf, bundle := chainDocuments(t, v.Chain)

	lineage, complete := AssembleLineage(leaf, bundle)
	if !complete {
		t.Fatal("lineage incomplete")
	}
	if len(lineage) != len(v.Expected.Lineage) {
		t.Fatalf("lineage length: got %d want %d", len(lineage), len(v.Expected.Lineage))
	}
	for i := range lineage {
		if lineage[i] != v.Expected.Lineage[i] {
			t.Fatalf("lineage[%d]: got %s want %s", i, lineage[i], v.Expected.Lineage[i])
		}
	}
	got, _ := VerifyChainAt(NewSingleKey(pub), leaf, bundle, mustInstant(t, v.Expected.Instant))
	if string(got) != v.Expected.Verification {
		t.Fatalf("chain verdict: got %s want %s", got, v.Expected.Verification)
	}

	// Removing the intermediate from the bundle must make the chain
	// unverifiable, never a shortened success.
	short := Bundle{}
	for id, d := range bundle {
		if d.Role() == "root" {
			short[id] = d
		}
	}
	if got, _ := VerifyChainAt(NewSingleKey(pub), leaf, short, mustInstant(t, v.Expected.Instant)); got != ChainUnverifiable {
		t.Fatalf("chain with a missing hop: got %s want unverifiable", got)
	}
}

func TestChainExpiryVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name     string             `json:"name"`
			Chain    []chainVectorEntry `json:"chain"`
			Expected string             `json:"expected_verification"`
			Instant  string             `json:"verification_instant"`
		} `json:"cases"`
		Ed25519 struct {
			Seed string `json:"kernel_private_key_seed_hex"`
		} `json:"ed25519"`
		ExpiryContainment []struct {
			Name     string  `json:"name"`
			Child    *string `json:"child_expires_at"`
			Parent   *string `json:"parent_expires_at"`
			Expected string  `json:"expected"`
		} `json:"expiry_containment"`
	}
	decodeVector(t, "chain_expiry_v1.json", &v)
	pub := ed25519.NewKeyFromSeed(mustHex(t, v.Ed25519.Seed)).Public().(ed25519.PublicKey)

	for _, c := range v.Cases {
		t.Run("chain/"+c.Name, func(t *testing.T) {
			leaf, bundle := chainDocuments(t, c.Chain)
			got, _ := VerifyChainAt(NewSingleKey(pub), leaf, bundle, mustInstant(t, c.Instant))
			if string(got) != c.Expected {
				t.Fatalf("got %s want %s", got, c.Expected)
			}
		})
	}
	for _, c := range v.ExpiryContainment {
		t.Run("expiry/"+c.Name, func(t *testing.T) {
			got := "refused"
			if ExpiryContained(c.Child, c.Parent) {
				got = "permitted"
			}
			if got != c.Expected {
				t.Fatalf("got %s want %s", got, c.Expected)
			}
		})
	}
}

func TestPublishedKeyMap(t *testing.T) {
	raw := readVector(t, "kernel-keys.json")
	const pin = ThumbprintURIPrefix + "VwvbN9yIguAset99AdeZyud7ZBHV5CcQa7zZML5ZQds"
	m, err := LoadKeyMap(raw, []string{pin})
	if err != nil {
		t.Fatal(err)
	}
	if m.Len() != 1 || m.ResolveKey(pin) == nil {
		t.Fatal("pinned key not resolved")
	}
	if _, err := LoadKeyMap(raw, []string{ThumbprintURIPrefix + "AAAA"}); err == nil {
		t.Fatal("a pin absent from the map must be an error")
	}
	if _, err := LoadKeyMap(raw, nil); err == nil {
		t.Fatal("no pins must be an error")
	}
	if m.ResolveKey(ThumbprintURIPrefix+"AAAA") != nil {
		t.Fatal("an unpinned thumbprint must not resolve")
	}
}

func TestRevocationSeam(t *testing.T) {
	ctx := context.Background()
	l := NewUnavailableRevocationList()
	if got := l.CheckLineage(ctx, []string{"a"}); got != Unavailable {
		t.Fatalf("absent list: got %s", got)
	}
	l.Revoke("root")
	if got := l.CheckLineage(ctx, []string{"root", "child"}); got != Revoked {
		t.Fatalf("revoked ancestor: got %s", got)
	}
	if got := l.CheckLineage(ctx, []string{"other"}); got != NotRevoked {
		t.Fatalf("clean lineage: got %s", got)
	}
}

func TestDuplicateMemberNamesAreNotADocument(t *testing.T) {
	raw := readVector(t, "mint_v1.json")
	var v struct {
		Input map[string]any `json:"input"`
	}
	dec := json.NewDecoder(bytesReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	good := rawJSON(t, v.Input)
	if _, err := Parse(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	// Repeat a nested member name; the collision is invisible once parsed.
	bad := []byte(`{"a":{"x":1,"x":2},` + string(good[1:]))
	if _, err := Parse(bad); err == nil {
		t.Fatal("a duplicate member name at depth must be unparseable")
	}
	top := append([]byte(`{"sig_version":4,`), good[1:]...)
	if _, err := Parse(top); err == nil {
		t.Fatal("a duplicate top-level member name must be unparseable")
	}
}

func TestTrustDomainGrammar(t *testing.T) {
	for _, ok := range []string{"vaid.example", "solara.associates", "a-b.c1", "x.y.z"} {
		if !IsValidTrustDomain(ok) {
			t.Fatalf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "localhost", "Vaid.Example", "a..b", "-a.b", "a-.b", "a_b.c", "192.0.2.1", "a.b.", "a.b.123"} {
		if IsValidTrustDomain(bad) {
			t.Fatalf("%q should be invalid", bad)
		}
	}
	if !IsSpecialUseTrustDomain("vaid.example") || IsSpecialUseTrustDomain("solara.associates") {
		t.Fatal("special-use classification")
	}
}
