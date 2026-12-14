package vaid

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The VAID interop vector pack, pinned.
//
// The seven JSON files under testdata/interop/conformance-v4 are copied
// unmodified from github.com/solara-associates/vaid at tag conformance-v4
// (commit b4a0d0fccf07e724e09512667cc8483012ea99ea, directory
// docs/conformance/v4, Apache-2.0; see NOTICE and the directory's SOURCE.md).
// TestInteropPackIsPinned checks every file against the SHA-256 the pack's
// own MANIFEST.md lists at that tag, so one changed byte fails the suite.
// A vector that looks wrong is reported to the VAID repository; it is never
// edited here.
const interopPack = "interop/conformance-v4"

// interopSHA256 is the pack's MANIFEST.md at the pinned tag.
var interopSHA256 = map[string]string{
	"valid_single_hop.json":            "652583cc5ea0741698390e4c56babcd72d29e397ba2f5eb22b3f45819e535bf7",
	"valid_one_hop_delegation.json":    "1899161265d5e6a317a22363ad031046e617ba601663e51589e64d4ebeaba2f6",
	"scope_widened_on_delegation.json": "6f8058c18f7223aebe358c97d0178559b05656e1a95fe8f510e86909834a6e4d",
	"expired_badge.json":               "9367647a706429e460f695983787ffb1083083141bf10b51622bbc7bab462d76",
	"revoked_before_action.json":       "b02b38c7f358601d64d0dfecef99b8825a47872cc1864134e02fa80e8301fc6c",
	"incomplete_chain.json":            "146a7cf7fd8a8ec1eb4ff59b51315e378ee20a28c602dea8c2bf836c69f7844c",
	"revocation-list.json":             "433482b8039fb51dfacc12af0243afe04b8bdfdc57c2b812c6f3e9a2b7bde935",
}

// interopFixtures are the six scenarios, in the order the pack lists them.
var interopFixtures = []string{
	"valid_single_hop.json", "valid_one_hop_delegation.json", "scope_widened_on_delegation.json",
	"expired_badge.json", "revoked_before_action.json", "incomplete_chain.json",
}

// The pack is minted by the published test-only key for vaid.example. The
// pin is copied from the pack's KEYS.md at the pinned tag and is the one
// value here that does not come out of a fixture file.
const interopKernelPin = ThumbprintURIPrefix + "nEArpjG3kYMcxbdzInyGlBEYQUw7RfAfe3Tw1fZvAA0"

// interopKeysJWK is the JWK as KEYS.md prints it, used to exercise
// LoadKeyMap against the same pin.
const interopKeysJWK = `{"crv":"Ed25519","kty":"OKP","x":"IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI"}`

type interopRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	BodyHex string            `json:"body_hex"`
	Headers map[string]string `json:"headers"`
}

type interopFixture struct {
	Case         string          `json:"case"`
	KernelKeyHex string          `json:"kernel_public_key_hex"`
	Vaid         json.RawMessage `json:"vaid_document"`
	Root         json.RawMessage `json:"root_vaid_document"`
	Child        json.RawMessage `json:"child_vaid_document"`
	Request      *interopRequest `json:"request"`
	Outcome      string          `json:"verification_outcome"`
	Authority    string          `json:"authority_assessment"`
	Reason       *string         `json:"reason"`
}

func interopFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", interopPack, name))
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return raw
}

func interopLoad(t *testing.T, name string) interopFixture {
	t.Helper()
	var f interopFixture
	if err := json.Unmarshal(interopFile(t, name), &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

func interopKernelKey(t *testing.T, f interopFixture) ed25519.PublicKey {
	t.Helper()
	key, err := hex.DecodeString(f.KernelKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("%s: kernel key hex", f.Case)
	}
	pub := ed25519.PublicKey(key)
	if Thumbprint(pub) != interopKernelPin {
		t.Fatalf("%s: kernel key does not hash to the out-of-band pin", f.Case)
	}
	return pub
}

func interopRawPresent(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}

func interopParse(t *testing.T, label string, raw json.RawMessage) *Document {
	t.Helper()
	d, err := Parse(raw)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	return d
}

// interopLeaf is the document a case presents: the child when the fixture
// is a delegation, else the root.
func interopLeaf(f interopFixture) json.RawMessage {
	if interopRawPresent(f.Child) {
		return f.Child
	}
	return f.Vaid
}

// interopPresented parses the document exactly as the request presented it,
// from the x-synthera-vaid header, and checks it is the same document the
// fixture prints.
func interopPresented(t *testing.T, f interopFixture, printed *Document) *Document {
	t.Helper()
	if f.Request == nil {
		t.Fatalf("%s: the fixture carries no request", f.Case)
	}
	raw, err := base64.StdEncoding.DecodeString(f.Request.Headers["x-synthera-vaid"])
	if err != nil {
		t.Fatalf("%s: x-synthera-vaid: %v", f.Case, err)
	}
	d := interopParse(t, f.Case+" presented", raw)
	if d.VaidID != printed.VaidID || d.KernelKeyThumbprint != printed.KernelKeyThumbprint {
		t.Fatalf("%s: the presented document is not the printed one", f.Case)
	}
	return d
}

func interopAuth(t *testing.T, f interopFixture) RequestAuth {
	t.Helper()
	if f.Request == nil {
		t.Fatalf("%s: the fixture carries no request", f.Case)
	}
	body, err := hex.DecodeString(f.Request.BodyHex)
	if err != nil {
		t.Fatalf("%s: body hex", f.Case)
	}
	h := f.Request.Headers
	return RequestAuth{
		Method:    f.Request.Method,
		Path:      f.Request.Path,
		Body:      body,
		Timestamp: h["x-synthera-timestamp"],
		Nonce:     h["x-synthera-nonce"],
		Signature: h["x-synthera-signature"],
	}
}

// interopInstant is the instant a case is evaluated at: the request's own
// timestamp when the fixture carries a request, otherwise five minutes after
// the presented badge's own issued_at, which is inside its window. The wall
// clock is never used, so the suite reads the same after the pack's badges
// have lapsed.
func interopInstant(t *testing.T, f interopFixture) time.Time {
	t.Helper()
	if f.Request != nil {
		now, err := parseInstant(f.Request.Headers["x-synthera-timestamp"])
		if err != nil {
			t.Fatalf("%s: request timestamp", f.Case)
		}
		return now
	}
	var doc struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(interopLeaf(f), &doc); err != nil {
		t.Fatalf("%s: issued_at: %v", f.Case, err)
	}
	issued, err := parseInstant(doc.IssuedAt)
	if err != nil {
		t.Fatalf("%s: issued_at %q", f.Case, doc.IssuedAt)
	}
	return issued.Add(5 * time.Minute)
}

func interopRevocationList(t *testing.T) *StaticRevocationList {
	t.Helper()
	var list struct {
		TrustDomain string   `json:"trust_domain"`
		Revoked     []string `json:"revoked_vaid_ids"`
	}
	if err := json.Unmarshal(interopFile(t, "revocation-list.json"), &list); err != nil {
		t.Fatal(err)
	}
	if list.TrustDomain != "vaid.example" {
		t.Fatalf("revocation list is for %s", list.TrustDomain)
	}
	return NewRevocationList(list.Revoked...)
}

func interopExpectReason(t *testing.T, f interopFixture, got string) {
	t.Helper()
	want := ""
	if f.Reason != nil {
		want = *f.Reason
	}
	if got != want {
		t.Fatalf("%s: reason got %q want %q", f.Case, got, want)
	}
}

// TestInteropPackIsPinned is the pin itself: the directory holds exactly the
// pack's seven files, and each one hashes to the value the pack's MANIFEST.md
// lists at the pinned tag.
func TestInteropPackIsPinned(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("testdata", interopPack))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if e.Name() != "SOURCE.md" {
			got = append(got, e.Name())
		}
	}
	var want []string
	for name := range interopSHA256 {
		want = append(want, name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("the pack directory holds %v, want %v", got, want)
	}
	for name, pinned := range interopSHA256 {
		sum := sha256.Sum256(interopFile(t, name))
		if hex.EncodeToString(sum[:]) != pinned {
			t.Errorf("%s is not the pinned file: sha256 %s, want %s", name, hex.EncodeToString(sum[:]), pinned)
		}
	}
}

// TestInteropPin checks the pin from KEYS.md two ways: every fixture's
// kernel key hashes to it, and a key map built from the KEYS.md JWK loads
// under it and under nothing else.
func TestInteropPin(t *testing.T) {
	for _, name := range interopFixtures {
		interopKernelKey(t, interopLoad(t, name))
	}
	raw := []byte(`{"version":1,"keys":{"` + interopKernelPin + `":` + interopKeysJWK + `}}`)
	m, err := LoadKeyMap(raw, []string{interopKernelPin})
	if err != nil {
		t.Fatal(err)
	}
	if m.Len() != 1 || m.ResolveKey(interopKernelPin) == nil {
		t.Fatal("the KEYS.md key did not load under its pin")
	}
}

// TestInteropCases runs the pack's six scenarios, each at its own instant,
// and compares the result with what the fixture itself says to expect. Two
// revocation views are taken where they could differ: the pack's own list,
// and an empty list that vouches nothing is revoked, which is the issuer's
// posture at mint time.
func TestInteropCases(t *testing.T) {
	ctx := context.Background()
	packList := interopRevocationList(t)
	emptyList := NewRevocationList()

	t.Run("valid_single_hop", func(t *testing.T) {
		f := interopLoad(t, "valid_single_hop.json")
		keys := NewSingleKey(interopKernelKey(t, f))
		leaf := interopPresented(t, f, interopParse(t, f.Case, f.Vaid))
		if !VerifyRequestAuth(leaf, interopAuth(t, f)) {
			t.Fatal("request signature did not verify")
		}
		a := Assess(ctx, keys, leaf, NewBundle(), packList, interopInstant(t, f))
		if !a.Authorised || a.Chain != ChainAttenuated || a.Standing != Valid || a.Revocation != NotRevoked {
			t.Fatalf("got %+v", a)
		}
		interopExpectReason(t, f, a.Reason)
		if len(a.Lineage) != 1 || a.Lineage[0] != leaf.VaidID {
			t.Fatalf("lineage %v", a.Lineage)
		}
	})

	t.Run("valid_one_hop_delegation", func(t *testing.T) {
		f := interopLoad(t, "valid_one_hop_delegation.json")
		keys := NewSingleKey(interopKernelKey(t, f))
		root := interopParse(t, f.Case+" root", f.Root)
		// The child presents itself and signs the request; the root comes
		// along as the bundle that proves the child's ancestry.
		leaf := interopPresented(t, f, interopParse(t, f.Case+" child", f.Child))
		if !VerifyRequestAuth(leaf, interopAuth(t, f)) {
			t.Fatal("the child's request signature did not verify")
		}
		now := interopInstant(t, f)
		// Neither the root nor the child is on the pack's list, so the
		// delegation stands under the issuer's own posture and under the
		// pack's list alike.
		if packList.CheckLineage(ctx, []string{root.VaidID, leaf.VaidID}) != NotRevoked {
			t.Fatal("a one-hop id is on the pack's revocation list")
		}
		for label, list := range map[string]*StaticRevocationList{"an empty list": emptyList, "the pack's list": packList} {
			a := Assess(ctx, keys, leaf, NewBundle(root), list, now)
			if !a.Authorised || a.Chain != ChainAttenuated || a.Standing != Valid || a.Revocation != NotRevoked {
				t.Fatalf("with %s: got %+v", label, a)
			}
			if len(a.Lineage) != 2 || a.Lineage[0] != root.VaidID || a.Lineage[1] != leaf.VaidID {
				t.Fatalf("with %s: lineage %v", label, a.Lineage)
			}
			interopExpectReason(t, f, a.Reason)
		}
	})

	t.Run("scope_widened_on_delegation", func(t *testing.T) {
		f := interopLoad(t, "scope_widened_on_delegation.json")
		interopKernelKey(t, f)
		if interopRawPresent(f.Child) {
			t.Fatal("the fixture says no child document was ever issued")
		}
		parent := interopParse(t, f.Case+" root", f.Root)
		// The pack does not carry the refused child's requested boundary, so
		// the widening is reconstructed here: a parent bounded to
		// interop.synthetic.task and a child claiming the parent's parent.
		// A verifier applies the same rule the mint applied and refuses it.
		wider := []ScopeEntry{{Kind: "prefix", Value: "interop.synthetic"}}
		if got := ScopeAttenuation(parent.ScopeBoundary, wider); got != ScopeEscalation {
			t.Fatalf("attenuation of a wider child: got %s", got)
		}
		if got := ScopeAttenuation(parent.ScopeBoundary, parent.ScopeBoundary); got != Attenuated {
			t.Fatalf("attenuation of an equal child: got %s", got)
		}
	})

	t.Run("expired_badge", func(t *testing.T) {
		f := interopLoad(t, "expired_badge.json")
		keys := NewSingleKey(interopKernelKey(t, f))
		leaf := interopPresented(t, f, interopParse(t, f.Case, f.Vaid))
		if !VerifyRequestAuth(leaf, interopAuth(t, f)) {
			t.Fatal("request signature did not verify; the pack says it does")
		}
		if VerifyAuthenticity(keys.key, leaf) != Valid {
			t.Fatal("the badge is authentic; only its standing fails")
		}
		a := Assess(ctx, keys, leaf, NewBundle(), packList, interopInstant(t, f))
		if a.Authorised || a.Standing != Expired {
			t.Fatalf("got %+v", a)
		}
		interopExpectReason(t, f, a.Reason)
	})

	t.Run("revoked_before_action", func(t *testing.T) {
		f := interopLoad(t, "revoked_before_action.json")
		keys := NewSingleKey(interopKernelKey(t, f))
		leaf := interopPresented(t, f, interopParse(t, f.Case, f.Vaid))
		if !VerifyRequestAuth(leaf, interopAuth(t, f)) {
			t.Fatal("request signature did not verify")
		}
		a := Assess(ctx, keys, leaf, NewBundle(), packList, interopInstant(t, f))
		if a.Authorised || a.Standing != VerdictRevoked || a.Revocation != Revoked || a.Reason != "revoked" {
			t.Fatalf("got %+v", a)
		}
	})

	t.Run("incomplete_chain", func(t *testing.T) {
		f := interopLoad(t, "incomplete_chain.json")
		keys := NewSingleKey(interopKernelKey(t, f))
		if interopRawPresent(f.Root) {
			t.Fatal("the fixture says the root is withheld")
		}
		leaf := interopParse(t, f.Case+" child", f.Child)
		if VerifyAuthenticity(keys.key, leaf) != Valid {
			t.Fatal("the child is authentic on its own; it is its ancestry that is missing")
		}
		// No request in this fixture; the instant is immaterial to an
		// unverifiable chain, and interopInstant supplies one from the badge.
		a := Assess(ctx, keys, leaf, NewBundle(), packList, interopInstant(t, f))
		if a.Authorised || a.Chain != ChainUnverifiable || a.Revocation != Unavailable || a.Lineage != nil {
			t.Fatalf("got %+v", a)
		}
		interopExpectReason(t, f, a.Reason)
	})
}

// TestInteropRequestAuthRejects checks that possession is actually being
// proved: the same request with one byte of body changed, with its nonce
// altered, or presented under another badge no longer verifies.
func TestInteropRequestAuthRejects(t *testing.T) {
	f := interopLoad(t, "valid_single_hop.json")
	leaf := interopParse(t, f.Case, f.Vaid)
	good := interopAuth(t, f)
	if !VerifyRequestAuth(leaf, good) {
		t.Fatal("control did not verify")
	}
	tampered := good
	tampered.Body = append([]byte{}, good.Body...)
	tampered.Body[0] ^= 1
	if VerifyRequestAuth(leaf, tampered) {
		t.Fatal("a changed body verified")
	}
	renonced := good
	renonced.Nonce = good.Nonce + "x"
	if VerifyRequestAuth(leaf, renonced) {
		t.Fatal("a changed nonce verified")
	}
	other := interopParse(t, "other", interopLoad(t, "revoked_before_action.json").Vaid)
	if VerifyRequestAuth(other, good) {
		t.Fatal("a request signed under one badge verified under another")
	}
}

// TestInteropRequestAuthForwardedHash is the shape an enforcement point
// away from the request sees: the body's hash rather than the body.
func TestInteropRequestAuthForwardedHash(t *testing.T) {
	f := interopLoad(t, "valid_single_hop.json")
	leaf := interopParse(t, f.Case, f.Vaid)
	good := interopAuth(t, f)
	sum := sha256.Sum256(good.Body)
	forwarded := good
	forwarded.Body = nil
	forwarded.BodySHA256 = hex.EncodeToString(sum[:])
	if !VerifyRequestAuth(leaf, forwarded) {
		t.Fatal("the forwarded hash did not verify")
	}
	upper := forwarded
	upper.BodySHA256 = strings.ToUpper(forwarded.BodySHA256)
	if !VerifyRequestAuth(leaf, upper) {
		t.Fatal("hex case must not matter")
	}
	wrong := forwarded
	wrong.BodySHA256 = forwarded.BodySHA256[:63] + "0"
	if wrong.BodySHA256 == forwarded.BodySHA256 {
		wrong.BodySHA256 = forwarded.BodySHA256[:63] + "1"
	}
	if VerifyRequestAuth(leaf, wrong) {
		t.Fatal("a wrong forwarded hash verified")
	}
	both := good
	both.BodySHA256 = wrong.BodySHA256
	if VerifyRequestAuth(leaf, both) {
		t.Fatal("a body and a disagreeing hash verified")
	}
	short := forwarded
	short.BodySHA256 = "abc"
	if VerifyRequestAuth(leaf, short) {
		t.Fatal("a malformed hash verified")
	}
}

// TestInteropNoList is the fail-closed reading when a deployment has no
// revocation source at all: the positive control is not authorised, and the
// reason says why.
func TestInteropNoList(t *testing.T) {
	f := interopLoad(t, "valid_single_hop.json")
	keys := NewSingleKey(interopKernelKey(t, f))
	leaf := interopParse(t, f.Case, f.Vaid)
	a := Assess(context.Background(), keys, leaf, NewBundle(), nil, interopInstant(t, f))
	if a.Authorised || a.Revocation != Unavailable || a.Reason != "revocation_unavailable" {
		t.Fatalf("got %+v", a)
	}
	b := Assess(context.Background(), keys, leaf, NewBundle(), NewUnavailableRevocationList(), interopInstant(t, f))
	if b.Authorised || b.Revocation != Unavailable {
		t.Fatalf("got %+v", b)
	}
}

// TestInteropWindow pins what the pack's validity window means to a verifier
// that evaluates at the wall clock: inside 7 to 19 December 2026 the positive
// control stands and the revoked badge reads revoked, not expired; after the
// window both have lapsed.
func TestInteropWindow(t *testing.T) {
	list := interopRevocationList(t)
	valid := interopLoad(t, "valid_single_hop.json")
	revoked := interopLoad(t, "revoked_before_action.json")
	for _, c := range []struct {
		at          string
		wantValid   Verdict
		wantRevoked Verdict
	}{
		{"2026-12-07T00:00:01Z", Valid, VerdictRevoked},
		{"2026-12-08T15:00:00Z", Valid, VerdictRevoked},
		{"2026-12-18T23:59:59Z", Valid, VerdictRevoked},
		{"2026-12-19T00:00:01Z", Expired, Expired},
	} {
		now, err := parseInstant(c.at)
		if err != nil {
			t.Fatal(err)
		}
		v := interopParse(t, valid.Case, valid.Vaid)
		if a := Assess(context.Background(), NewSingleKey(interopKernelKey(t, valid)), v, NewBundle(), list, now); a.Standing != c.wantValid {
			t.Errorf("valid_single_hop at %s: standing %s, want %s (%+v)", c.at, a.Standing, c.wantValid, a)
		}
		r := interopParse(t, revoked.Case, revoked.Vaid)
		if a := Assess(context.Background(), NewSingleKey(interopKernelKey(t, revoked)), r, NewBundle(), list, now); a.Standing != c.wantRevoked {
			t.Errorf("revoked_before_action at %s: standing %s, want %s (%+v)", c.at, a.Standing, c.wantRevoked, a)
		}
	}
}
