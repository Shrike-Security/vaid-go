package vaid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SigVersionV4 is the only signature-scheme discriminant this verifier
// accepts. There is no dual-version acceptance (ADR-0004).
const SigVersionV4 = 4

// ScopeKindPrefix is the one boundary kind defined by v1 of the typed
// scope_boundary format (scope.md S.1, S.8).
const ScopeKindPrefix = "prefix"

// ErrUnparseable reports that the presented bytes are not a VAID document.
// It is the parse-level counterpart of the Unparseable verdict and carries
// the member that failed, for diagnostics; callers that report a verdict
// should report Unparseable and nothing finer, since the detail is an
// evasion oracle in an adversarial setting.
var ErrUnparseable = errors.New("vaid: not a VAID document")

// ScopeEntry is one typed entry of a scope_boundary (scope.md S.8): exactly
// two members, kind and value. For the prefix kind Value is a string. For an
// unrecognised kind Value is whatever was presented, and the entry is
// unevaluable (S.10), which the verifier reports rather than approximates.
type ScopeEntry struct {
	Kind  string
	Value any
}

// Document is a parsed VAID document. The typed fields are projections for
// checking; the presented members are kept verbatim so canonicalisation
// covers exactly the bytes the signer covered (ADR-0006), including members
// this verifier does not know about.
type Document struct {
	presented map[string]any

	SigVersion          int64 // 0 when the member is absent
	VaidID              string
	AgentID             string
	AgentClass          string
	Version             string
	TenantID            string
	IssuedAt            string
	ExpiresAt           string
	PublicKey           []byte // public_key_der: raw Ed25519 key bytes, as presented
	KernelSignature     []byte // 64 bytes when signed, empty when unsigned
	ParentVaid          *string
	ScopeBoundary       []ScopeEntry
	LineageHash         string
	CapabilitySet       []string
	TrustDomain         string
	KernelKeyThumbprint string
}

// Parse reads a VAID document from its presented JSON text.
//
// The check order is deliberate. Duplicate member names are detected on the
// raw text first (E.7a), because every JSON parser resolves the collision
// before returning and the evidence is gone by then. Then the text must be a
// single JSON object, every required member must be present with the right
// type, and every scope entry must have the S.8 shape. Anything else is
// ErrUnparseable. sig_version and parent_vaid may be absent: an absent
// sig_version reads as 0 and is refused later as an unsupported version, not
// as a syntax fault, which is the distinction verdict_v1 pins.
func Parse(raw []byte) (*Document, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrUnparseable)
	}
	if hasDuplicateMemberNames(raw) {
		return nil, fmt.Errorf("%w: duplicate member name", ErrUnparseable)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnparseable, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrUnparseable)
	}
	m, ok := top.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: not a JSON object", ErrUnparseable)
	}

	d := &Document{presented: m}
	var err error

	if v, present := m["sig_version"]; present {
		n, isNum := v.(json.Number)
		if !isNum {
			return nil, fmt.Errorf("%w: sig_version is not a number", ErrUnparseable)
		}
		d.SigVersion, err = n.Int64()
		if err != nil {
			return nil, fmt.Errorf("%w: sig_version is not an integer", ErrUnparseable)
		}
	}

	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"vaid_id", &d.VaidID},
		{"agent_id", &d.AgentID},
		{"agent_class", &d.AgentClass},
		{"version", &d.Version},
		{"tenant_id", &d.TenantID},
		{"issued_at", &d.IssuedAt},
		{"expires_at", &d.ExpiresAt},
		{"lineage_hash", &d.LineageHash},
		{"trust_domain", &d.TrustDomain},
		{"kernel_key_thumbprint", &d.KernelKeyThumbprint},
	} {
		*f.dst, err = requiredString(m, f.name)
		if err != nil {
			return nil, err
		}
	}

	if d.PublicKey, err = requiredBytes(m, "public_key_der"); err != nil {
		return nil, err
	}
	if d.KernelSignature, err = requiredBytes(m, "kernel_signature"); err != nil {
		return nil, err
	}

	if v, present := m["parent_vaid"]; present && v != nil {
		s, isStr := v.(string)
		if !isStr {
			return nil, fmt.Errorf("%w: parent_vaid is not a string", ErrUnparseable)
		}
		d.ParentVaid = &s
	}

	if d.ScopeBoundary, err = requiredScopeBoundary(m); err != nil {
		return nil, err
	}

	capsRaw, present := m["capability_set"]
	if !present {
		return nil, fmt.Errorf("%w: capability_set absent", ErrUnparseable)
	}
	capsArr, isArr := capsRaw.([]any)
	if !isArr {
		return nil, fmt.Errorf("%w: capability_set is not an array", ErrUnparseable)
	}
	d.CapabilitySet = make([]string, 0, len(capsArr))
	for _, c := range capsArr {
		s, isStr := c.(string)
		if !isStr {
			return nil, fmt.Errorf("%w: capability_set entry is not a string", ErrUnparseable)
		}
		d.CapabilitySet = append(d.CapabilitySet, s)
	}

	return d, nil
}

// IsRoot reports whether the document names no parent.
func (d *Document) IsRoot() bool { return d.ParentVaid == nil }

// Presented returns a copy of the presented members. Canonicalisation reads
// these, never the typed projections, so unknown members stay in the bytes.
func (d *Document) Presented() map[string]any {
	out := make(map[string]any, len(d.presented))
	for k, v := range d.presented {
		out[k] = v
	}
	return out
}

func requiredString(m map[string]any, name string) (string, error) {
	v, present := m[name]
	if !present {
		return "", fmt.Errorf("%w: %s absent", ErrUnparseable, name)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s is not a string", ErrUnparseable, name)
	}
	return s, nil
}

// requiredBytes reads a byte-valued member: a JSON array of integers in
// 0..255 (encoding.md E.4). Not base64, not hex.
func requiredBytes(m map[string]any, name string) ([]byte, error) {
	v, present := m[name]
	if !present {
		return nil, fmt.Errorf("%w: %s absent", ErrUnparseable, name)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an array", ErrUnparseable, name)
	}
	out := make([]byte, 0, len(arr))
	for _, e := range arr {
		n, isNum := e.(json.Number)
		if !isNum {
			return nil, fmt.Errorf("%w: %s element is not a number", ErrUnparseable, name)
		}
		i, err := n.Int64()
		if err != nil || i < 0 || i > 255 {
			return nil, fmt.Errorf("%w: %s element is not a byte", ErrUnparseable, name)
		}
		out = append(out, byte(i))
	}
	return out, nil
}

// requiredScopeBoundary reads scope_boundary per S.8: an array whose every
// element is an object with exactly the members kind (a non-empty string)
// and value (a string for the prefix kind; any JSON for an unrecognised
// kind, which is then unevaluable rather than malformed).
func requiredScopeBoundary(m map[string]any) ([]ScopeEntry, error) {
	v, present := m["scope_boundary"]
	if !present {
		return nil, fmt.Errorf("%w: scope_boundary absent", ErrUnparseable)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: scope_boundary is not an array", ErrUnparseable)
	}
	out := make([]ScopeEntry, 0, len(arr))
	for _, e := range arr {
		entry, err := parseScopeEntry(e)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

func parseScopeEntry(e any) (ScopeEntry, error) {
	obj, ok := e.(map[string]any)
	if !ok {
		return ScopeEntry{}, fmt.Errorf("%w: scope_boundary entry is not an object", ErrUnparseable)
	}
	if len(obj) != 2 {
		return ScopeEntry{}, fmt.Errorf("%w: scope_boundary entry must have exactly kind and value", ErrUnparseable)
	}
	kindRaw, hasKind := obj["kind"]
	value, hasValue := obj["value"]
	if !hasKind || !hasValue {
		return ScopeEntry{}, fmt.Errorf("%w: scope_boundary entry must have exactly kind and value", ErrUnparseable)
	}
	kind, isStr := kindRaw.(string)
	if !isStr || kind == "" {
		return ScopeEntry{}, fmt.Errorf("%w: scope_boundary entry kind is not a non-empty string", ErrUnparseable)
	}
	if kind == ScopeKindPrefix {
		if _, isStr := value.(string); !isStr {
			return ScopeEntry{}, fmt.Errorf("%w: prefix entry value is not a string", ErrUnparseable)
		}
	}
	return ScopeEntry{Kind: kind, Value: value}, nil
}

// hasDuplicateMemberNames walks the raw token stream and reports a member
// name repeated within any single object, at any depth (E.7a). It runs on
// the text because a parsed object cannot show the collision.
func hasDuplicateMemberNames(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		object bool
		seen   map[string]struct{}
		expect bool // inside an object: true when the next token is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false // malformed text is refused by the parser proper
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{object: true, seen: map[string]struct{}{}, expect: true})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		default:
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expect {
				key, _ := t.(string)
				top := stack[len(stack)-1]
				if _, dup := top.seen[key]; dup {
					return true
				}
				top.seen[key] = struct{}{}
				top.expect = false
				continue
			}
		}
		// A value (or a closing delimiter) was consumed; inside an object the
		// next token is a key again.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expect = true
		}
	}
}

// String renders the document's identity for logs: never its key material.
func (d *Document) String() string {
	var b strings.Builder
	b.WriteString("vaid ")
	b.WriteString(d.VaidID)
	if d.ParentVaid != nil {
		b.WriteString(" <- ")
		b.WriteString(*d.ParentVaid)
	}
	return b.String()
}
