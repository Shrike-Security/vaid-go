package vaid

import "strings"

const (
	trustDomainMaxLen      = 253
	trustDomainMaxLabelLen = 63
)

// IsValidTrustDomain applies the encoding.md E.15 grammar with explicit
// character checks rather than a regular expression: lowercase ASCII
// letters, digits and hyphens; at least two labels separated by dots; each
// label 1 to 63 bytes with no leading or trailing hyphen; no empty labels;
// 1 to 253 bytes in all; and a final label that is not all digits, which
// excludes dotted-quad IP literals. Comparison elsewhere is byte equality;
// nothing here normalises.
func IsValidTrustDomain(s string) bool {
	if s == "" || len(s) > trustDomainMaxLen {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > trustDomainMaxLabelLen {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return true
		}
	}
	return false
}

// IsSpecialUseTrustDomain reports a name under a special-use top-level
// label (RFC 2606 / RFC 6761). Permitted by the grammar and forbidden by
// policy: a production issuer must not use one, and a verifier should refuse
// to bind a trust bundle to one. The frozen vectors use vaid.example on
// purpose, because they publish their own signing seed.
func IsSpecialUseTrustDomain(s string) bool {
	i := strings.LastIndexByte(s, '.')
	tld := s
	if i >= 0 {
		tld = s[i+1:]
	}
	switch tld {
	case "example", "invalid", "localhost", "test", "local", "internal":
		return true
	}
	return false
}
