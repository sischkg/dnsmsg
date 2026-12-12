package dnsmsg

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

// TestNSEC3HashRFC5155AppendixA pins NSEC3Hash to the RFC 5155 Appendix A
// example zone: the apex "example." with salt 0xaabbccdd and 12 iterations
// hashes to the owner label 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.  This is the
// value an RFC-conformant validator (delv, BIND) computes, so matching it
// confirms the iteration count is IH(iterations), not IH(iterations-1).
func TestNSEC3HashRFC5155AppendixA(t *testing.T) {
	name := testDomainName(t, "example.")
	salt := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	const iterations = 12
	const wantLabel = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"

	hash, err := NSEC3Hash(name, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatalf("NSEC3Hash() error = %v", err)
	}

	owner, err := NSEC3OwnerName(hash, name)
	if err != nil {
		t.Fatalf("NSEC3OwnerName() error = %v", err)
	}
	gotLabel := owner.significantLabels()[0].String()
	if gotLabel != wantLabel {
		t.Errorf("NSEC3 owner label = %q, want %q (RFC 5155 Appendix A)", gotLabel, wantLabel)
	}

	// Round-trip the owner name back to the raw hash.
	back, err := NSEC3HashFromOwnerName(owner)
	if err != nil {
		t.Fatalf("NSEC3HashFromOwnerName() error = %v", err)
	}
	if !bytes.Equal(back, hash) {
		t.Errorf("NSEC3HashFromOwnerName() = %x, want %x", back, hash)
	}
}

// TestNSEC3HashIterations checks the IH(iterations) recurrence directly.
func TestNSEC3HashIterations(t *testing.T) {
	name := testDomainName(t, "www.example.com.")
	salt := []byte{0x01, 0x02}

	for _, iter := range []uint16{0, 1, 2, 5} {
		got, err := NSEC3Hash(name, HashAlgorithmSHA1, iter, salt)
		if err != nil {
			t.Fatalf("NSEC3Hash(iter=%d) error = %v", iter, err)
		}
		want := computeNSEC3HashSHA1(name, salt, iter)
		if !bytes.Equal(got, want) {
			t.Errorf("NSEC3Hash(iter=%d) = %x, want IH(%d) %x", iter, got, iter, want)
		}
	}
}

func TestNSEC3HashUnsupportedAlgorithm(t *testing.T) {
	name := testDomainName(t, "example.com.")
	for _, alg := range []uint8{0, 2, 255} {
		if _, err := NSEC3Hash(name, alg, 1, nil); err == nil {
			t.Errorf("NSEC3Hash(hashAlgorithm=%d) error = nil, want an error", alg)
		}
	}
}

func TestNSEC3OwnerNameRoundTrip(t *testing.T) {
	origin := testDomainName(t, "example.com.")
	salt := []byte{0x9a, 0x2f}

	for _, n := range []string{"example.com.", "a.example.com.", "x.y.example.com."} {
		name := testDomainName(t, n)
		hash, err := NSEC3Hash(name, HashAlgorithmSHA1, 3, salt)
		if err != nil {
			t.Fatalf("NSEC3Hash() error = %v", err)
		}
		owner, err := NSEC3OwnerName(hash, origin)
		if err != nil {
			t.Fatalf("NSEC3OwnerName() error = %v", err)
		}
		got, err := NSEC3HashFromOwnerName(owner)
		if err != nil {
			t.Fatalf("NSEC3HashFromOwnerName() error = %v", err)
		}
		if !bytes.Equal(got, hash) {
			t.Errorf("round trip for %s = %x, want %x", n, got, hash)
		}
		// The owner name's remaining labels are the origin.
		if !owner.IsSubdomainOf(origin) {
			t.Errorf("NSEC3 owner %s is not a subdomain of %s", owner, origin)
		}
	}
}

func TestNSEC3HashFromOwnerNameErrors(t *testing.T) {
	// The root name has no label to decode.
	if _, err := NSEC3HashFromOwnerName(DomainName{}); err == nil {
		t.Error("NSEC3HashFromOwnerName(root) error = nil, want an error")
	}

	// A first label that is not valid base32hex.
	bad := testDomainName(t, "not-base32hex-padding.example.com.")
	if _, err := NSEC3HashFromOwnerName(bad); err == nil {
		t.Error("NSEC3HashFromOwnerName(invalid base32hex) error = nil, want an error")
	}
}

// TestNSEC3HashMatchesSignNSEC3 confirms the public hash/owner functions
// reproduce exactly what Zone.SignNSEC3 writes, so a responder can match a
// signed NSEC3 RR by hashing the owner name itself.
func TestNSEC3HashMatchesSignNSEC3(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}

	origin := testDomainName(t, "example.com.")
	salt := []byte{0x01, 0x02, 0x03, 0x04}
	const iterations = 5

	z := Zone{Origin: origin, DefaultTTL: 3600}
	z.AddRRSet(NewRRSet(origin, CLASS_IN, TYPE_A, 3600, NewRecordA([4]byte{192, 0, 2, 1})))

	records, err := z.SignNSEC3(privateKey, 8, 12345, origin,
		1700000000, 1800000000, HashAlgorithmSHA1, 0, iterations, salt)
	if err != nil {
		t.Fatalf("Zone.SignNSEC3() error = %v", err)
	}

	// Independently hash the apex and find the NSEC3 RR at that owner name.
	hash, err := NSEC3Hash(origin, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatalf("NSEC3Hash() error = %v", err)
	}
	wantOwner, err := NSEC3OwnerName(hash, origin)
	if err != nil {
		t.Fatalf("NSEC3OwnerName() error = %v", err)
	}

	var found bool
	for _, rr := range records {
		if rr.Type != TYPE_NSEC3 {
			continue
		}
		if !rr.Name.Equal(wantOwner) {
			continue
		}
		found = true
		decoded, err := NSEC3HashFromOwnerName(rr.Name)
		if err != nil {
			t.Fatalf("NSEC3HashFromOwnerName() error = %v", err)
		}
		if !bytes.Equal(decoded, hash) {
			t.Errorf("decoded owner hash = %x, want %x", decoded, hash)
		}
	}
	if !found {
		t.Errorf("no NSEC3 RR found at computed owner name %s", wantOwner)
	}
}
