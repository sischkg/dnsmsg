package dnsmsg

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
	"time"
)

// TestSignRRSetRFC4034SignedData pins the layout of the data SignRRSet signs
// to RFC 4034 Section 3.1.8.1: the RRSIG RDATA without its signature,
// followed by each RR in canonical form (NAME | TYPE | CLASS | Original TTL |
// RDLENGTH | RDATA, RFC 4034 Section 6.2) in canonical RDATA order (Section
// 6.3).  The expected bytes are built here independently of the production
// helper, so a regression to the earlier non-interoperable form (RRSIG RDATA
// not prepended, CLASS before TYPE, missing RDLENGTH, or TTL forced to zero)
// makes the signature fail to verify against the reconstructed data.
func TestSignRRSetRFC4034SignedData(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}

	name := testDomainName(t, "www.example.com.")
	signer := testDomainName(t, "example.com.")
	// Two A records out of canonical order on input, so the sort matters.
	rs := NewRRSet(name, CLASS_IN, TYPE_A, 3600,
		NewRecordA([4]byte{192, 0, 2, 2}),
		NewRecordA([4]byte{192, 0, 2, 1}),
	)

	rrsig, err := SignRRSet(&rs, key, 8 /* RSASHA256 */, 12345, signer, 1700000000, 1800000000)
	if err != nil {
		t.Fatalf("SignRRSet() error = %v", err)
	}

	// Reconstruct the RFC 4034 Section 3.1.8.1 signed data by hand.
	w := new(WireFormat)
	// RRSIG RDATA without the signature.
	w.AppendUInt16(uint16(TYPE_A))
	w.AppendUInt8(8)
	w.AppendUInt8(3) // labels of www.example.com.
	w.AppendUInt32(3600)
	w.AppendUInt32(1800000000)
	w.AppendUInt32(1700000000)
	w.AppendUInt16(12345)
	w.AppendCanonicalDomainName(signer)
	// Each RR: NAME | TYPE | CLASS | Original TTL | RDLENGTH | RDATA, in
	// canonical RDATA order (192.0.2.1 before 192.0.2.2).
	for _, ip := range [][4]byte{{192, 0, 2, 1}, {192, 0, 2, 2}} {
		w.AppendCanonicalDomainName(name)
		w.AppendUInt16(uint16(TYPE_A))
		w.AppendUInt16(uint16(CLASS_IN))
		w.AppendUInt32(3600)
		w.AppendUInt16(4) // RDLENGTH of an A record
		w.AppendBytes(ip[:])
	}
	want := sha256.Sum256([]byte(*w))

	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, want[:], rrsig.Signature); err != nil {
		t.Errorf("signature does not verify against the RFC 4034 §3.1.8.1 signed data: %v", err)
	}

	// Sanity: the library's own verifier accepts it too.
	if err := VerifyRRSet(&rs, rrsig, &key.PublicKey, time.Time{}); err != nil {
		t.Errorf("VerifyRRSet() error = %v", err)
	}
}
