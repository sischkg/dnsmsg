package dnsmsg

import (
	"strings"
	"testing"
)

// TestParseRRSIGDateForm covers fix request #6: the Signature Inception and
// Expiration fields accept the 14-digit YYYYMMDDHHmmSS form (dnssec-signzone's
// default), not only epoch seconds, and both forms yield the same wire value.
func TestParseRRSIGDateForm(t *testing.T) {
	const sig = "sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEONyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3bzQXCxKzxy8GxCw=="

	dateForm := "SOA 15 2 3600 20270116041805 20261212041805 3283 example.com. " + sig
	r, err := NewRecordRRSIGFromString(dateForm)
	if err != nil {
		t.Fatalf("date form: %v", err)
	}
	// 20270116041805 UTC == 1800073085, 20261212041805 UTC == 1797049085.
	if r.Expiration != 1800073085 {
		t.Errorf("Expiration = %d, want 1800073085", r.Expiration)
	}
	if r.Inception != 1797049085 {
		t.Errorf("Inception = %d, want 1797049085", r.Inception)
	}

	epochForm := "SOA 15 2 3600 1800073085 1797049085 3283 example.com. " + sig
	e, err := NewRecordRRSIGFromString(epochForm)
	if err != nil {
		t.Fatalf("epoch form: %v", err)
	}
	if r.Expiration != e.Expiration || r.Inception != e.Inception {
		t.Errorf("date and epoch forms disagree: %+v vs %+v", r, e)
	}
}

// TestParseZoneWrappedBase64 covers fix request #5: ParseZone can load a signed
// zone whose RRSIG base64 is wrapped across several lines inside a ( ) group.
func TestParseZoneWrappedBase64(t *testing.T) {
	origin, _ := NewDomainNameFromString("example.com.")
	const z = `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
    3600 RRSIG SOA 15 2 3600 1797049085 1800073085 3283 example.com. (
        sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEO
        NyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3b
        zQXCxKzxy8GxCw== )
`
	zone, err := ParseZone(strings.NewReader(z), origin, 3600)
	if err != nil {
		t.Fatalf("want success, got: %v", err)
	}
	rs, ok := zone.FindRRSet(origin, TYPE_RRSIG)
	if !ok || rs.Len() != 1 {
		t.Fatalf("RRSIG RRset not loaded: ok=%v len=%d", ok, rs.Len())
	}
	// The wrapped base64 must have decoded to the same signature as the
	// single-token form.
	single := "SOA 15 2 3600 1797049085 1800073085 3283 example.com. sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEONyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3bzQXCxKzxy8GxCw=="
	want, err := NewRecordRRSIGFromString(single)
	if err != nil {
		t.Fatal(err)
	}
	got := rs.RData[0].(RecordRRSIG)
	if string(got.Signature) != string(want.Signature) {
		t.Errorf("signature mismatch after wrapped parse")
	}
}
