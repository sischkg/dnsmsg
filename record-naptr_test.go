package dnsmsg

import (
	"bytes"
	"testing"
)

func TestRecordNAPTRRoundTrip(t *testing.T) {
	in := `100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .`
	r, err := NewRecordNAPTRFromString(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Order != 100 || r.Preference != 10 {
		t.Fatalf("order/pref = %d %d", r.Order, r.Preference)
	}
	if !bytes.Equal(r.Flags, []byte("u")) || !bytes.Equal(r.Services, []byte("E2U+sip")) {
		t.Fatalf("flags/services = %q %q", r.Flags, r.Services)
	}
	if !bytes.Equal(r.Regexp, []byte("!^.*$!sip:info@example.com!")) {
		t.Fatalf("regexp = %q", r.Regexp)
	}
	if got := r.String(); got != in {
		t.Errorf("String() = %q, want %q", got, in)
	}
	assertRecordWireRoundTrip(t, TYPE_NAPTR, r)
	assertRecordJSONRoundTrip(t, r, new(RecordNAPTR))
}

func TestRecordNAPTRFromStringErrors(t *testing.T) {
	for _, s := range []string{
		`100 10 "u" "E2U+sip" "regexp"`, // missing replacement
		`x 10 "u" "s" "r" .`,            // bad order
		`100 10 "u" "s" "r" . extra`,    // too many fields
	} {
		if _, err := NewRecordNAPTRFromString(s); err == nil {
			t.Errorf("NewRecordNAPTRFromString(%q) expected error", s)
		}
	}
}
