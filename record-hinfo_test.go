package dnsmsg

import (
	"bytes"
	"testing"
)

func TestRecordHINFORoundTrip(t *testing.T) {
	r, err := NewRecordHINFOFromString(`"Intel x86" "Linux"`)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.CPU, []byte("Intel x86")) || !bytes.Equal(r.OS, []byte("Linux")) {
		t.Fatalf("fields = %q %q", r.CPU, r.OS)
	}
	if got := r.String(); got != `"Intel x86" "Linux"` {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_HINFO, r)
	assertRecordJSONRoundTrip(t, r, new(RecordHINFO))
}

func TestRecordHINFOUnquoted(t *testing.T) {
	r, err := NewRecordHINFOFromString("PDP-11 UNIX")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.CPU, []byte("PDP-11")) || !bytes.Equal(r.OS, []byte("UNIX")) {
		t.Fatalf("fields = %q %q", r.CPU, r.OS)
	}
}

func TestRecordHINFOFromStringErrors(t *testing.T) {
	for _, s := range []string{`"only"`, `a b c`} {
		if _, err := NewRecordHINFOFromString(s); err == nil {
			t.Errorf("NewRecordHINFOFromString(%q) expected error", s)
		}
	}
}
