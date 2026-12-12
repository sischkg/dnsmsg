package dnsmsg

import (
	"bytes"
	"testing"
)

func TestRecordCAARoundTrip(t *testing.T) {
	r, err := NewRecordCAAFromString(`0 issue "letsencrypt.org"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Flags != 0 || !bytes.Equal(r.Tag, []byte("issue")) || !bytes.Equal(r.Value, []byte("letsencrypt.org")) {
		t.Fatalf("fields = %d %q %q", r.Flags, r.Tag, r.Value)
	}
	if got := r.String(); got != `0 issue "letsencrypt.org"` {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_CAA, r)
	assertRecordJSONRoundTrip(t, r, new(RecordCAA))
}

func TestRecordCAACriticalFlag(t *testing.T) {
	r, err := NewRecordCAAFromString(`128 issuewild ";"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Flags != 128 || !bytes.Equal(r.Value, []byte(";")) {
		t.Fatalf("flags=%d value=%q", r.Flags, r.Value)
	}
	assertRecordWireRoundTrip(t, TYPE_CAA, r)
}

func TestRecordCAAFromStringErrors(t *testing.T) {
	for _, s := range []string{`0 issue`, `x issue "a"`, `0 "" "a"`} {
		if _, err := NewRecordCAAFromString(s); err == nil {
			t.Errorf("NewRecordCAAFromString(%q) expected error", s)
		}
	}
}
