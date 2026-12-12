package dnsmsg

import (
	"bytes"
	"testing"
)

func TestRecordURIRoundTrip(t *testing.T) {
	r, err := NewRecordURIFromString(`10 1 "https://example.com/path"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Priority != 10 || r.Weight != 1 || !bytes.Equal(r.Target, []byte("https://example.com/path")) {
		t.Fatalf("fields = %d %d %q", r.Priority, r.Weight, r.Target)
	}
	if got := r.String(); got != `10 1 "https://example.com/path"` {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_URI, r)
	assertRecordJSONRoundTrip(t, r, new(RecordURI))
}

func TestRecordURIFromStringErrors(t *testing.T) {
	for _, s := range []string{`10 1`, `x 1 "a"`, `10 1 "a" "b"`} {
		if _, err := NewRecordURIFromString(s); err == nil {
			t.Errorf("NewRecordURIFromString(%q) expected error", s)
		}
	}
}
