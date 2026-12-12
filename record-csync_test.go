package dnsmsg

import (
	"reflect"
	"testing"
)

func TestRecordCSYNCRoundTrip(t *testing.T) {
	r, err := NewRecordCSYNCFromString("66 3 A NS AAAA")
	if err != nil {
		t.Fatal(err)
	}
	if r.Serial != 66 || r.Flags != 3 {
		t.Fatalf("serial/flags = %d %d", r.Serial, r.Flags)
	}
	if !reflect.DeepEqual(r.Types, []ResourceType{TYPE_A, TYPE_NS, TYPE_AAAA}) {
		t.Fatalf("types = %v", r.Types)
	}
	if got := r.String(); got != "66 3 A NS AAAA" {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_CSYNC, r)
	assertRecordJSONRoundTrip(t, r, new(RecordCSYNC))
}

func TestRecordCSYNCNoTypes(t *testing.T) {
	r, err := NewRecordCSYNCFromString("1 0")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.String(); got != "1 0" {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_CSYNC, r)
}

func TestRecordCSYNCFromStringErrors(t *testing.T) {
	for _, s := range []string{"66", "x 3 A", "66 x A"} {
		if _, err := NewRecordCSYNCFromString(s); err == nil {
			t.Errorf("NewRecordCSYNCFromString(%q) expected error", s)
		}
	}
}
