package dnsmsg

import "testing"

func TestRecordSRVRoundTrip(t *testing.T) {
	r, err := NewRecordSRVFromString("10 60 5060 sip.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if r.Priority != 10 || r.Weight != 60 || r.Port != 5060 {
		t.Fatalf("fields = %d %d %d", r.Priority, r.Weight, r.Port)
	}
	if got := r.String(); got != "10 60 5060 sip.example.com." {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_SRV, r)
	assertRecordJSONRoundTrip(t, r, new(RecordSRV))
}

func TestRecordSRVFromStringErrors(t *testing.T) {
	for _, s := range []string{"10 60 5060", "x 60 5060 a.", "10 60 99999 a."} {
		if _, err := NewRecordSRVFromString(s); err == nil {
			t.Errorf("NewRecordSRVFromString(%q) expected error", s)
		}
	}
}
