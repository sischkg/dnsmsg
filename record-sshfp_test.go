package dnsmsg

import "testing"

func TestRecordSSHFPRoundTrip(t *testing.T) {
	r, err := NewRecordSSHFPFromString("2 1 123456789abcdef67890123456789abcdef67890")
	if err != nil {
		t.Fatal(err)
	}
	if r.Algorithm != 2 || r.FingerprintType != 1 {
		t.Fatalf("fields = %d %d", r.Algorithm, r.FingerprintType)
	}
	if got := r.String(); got != "2 1 123456789abcdef67890123456789abcdef67890" {
		t.Errorf("String() = %q", got)
	}
	assertRecordWireRoundTrip(t, TYPE_SSHFP, r)
	assertRecordJSONRoundTrip(t, r, new(RecordSSHFP))
}

func TestRecordSSHFPFromStringErrors(t *testing.T) {
	for _, s := range []string{"2 1", "x 1 aa", "2 1 zz"} {
		if _, err := NewRecordSSHFPFromString(s); err == nil {
			t.Errorf("NewRecordSSHFPFromString(%q) expected error", s)
		}
	}
}
