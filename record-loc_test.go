package dnsmsg

import "testing"

func TestLocPrecisionEncoding(t *testing.T) {
	tests := []struct {
		str string
		enc uint8
	}{
		{"1m", 0x12},
		{"10000m", 0x16},
		{"10m", 0x13},
		{"30m", 0x33},
		{"0.00m", 0x00},
	}
	for _, tt := range tests {
		got, err := parseLocPrecision(tt.str)
		if err != nil {
			t.Fatalf("parseLocPrecision(%q): %v", tt.str, err)
		}
		if got != tt.enc {
			t.Errorf("parseLocPrecision(%q) = %#02x, want %#02x", tt.str, got, tt.enc)
		}
		if back := locPrecisionString(tt.enc); back != tt.str {
			t.Errorf("locPrecisionString(%#02x) = %q, want %q", tt.enc, back, tt.str)
		}
	}
}

func TestRecordLOCRoundTrip(t *testing.T) {
	// RFC 1876 Section 2 example (Statue of Liberty).
	in := "42 21 54.000 N 71 6 18.000 W -24.00m 30m 10m 10m"
	r, err := NewRecordLOCFromString(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.String(); got != in {
		t.Errorf("String() = %q, want %q", got, in)
	}
	assertRecordWireRoundTrip(t, TYPE_LOC, r)
	assertRecordJSONRoundTrip(t, r, new(RecordLOC))
}

func TestRecordLOCDefaults(t *testing.T) {
	// Omitting size/precision applies RFC 1876 defaults: 1m, 10000m, 10m.
	r, err := NewRecordLOCFromString("0 0 0.000 N 0 0 0.000 E 0.00m")
	if err != nil {
		t.Fatal(err)
	}
	if r.Size != locDefaultSize || r.HorizPre != locDefaultHorizPre || r.VertPre != locDefaultVertPre {
		t.Fatalf("defaults = %#x %#x %#x", r.Size, r.HorizPre, r.VertPre)
	}
	if r.Latitude != 0x80000000 || r.Longitude != 0x80000000 || r.Altitude != 10000000 {
		t.Fatalf("equator/0m = %#x %#x %d", r.Latitude, r.Longitude, r.Altitude)
	}
	want := "0 0 0.000 N 0 0 0.000 E 0.00m 1m 10000m 10m"
	if got := r.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestRecordLOCMinutesOnly(t *testing.T) {
	// Degrees-and-direction, and degrees-minutes-direction forms.
	r, err := NewRecordLOCFromString("52 N 5 E 0m")
	if err != nil {
		t.Fatal(err)
	}
	assertRecordWireRoundTrip(t, TYPE_LOC, r)
}

func TestRecordLOCFromStringErrors(t *testing.T) {
	for _, s := range []string{
		"42 21 54.000 N 71 6 18.000 W", // missing altitude
		"91 N 0 E 0m",                  // latitude degrees out of range
		"42 N 181 E 0m",                // longitude degrees out of range
		"42 60 N 0 E 0m",               // minutes out of range
		"42 X 0 E 0m",                  // missing direction
	} {
		if _, err := NewRecordLOCFromString(s); err == nil {
			t.Errorf("NewRecordLOCFromString(%q) expected error", s)
		}
	}
}
