package dnsmsg

import "testing"

// TestMessageExtendedRCODE covers the twelve-bit response code split between
// the header RCODE and the OPT record's extended RCODE byte (RFC 6891
// Section 6.1.3), set and read through SetExtendedRCODE / ExtendedRCODE.
func TestMessageExtendedRCODE(t *testing.T) {
	t.Run("code 15 or less needs no OPT record", func(t *testing.T) {
		var msg Message
		if err := msg.SetExtendedRCODE(uint16(RCodeRefused)); err != nil {
			t.Fatalf("SetExtendedRCODE(REFUSED) error = %v", err)
		}
		if msg.RCODE != RCodeRefused {
			t.Errorf("RCODE = %d, want %d", msg.RCODE, RCodeRefused)
		}
		if got := msg.ExtendedRCODE(); got != uint16(RCodeRefused) {
			t.Errorf("ExtendedRCODE() = %d, want %d", got, RCodeRefused)
		}
		if _, _, ok := msg.optRecord(); ok {
			t.Error("SetExtendedRCODE added an OPT record for a 4-bit code")
		}
	})

	t.Run("BADVERS without OPT record is an error", func(t *testing.T) {
		var msg Message
		if err := msg.SetExtendedRCODE(RCodeBadVers); err == nil {
			t.Fatal("SetExtendedRCODE(BADVERS) on a message with no OPT record = nil, want error")
		}
	})

	t.Run("BADVERS with OPT record", func(t *testing.T) {
		var msg Message
		msg.SetEDNS0(EDNS0DefaultPayloadSize, EDNS0FlagDO)
		if err := msg.SetExtendedRCODE(RCodeBadVers); err != nil {
			t.Fatalf("SetExtendedRCODE(BADVERS) error = %v", err)
		}
		// BADVERS (16) = low four bits 0, upper eight bits 1.
		if msg.RCODE != 0 {
			t.Errorf("header RCODE = %d, want 0", msg.RCODE)
		}
		opt, _, ok := msg.optRecord()
		if !ok {
			t.Fatal("OPT record missing after SetEDNS0")
		}
		if opt.ExtendedRCODE != 1 {
			t.Errorf("OPT ExtendedRCODE = %d, want 1", opt.ExtendedRCODE)
		}
		if got := msg.ExtendedRCODE(); got != RCodeBadVers {
			t.Errorf("ExtendedRCODE() = %d, want %d", got, RCodeBadVers)
		}
	})

	t.Run("round trip through wire format", func(t *testing.T) {
		var msg Message
		msg.ID = 0x1234
		msg.QR = QRResponse
		if err := msg.SetQuery("example.com", CLASS_IN, TYPE_A); err != nil {
			t.Fatalf("SetQuery() error = %v", err)
		}
		msg.QDCOUNT = 1
		msg.SetEDNS0(EDNS0DefaultPayloadSize, 0)
		if err := msg.SetExtendedRCODE(RCodeBadVers); err != nil {
			t.Fatalf("SetExtendedRCODE() error = %v", err)
		}

		w := new(WireFormat)
		w.WriteWireFormat(msg)

		got, err := ParseWireFormat(*w)
		if err != nil {
			t.Fatalf("ParseWireFormat() error = %v", err)
		}
		if got.RCODE != 0 {
			t.Errorf("parsed header RCODE = %d, want 0", got.RCODE)
		}
		if ext := got.ExtendedRCODE(); ext != RCodeBadVers {
			t.Errorf("parsed ExtendedRCODE() = %d, want %d", ext, RCodeBadVers)
		}
	})

	t.Run("code above twelve bits is an error", func(t *testing.T) {
		var msg Message
		msg.SetEDNS0(EDNS0DefaultPayloadSize, 0)
		if err := msg.SetExtendedRCODE(0x1000); err == nil {
			t.Fatal("SetExtendedRCODE(0x1000) = nil, want error")
		}
	})

	t.Run("low four bits kept when OPT absent and upper zero", func(t *testing.T) {
		// A code of 15 or less writes the header alone and succeeds with no
		// OPT record; only the low four bits are significant.
		var msg Message
		if err := msg.SetExtendedRCODE(uint16(RCodeNotAuth)); err != nil {
			t.Fatalf("SetExtendedRCODE(NOTAUTH) error = %v", err)
		}
		if msg.RCODE != RCodeNotAuth {
			t.Errorf("RCODE = %d, want %d", msg.RCODE, RCodeNotAuth)
		}
	})
}

// TestOpcodeRcodeConstants pins the numeric values of the named OPCODE and
// RCODE constants to the registry assignments.
func TestOpcodeRcodeConstants(t *testing.T) {
	cases := []struct {
		name string
		got  uint8
		want uint8
	}{
		{"OpcodeNotify", OpcodeNotify, 4},
		{"OpcodeUpdate", OpcodeUpdate, 5},
		{"RCodeYXDomain", RCodeYXDomain, 6},
		{"RCodeYXRRSet", RCodeYXRRSet, 7},
		{"RCodeNXRRSet", RCodeNXRRSet, 8},
		{"RCodeNotAuth", RCodeNotAuth, 9},
		{"RCodeNotZone", RCodeNotZone, 10},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
	if RCodeBadVers != 16 {
		t.Errorf("RCodeBadVers = %d, want 16", RCodeBadVers)
	}
}
