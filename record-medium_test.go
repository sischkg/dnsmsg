package dnsmsg

import "testing"

// mediumRoundTripCase exercises a presentation string through FromString,
// String (must be stable), and the wire/JSON round trips via the shared
// helpers.  parse builds the RDATA from the presentation string.
type mediumRoundTripCase struct {
	name  string
	typ   ResourceType
	in    string
	parse func(string) (RDATA, error)
	dst   func() RDATA
}

func TestMediumRecordsRoundTrip(t *testing.T) {
	cases := []mediumRoundTripCase{
		{"CDS", TYPE_CDS, "60485 5 1 2bb183af5f22588179a53b0a98631fad1a292118",
			func(s string) (RDATA, error) { return NewRecordCDSFromString(s) }, func() RDATA { return new(RecordCDS) }},
		{"CDNSKEY", TYPE_CDNSKEY, "257 3 5 AwEAAcwF",
			func(s string) (RDATA, error) { return NewRecordCDNSKEYFromString(s) }, func() RDATA { return new(RecordCDNSKEY) }},
		{"SMIMEA", TYPE_SMIMEA, "3 0 1 d2abde240d7cd3ee6b4b28c54df034b9",
			func(s string) (RDATA, error) { return NewRecordSMIMEAFromString(s) }, func() RDATA { return new(RecordSMIMEA) }},
		{"ZONEMD", TYPE_ZONEMD, "2018031900 1 2 " +
			"7162d2bb75c047a53de98767c9192bebf472fd7577a8ca900585e3d9b2e5de52" +
			"5f25bb9edbf1f94eed0dcc04 e14e2353",
			func(s string) (RDATA, error) { return NewRecordZONEMDFromString(s) }, func() RDATA { return new(RecordZONEMD) }},
		{"OPENPGPKEY", TYPE_OPENPGPKEY, "mQENBF",
			func(s string) (RDATA, error) { return NewRecordOPENPGPKEYFromString(s) }, func() RDATA { return new(RecordOPENPGPKEY) }},
		{"DHCID", TYPE_DHCID, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
			func(s string) (RDATA, error) { return NewRecordDHCIDFromString(s) }, func() RDATA { return new(RecordDHCID) }},
		{"KX", TYPE_KX, "10 kx.example.com.",
			func(s string) (RDATA, error) { return NewRecordKXFromString(s) }, func() RDATA { return new(RecordKX) }},
		{"RP", TYPE_RP, "admin.example.com. people.example.com.",
			func(s string) (RDATA, error) { return NewRecordRPFromString(s) }, func() RDATA { return new(RecordRP) }},
		{"AFSDB", TYPE_AFSDB, "1 afs.example.com.",
			func(s string) (RDATA, error) { return NewRecordAFSDBFromString(s) }, func() RDATA { return new(RecordAFSDB) }},
		{"LP", TYPE_LP, "10 l.example.com.",
			func(s string) (RDATA, error) { return NewRecordLPFromString(s) }, func() RDATA { return new(RecordLP) }},
		{"CERT", TYPE_CERT, "1 12345 5 AwEAAcwF",
			func(s string) (RDATA, error) { return NewRecordCERTFromString(s) }, func() RDATA { return new(RecordCERT) }},
		{"IPSECKEY-ipv4", TYPE_IPSECKEY, "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
			func(s string) (RDATA, error) { return NewRecordIPSECKEYFromString(s) }, func() RDATA { return new(RecordIPSECKEY) }},
		{"IPSECKEY-name", TYPE_IPSECKEY, "10 3 2 gateway.example.com. AQNRU3mG7TVTO2Bk",
			func(s string) (RDATA, error) { return NewRecordIPSECKEYFromString(s) }, func() RDATA { return new(RecordIPSECKEY) }},
		{"IPSECKEY-none", TYPE_IPSECKEY, "10 0 2 . AQNRU3mG7TVTO2Bk",
			func(s string) (RDATA, error) { return NewRecordIPSECKEYFromString(s) }, func() RDATA { return new(RecordIPSECKEY) }},
		{"HIP", TYPE_HIP, "2 200100107b1a74df365639cc39f1d578 " +
			"AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs1.example.com. rvs2.example.com.",
			func(s string) (RDATA, error) { return NewRecordHIPFromString(s) }, func() RDATA { return new(RecordHIP) }},
		{"NID", TYPE_NID, "10 14:4fff:ff20:ee64",
			func(s string) (RDATA, error) { return NewRecordNIDFromString(s) }, func() RDATA { return new(RecordNID) }},
		{"L64", TYPE_L64, "10 2001:db8:1140:1000",
			func(s string) (RDATA, error) { return NewRecordL64FromString(s) }, func() RDATA { return new(RecordL64) }},
		{"L32", TYPE_L32, "10 10.1.2.0",
			func(s string) (RDATA, error) { return NewRecordL32FromString(s) }, func() RDATA { return new(RecordL32) }},
		{"EUI48", TYPE_EUI48, "00-00-5e-00-53-2a",
			func(s string) (RDATA, error) { return NewRecordEUI48FromString(s) }, func() RDATA { return new(RecordEUI48) }},
		{"EUI64", TYPE_EUI64, "00-00-5e-ef-10-00-00-2a",
			func(s string) (RDATA, error) { return NewRecordEUI64FromString(s) }, func() RDATA { return new(RecordEUI64) }},
		{"APL", TYPE_APL, "1:192.168.32.0/21 !1:192.168.38.0/28",
			func(s string) (RDATA, error) { return NewRecordAPLFromString(s) }, func() RDATA { return new(RecordAPL) }},
		{"APL-ipv6", TYPE_APL, "2:2001:db8::/32",
			func(s string) (RDATA, error) { return NewRecordAPLFromString(s) }, func() RDATA { return new(RecordAPL) }},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := c.parse(c.in)
			if err != nil {
				t.Fatalf("%s parse: %v", c.name, err)
			}
			if r.Type() != c.typ {
				t.Fatalf("Type() = %v, want %v", r.Type(), c.typ)
			}
			// String must be stable: parsing its own output gives the same RDATA.
			again, err := c.parse(r.String())
			if err != nil {
				t.Fatalf("%s reparse of %q: %v", c.name, r.String(), err)
			}
			if string(again.CanonicalWireFormat()) != string(r.CanonicalWireFormat()) {
				t.Errorf("%s String() not stable:\n in   %q\n out  %q", c.name, c.in, r.String())
			}
			assertRecordWireRoundTrip(t, c.typ, r)
			assertRecordJSONRoundTrip(t, r, c.dst())
		})
	}
}
