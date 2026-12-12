package dnsmsg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseZoneBasic(t *testing.T) {
	const zone = `$ORIGIN example.com.
$TTL 3600
@       IN  SOA ns1.example.com. admin.example.com. (
                2024010101 ; serial
                7200       ; refresh
                3600       ; retry
                1209600    ; expire
                3600 )     ; minimum
        IN  NS  ns1.example.com.
        IN  NS  ns2.example.com.
ns1     IN  A   192.0.2.1
ns2     IN  A   192.0.2.2
www         A   192.0.2.10   ; owner www, class defaults to IN
www     300 IN  A   192.0.2.11 ; explicit TTL, A appended to www
mail    IN  3600 MX 10 mail.example.com.
txt     IN  TXT "hello world" "second"
v6      IN  AAAA 2001:db8::1
`
	origin := testDomainName(t, "example.com.")
	z, err := ParseZone(strings.NewReader(zone), origin, 0)
	if err != nil {
		t.Fatalf("ParseZone() error = %v", err)
	}

	if !z.Origin.Equal(origin) {
		t.Errorf("Zone.Origin = %s, want example.com.", z.Origin)
	}
	if z.DefaultTTL != 3600 {
		t.Errorf("Zone.DefaultTTL = %d, want 3600", z.DefaultTTL)
	}

	// SOA present at apex.
	if rs, ok := z.FindRRSet(origin, TYPE_SOA); !ok {
		t.Error("SOA not found at apex")
	} else if len(rs.RData) != 1 {
		t.Errorf("SOA RData count = %d, want 1", len(rs.RData))
	} else if soa, ok := rs.RData[0].(RecordSOA); !ok {
		t.Errorf("SOA RData type = %T", rs.RData[0])
	} else if soa.serial != 2024010101 {
		t.Errorf("SOA serial = %d, want 2024010101", soa.serial)
	}

	// Two NS at apex (multi-record RRSet).
	if rs, ok := z.FindRRSet(origin, TYPE_NS); !ok {
		t.Error("NS not found at apex")
	} else if len(rs.RData) != 2 {
		t.Errorf("NS RData count = %d, want 2", len(rs.RData))
	}

	// www has two A records (owner inherited then explicit), different TTLs:
	// the RRSet keeps the first record's TTL (3600 from $TTL).
	www := testDomainName(t, "www.example.com.")
	if rs, ok := z.FindRRSet(www, TYPE_A); !ok {
		t.Error("A not found at www")
	} else {
		if len(rs.RData) != 2 {
			t.Errorf("www A RData count = %d, want 2", len(rs.RData))
		}
		if rs.TTL != 3600 {
			t.Errorf("www A TTL = %d, want 3600 (first record's TTL)", rs.TTL)
		}
	}

	// ns1 relative owner completed against origin.
	ns1 := testDomainName(t, "ns1.example.com.")
	if rs, ok := z.FindRRSet(ns1, TYPE_A); !ok {
		t.Error("A not found at ns1.example.com.")
	} else if a, ok := rs.RData[0].(RecordA); !ok || a.String() != "192.0.2.1" {
		t.Errorf("ns1 A = %v, want 192.0.2.1", rs.RData[0])
	}

	// MX with class/TTL order "class ttl".
	mail := testDomainName(t, "mail.example.com.")
	if rs, ok := z.FindRRSet(mail, TYPE_MX); !ok {
		t.Error("MX not found at mail.example.com.")
	} else if rs.TTL != 3600 {
		t.Errorf("mail MX TTL = %d, want 3600", rs.TTL)
	}

	// TXT with two quoted character-strings.
	txt := testDomainName(t, "txt.example.com.")
	if rs, ok := z.FindRRSet(txt, TYPE_TXT); !ok {
		t.Error("TXT not found")
	} else if r, ok := rs.RData[0].(RecordTXT); !ok || len(r.Strings) != 2 {
		t.Errorf("TXT strings = %v, want 2 strings", rs.RData[0])
	}
}

func TestParseZoneTTLUnits(t *testing.T) {
	const zone = `$ORIGIN example.com.
$TTL 1h
a   A   192.0.2.1
b   2d  IN A 192.0.2.2
c   1w  IN A 192.0.2.3
`
	z, err := ParseZone(strings.NewReader(zone), testDomainName(t, "example.com."), 0)
	if err != nil {
		t.Fatalf("ParseZone() error = %v", err)
	}
	if z.DefaultTTL != 3600 {
		t.Errorf("DefaultTTL = %d, want 3600 (1h)", z.DefaultTTL)
	}
	cases := map[string]uint32{"a.example.com.": 3600, "b.example.com.": 172800, "c.example.com.": 604800}
	for name, want := range cases {
		rs, ok := z.FindRRSet(testDomainName(t, name), TYPE_A)
		if !ok {
			t.Errorf("%s A not found", name)
			continue
		}
		if rs.TTL != want {
			t.Errorf("%s TTL = %d, want %d", name, rs.TTL, want)
		}
	}
}

func TestParseZoneRFC3597(t *testing.T) {
	// A TYPE999 record and an A record both written in the generic form.
	const zone = `$ORIGIN example.com.
$TTL 3600
generic  TYPE999  \# 4 0a000001
a        A        \# 4 0A000002
`
	z, err := ParseZone(strings.NewReader(zone), testDomainName(t, "example.com."), 0)
	if err != nil {
		t.Fatalf("ParseZone() error = %v", err)
	}

	rs, ok := z.FindRRSet(testDomainName(t, "generic.example.com."), ResourceType(999))
	if !ok {
		t.Fatal("TYPE999 not found")
	}
	raw, ok := rs.RData[0].(RecordRaw)
	if !ok {
		t.Fatalf("TYPE999 RData type = %T, want RecordRaw", rs.RData[0])
	}
	if got := raw.CanonicalWireFormat(); len(got) != 4 || got[0] != 0x0a || got[3] != 0x01 {
		t.Errorf("TYPE999 RDATA = %x, want 0a000001", got)
	}

	// A in generic form is also read as RecordRaw (RFC 3597 wins on \#).
	rsA, ok := z.FindRRSet(testDomainName(t, "a.example.com."), TYPE_A)
	if !ok {
		t.Fatal("A not found")
	}
	if _, ok := rsA.RData[0].(RecordRaw); !ok {
		t.Errorf("generic A RData type = %T, want RecordRaw", rsA.RData[0])
	}
}

func TestParseZoneRoundTrip(t *testing.T) {
	origin := testDomainName(t, "example.com.")

	z := NewZone(origin, 3600)
	z.AddRRSet(NewRRSet(origin, CLASS_IN, TYPE_NS, 86400,
		NewRecordNS(testDomainName(t, "ns1.example.com.")),
		NewRecordNS(testDomainName(t, "ns2.example.com."))))
	z.AddRRSet(NewRRSet(testDomainName(t, "www.example.com."), CLASS_IN, TYPE_A, 300,
		NewRecordA([4]byte{192, 0, 2, 10}),
		NewRecordA([4]byte{192, 0, 2, 11})))
	z.AddRRSet(NewRRSet(testDomainName(t, "v6.example.com."), CLASS_IN, TYPE_AAAA, 3600,
		NewRecordAAAA([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})))

	text := z.String()
	z2, err := ParseZone(strings.NewReader(text), origin, 0)
	if err != nil {
		t.Fatalf("ParseZone(z.String()) error = %v:\n%s", err, text)
	}
	text2 := z2.String()
	if text != text2 {
		t.Errorf("round trip changed the zone:\n--- first ---\n%s\n--- second ---\n%s", text, text2)
	}
	if !z.Equal(z2) {
		t.Errorf("round-tripped zone not Equal to the original")
	}
}

func TestReadZoneFile(t *testing.T) {
	if err := os.MkdirAll("tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("tmp", strings.ReplaceAll(t.Name(), "/", "-")+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	path := filepath.Join(dir, "example.com.zone")
	const zone = `$ORIGIN example.com.
$TTL 3600
@   IN NS ns1.example.com.
ns1 IN A  192.0.2.1
`
	if err := os.WriteFile(path, []byte(zone), 0o644); err != nil {
		t.Fatal(err)
	}

	z, err := ReadZoneFile(path, testDomainName(t, "example.com."), 0)
	if err != nil {
		t.Fatalf("ReadZoneFile() error = %v", err)
	}
	if _, ok := z.FindRRSet(testDomainName(t, "example.com."), TYPE_NS); !ok {
		t.Error("NS not found after ReadZoneFile")
	}
}

func TestParseZoneErrors(t *testing.T) {
	origin := testDomainName(t, "example.com.")
	tests := []struct {
		name string
		zone string
		want string
	}{
		{"include", "$ORIGIN example.com.\n$INCLUDE sub.zone\n", "$INCLUDE"},
		{"unknown directive", "$FOO bar\n", "unknown directive"},
		{"missing ttl", "@ IN NS ns1.example.com.\n", "no TTL"},
		{"owner omitted first", "  IN A 192.0.2.1\n", "omits the owner name"},
		{"unbalanced paren", "$TTL 3600\n@ IN SOA a. b. ( 1 2 3 4\n", "unbalanced"},
		{"unterminated quote", "$TTL 3600\ntxt IN TXT \"oops\n", "unterminated"},
		{"missing type", "$TTL 3600\nfoo IN\n", "missing record type"},
		{"bad type", "$TTL 3600\nfoo IN NOTATYPE blah\n", "unknown resource type"},
		{"bad rdata", "$TTL 3600\nfoo IN A not-an-ip\n", "line 2"},
		{"rfc3597 length mismatch", "$TTL 3600\nfoo IN A \\# 4 0a0000\n", "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseZone(strings.NewReader(tt.zone), origin, 0)
			if err == nil {
				t.Fatalf("ParseZone() error = nil, want an error mentioning %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseZone() error = %q, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestParseZoneDefaultTTLArgument(t *testing.T) {
	// No $TTL in the file, but the argument supplies a default.
	const zone = `$ORIGIN example.com.
@ IN NS ns1.example.com.
`
	z, err := ParseZone(strings.NewReader(zone), testDomainName(t, "example.com."), 7200)
	if err != nil {
		t.Fatalf("ParseZone() error = %v", err)
	}
	rs, ok := z.FindRRSet(testDomainName(t, "example.com."), TYPE_NS)
	if !ok {
		t.Fatal("NS not found")
	}
	if rs.TTL != 7200 {
		t.Errorf("NS TTL = %d, want 7200 (argument default)", rs.TTL)
	}
}
