package dnsmsg

import (
	"bytes"
	"encoding/json"
	"testing"
)

// assertRecordWireRoundTrip builds a one-answer message carrying rdata, writes
// it to wire format, parses it back and checks the parsed RDATA has the same
// canonical wire format and type.  It exercises the type's dispatch in
// ParseResourceRecord as well as its Append/Parse functions.
func assertRecordWireRoundTrip(t *testing.T, typ ResourceType, rdata RDATA) {
	t.Helper()
	rr := ResourceRecord{
		Name:  testDomainName(t, "example.com"),
		Class: CLASS_IN,
		Type:  typ,
		TTL:   3600,
		RData: rdata,
	}
	var msg Message
	msg.AnswerSection = append(msg.AnswerSection, rr)
	msg.ANCOUNT = 1

	wire := new(WireFormat)
	wire.WriteWireFormat(msg)

	got, err := ParseWireFormat(*wire)
	if err != nil {
		t.Fatalf("ParseWireFormat: %v", err)
	}
	if len(got.AnswerSection) != 1 {
		t.Fatalf("answer count = %d, want 1", len(got.AnswerSection))
	}
	ans := got.AnswerSection[0]
	if ans.Type != typ {
		t.Fatalf("parsed type = %v, want %v", ans.Type, typ)
	}
	if !bytes.Equal(ans.RData.CanonicalWireFormat(), rdata.CanonicalWireFormat()) {
		t.Errorf("wire round trip mismatch:\n got  %x\n want %x",
			ans.RData.CanonicalWireFormat(), rdata.CanonicalWireFormat())
	}
}

// assertRecordJSONRoundTrip marshals rdata to JSON, unmarshals into dst and
// checks the result has the same canonical wire format.  dst must be a pointer
// to the concrete RDATA type.
func assertRecordJSONRoundTrip(t *testing.T, rdata RDATA, dst RDATA) {
	t.Helper()
	b, err := json.Marshal(rdata)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !bytes.Equal(dst.CanonicalWireFormat(), rdata.CanonicalWireFormat()) {
		t.Errorf("JSON round trip mismatch:\n got  %x\n want %x\n json %s",
			dst.CanonicalWireFormat(), rdata.CanonicalWireFormat(), b)
	}
}
