package dnsmsg

// RecordCDNSKEY is the RDATA of a CDNSKEY resource record (RFC 7344): the
// DNSKEY the child wants published in the parent.  Its RDATA is identical to
// DNSKEY, so it embeds RecordDNSKEY and only overrides the record type.
type RecordCDNSKEY struct {
	RecordDNSKEY
}

func NewRecordCDNSKEY(flags uint16, protocol, algorithm uint8, publicKey []byte) RecordCDNSKEY {
	return RecordCDNSKEY{NewRecordDNSKEY(flags, protocol, algorithm, publicKey)}
}

func (r RecordCDNSKEY) Type() ResourceType {
	return TYPE_CDNSKEY
}

// NewRecordCDNSKEYFromString parses a CDNSKEY record, whose presentation format
// is the same as DNSKEY: "<flags> <protocol> <algorithm> <base64-public-key>".
func NewRecordCDNSKEYFromString(s string) (RecordCDNSKEY, error) {
	k, err := NewRecordDNSKEYFromString(s)
	if err != nil {
		return RecordCDNSKEY{}, err
	}
	return RecordCDNSKEY{k}, nil
}

// ParseRecordCDNSKEY parses a CDNSKEY record from the RDATA in [begin, end).
func ParseRecordCDNSKEY(w WireFormat, begin uint32, end uint32) (RecordCDNSKEY, uint32, error) {
	k, pos, err := ParseRecordDNSKEY(w, begin, end)
	if err != nil {
		return RecordCDNSKEY{}, pos, err
	}
	return RecordCDNSKEY{k}, pos, nil
}
