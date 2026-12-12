package dnsmsg

// RecordSMIMEA is the RDATA of an SMIMEA resource record (RFC 8162): an
// S/MIME certificate association.  Its RDATA is identical to TLSA, so it embeds
// RecordTLSA and only overrides the record type.
type RecordSMIMEA struct {
	RecordTLSA
}

func NewRecordSMIMEA(certUsage, selector, matchingType uint8, data []byte) (RecordSMIMEA, error) {
	tlsa, err := NewRecordTLSA(certUsage, selector, matchingType, data)
	if err != nil {
		return RecordSMIMEA{}, err
	}
	return RecordSMIMEA{tlsa}, nil
}

func (r RecordSMIMEA) Type() ResourceType {
	return TYPE_SMIMEA
}

// NewRecordSMIMEAFromString parses an SMIMEA record, whose presentation format
// is the same as TLSA: "<usage> <selector> <matching-type> <hex-data>".
func NewRecordSMIMEAFromString(s string) (RecordSMIMEA, error) {
	tlsa, err := NewRecordTLSAFromString(s)
	if err != nil {
		return RecordSMIMEA{}, err
	}
	return RecordSMIMEA{tlsa}, nil
}

// ParseRecordSMIMEA parses an SMIMEA record from the RDATA in [begin, end).
func ParseRecordSMIMEA(w WireFormat, begin uint32, end uint32) (RecordSMIMEA, uint32, error) {
	tlsa, pos, err := ParseRecordTLSA(w, begin, end)
	if err != nil {
		return RecordSMIMEA{}, pos, err
	}
	return RecordSMIMEA{tlsa}, pos, nil
}
