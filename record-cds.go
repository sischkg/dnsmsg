package dnsmsg

// RecordCDS is the RDATA of a CDS resource record (RFC 7344): the DS record the
// child wants published in the parent.  Its RDATA is identical to DS, so it
// embeds RecordDS and only overrides the record type.
type RecordCDS struct {
	RecordDS
}

func NewRecordCDS(keyTag uint16, algorithm, digestType uint8, digest []byte) RecordCDS {
	return RecordCDS{NewRecordDS(keyTag, algorithm, digestType, digest)}
}

func (r RecordCDS) Type() ResourceType {
	return TYPE_CDS
}

// NewRecordCDSFromString parses a CDS record, whose presentation format is the
// same as DS: "<key-tag> <algorithm> <digest-type> <hex-digest>".
func NewRecordCDSFromString(s string) (RecordCDS, error) {
	ds, err := NewRecordDSFromString(s)
	if err != nil {
		return RecordCDS{}, err
	}
	return RecordCDS{ds}, nil
}

// ParseRecordCDS parses a CDS record from the RDATA in [begin, end).
func ParseRecordCDS(w WireFormat, begin uint32, end uint32) (RecordCDS, uint32, error) {
	ds, pos, err := ParseRecordDS(w, begin, end)
	if err != nil {
		return RecordCDS{}, pos, err
	}
	return RecordCDS{ds}, pos, nil
}
