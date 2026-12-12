package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// RecordCAA is the RDATA of a CAA resource record (RFC 8659): a flags octet, a
// tag (a non-empty sequence of ASCII letters and digits) and a value whose
// meaning depends on the tag.  The tag is stored with a one-octet length
// prefix on the wire; the value occupies the rest of the RDATA.
type RecordCAA struct {
	Flags uint8
	Tag   []byte
	Value []byte
}

func NewRecordCAA(flags uint8, tag, value []byte) RecordCAA {
	return RecordCAA{Flags: flags, Tag: tag, Value: value}
}

func (r RecordCAA) Type() ResourceType {
	return TYPE_CAA
}

func (r RecordCAA) String() string {
	return fmt.Sprintf("%d %s %s", r.Flags, string(r.Tag), quoteCharacterString(r.Value))
}

func (r RecordCAA) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordCAA) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordCAA) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt8(r.Flags)
	size += appendCharacterString(w, r.Tag)
	size += w.AppendBytes(r.Value)
	return size
}

func (r RecordCAA) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Flags": r.Flags,
		"Tag":   string(r.Tag),
		"Value": characterStringJSON(r.Value),
	})
}

func (r *RecordCAA) UnmarshalJSON(data []byte) error {
	var fields struct {
		Flags uint8  `json:"Flags"`
		Tag   string `json:"Tag"`
		Value string `json:"Value"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse CAA record: %w", err)
	}
	value, err := parseJSONCharacterString(fields.Value)
	if err != nil {
		return fmt.Errorf("invalid CAA value: %w", err)
	}
	if len(fields.Tag) > 255 {
		return fmt.Errorf("CAA tag exceeds 255 octets")
	}
	r.Flags = fields.Flags
	r.Tag = []byte(fields.Tag)
	r.Value = value
	return nil
}

// NewRecordCAAFromString parses `flags tag "value"` (RFC 8659 Section 4): the
// flags as a decimal octet, the tag as an unquoted token, and the value as a
// character-string, quoted or not.
func NewRecordCAAFromString(s string) (RecordCAA, error) {
	fields, err := splitCharacterStringFields(s)
	if err != nil {
		return RecordCAA{}, fmt.Errorf("invalid CAA record: %w", err)
	}
	if len(fields) != 3 {
		return RecordCAA{}, fmt.Errorf(`invalid CAA record format "%s"`, s)
	}
	flags, err := strconv.ParseUint(string(fields[0].data), 10, 8)
	if err != nil {
		return RecordCAA{}, fmt.Errorf(`invalid CAA flags "%s"`, fields[0].data)
	}
	if len(fields[1].data) == 0 || len(fields[1].data) > 255 {
		return RecordCAA{}, fmt.Errorf("CAA tag must be 1 to 255 octets")
	}
	return NewRecordCAA(uint8(flags), fields[1].data, fields[2].data), nil
}

// ParseRecordCAA parses a CAA record from the RDATA in [begin, end).
func ParseRecordCAA(w WireFormat, begin uint32, end uint32) (r RecordCAA, pos uint32, err error) {
	if end > w.Size() || end < begin+1 {
		err = fmt.Errorf("invalid CAA record RDATA size")
		return
	}
	r.Flags, _ = w.GetUInt8(begin)
	tag, p, err := parseCharacterString(w, begin+1, end)
	if err != nil {
		err = fmt.Errorf("cannot parse CAA tag: %w", err)
		return RecordCAA{}, begin, err
	}
	r.Tag = tag
	value := make([]byte, end-p)
	copy(value, w[p:end])
	r.Value = value
	pos = end
	return
}
