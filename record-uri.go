package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// RecordURI is the RDATA of a URI resource record (RFC 7553): a priority, a
// weight and a target URI.  The target occupies the rest of the RDATA with no
// length prefix and is written in presentation format as a quoted
// character-string.
type RecordURI struct {
	Priority uint16
	Weight   uint16
	Target   []byte
}

func NewRecordURI(priority, weight uint16, target []byte) RecordURI {
	return RecordURI{Priority: priority, Weight: weight, Target: target}
}

func (r RecordURI) Type() ResourceType {
	return TYPE_URI
}

func (r RecordURI) String() string {
	return fmt.Sprintf("%d %d %s", r.Priority, r.Weight, quoteCharacterString(r.Target))
}

func (r RecordURI) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordURI) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordURI) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt16(r.Priority)
	size += w.AppendUInt16(r.Weight)
	size += w.AppendBytes(r.Target)
	return size
}

func (r RecordURI) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Priority": r.Priority,
		"Weight":   r.Weight,
		"Target":   characterStringJSON(r.Target),
	})
}

func (r *RecordURI) UnmarshalJSON(data []byte) error {
	var fields struct {
		Priority uint16 `json:"Priority"`
		Weight   uint16 `json:"Weight"`
		Target   string `json:"Target"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse URI record: %w", err)
	}
	target, err := parseJSONCharacterString(fields.Target)
	if err != nil {
		return fmt.Errorf("invalid URI target: %w", err)
	}
	r.Priority = fields.Priority
	r.Weight = fields.Weight
	r.Target = target
	return nil
}

// NewRecordURIFromString parses `priority weight "target"`.  The target is a
// character-string (RFC 7553 Section 4.5), quoted or not.
func NewRecordURIFromString(s string) (RecordURI, error) {
	fields, err := splitCharacterStringFields(s)
	if err != nil {
		return RecordURI{}, fmt.Errorf("invalid URI record: %w", err)
	}
	if len(fields) != 3 {
		return RecordURI{}, fmt.Errorf(`invalid URI record format "%s"`, s)
	}
	priority, err := strconv.ParseUint(string(fields[0].data), 10, 16)
	if err != nil {
		return RecordURI{}, fmt.Errorf(`invalid URI priority "%s"`, fields[0].data)
	}
	weight, err := strconv.ParseUint(string(fields[1].data), 10, 16)
	if err != nil {
		return RecordURI{}, fmt.Errorf(`invalid URI weight "%s"`, fields[1].data)
	}
	return NewRecordURI(uint16(priority), uint16(weight), fields[2].data), nil
}

// ParseRecordURI parses a URI record from the RDATA in [begin, end).
func ParseRecordURI(w WireFormat, begin uint32, end uint32) (r RecordURI, pos uint32, err error) {
	if end > w.Size() || end < begin+4 {
		err = fmt.Errorf("invalid URI record RDATA size")
		return
	}
	r.Priority, _ = w.GetUInt16(begin)
	r.Weight, _ = w.GetUInt16(begin + 2)
	target := make([]byte, end-(begin+4))
	copy(target, w[begin+4:end])
	r.Target = target
	pos = end
	return
}
