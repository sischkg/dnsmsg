package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordKX is the RDATA of a KX (Key Exchanger) record (RFC 2230): a
// preference and a key-exchanger host name.  The exchanger name is written
// uncompressed (RFC 2230 Section 3.1).
type RecordKX struct {
	Preference uint16
	Exchanger  DomainName
}

func NewRecordKX(preference uint16, exchanger DomainName) RecordKX {
	return RecordKX{Preference: preference, Exchanger: exchanger}
}

func (r RecordKX) Type() ResourceType {
	return TYPE_KX
}

func (r RecordKX) String() string {
	return fmt.Sprintf("%d %s", r.Preference, r.Exchanger.String())
}

func (r RecordKX) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordKX) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	size := w.AppendUInt16(r.Preference)
	size += w.AppendDomainName(r.Exchanger, nil)
	return size
}

func (r RecordKX) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	size := w.AppendUInt16(r.Preference)
	size += w.AppendCanonicalDomainName(r.Exchanger)
	return size
}

func (r RecordKX) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Preference": r.Preference,
		"Exchanger":  r.Exchanger,
	})
}

func (r *RecordKX) UnmarshalJSON(data []byte) error {
	var fields struct {
		Preference uint16     `json:"Preference"`
		Exchanger  DomainName `json:"Exchanger"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse KX record: %w", err)
	}
	r.Preference = fields.Preference
	r.Exchanger = fields.Exchanger
	return nil
}

// NewRecordKXFromString parses "preference exchanger".
func NewRecordKXFromString(s string) (RecordKX, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordKX{}, fmt.Errorf(`invalid KX record format "%s"`, s)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordKX{}, fmt.Errorf(`invalid KX preference "%s"`, fields[0])
	}
	exchanger, err := NewDomainNameFromString(fields[1])
	if err != nil {
		return RecordKX{}, fmt.Errorf(`invalid KX exchanger "%s"`, fields[1])
	}
	return NewRecordKX(uint16(pref), exchanger), nil
}

// ParseRecordKX parses a KX record from wire format.
func ParseRecordKX(w WireFormat, begin uint32) (r RecordKX, end uint32, err error) {
	if r.Preference, err = w.GetUInt16(begin); err != nil {
		err = fmt.Errorf("cannot parse KX preference: %w", err)
		return
	}
	exchanger, p, err := NewDomainNameFromCompressedWireFormat(&w, begin+2)
	if err != nil {
		err = fmt.Errorf("cannot parse KX exchanger: %w", err)
		return RecordKX{}, begin, err
	}
	r.Exchanger = exchanger
	end = p
	return
}
