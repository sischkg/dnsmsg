package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// RecordNAPTR is the RDATA of a NAPTR resource record (RFC 3403): an order and
// preference, three character-strings (flags, services and a regexp) and a
// replacement domain name.  The replacement is written uncompressed on the
// wire (RFC 3597 treats NAPTR as not compressible).
type RecordNAPTR struct {
	Order       uint16
	Preference  uint16
	Flags       []byte
	Services    []byte
	Regexp      []byte
	Replacement DomainName
}

func NewRecordNAPTR(order, preference uint16, flags, services, regexp []byte, replacement DomainName) RecordNAPTR {
	return RecordNAPTR{
		Order:       order,
		Preference:  preference,
		Flags:       flags,
		Services:    services,
		Regexp:      regexp,
		Replacement: replacement,
	}
}

func (r RecordNAPTR) Type() ResourceType {
	return TYPE_NAPTR
}

func (r RecordNAPTR) String() string {
	return fmt.Sprintf("%d %d %s %s %s %s",
		r.Order, r.Preference,
		quoteCharacterString(r.Flags),
		quoteCharacterString(r.Services),
		quoteCharacterString(r.Regexp),
		r.Replacement.String())
}

func (r RecordNAPTR) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordNAPTR) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32
	size += w.AppendUInt16(r.Order)
	size += w.AppendUInt16(r.Preference)
	size += appendCharacterString(w, r.Flags)
	size += appendCharacterString(w, r.Services)
	size += appendCharacterString(w, r.Regexp)
	size += w.AppendDomainName(r.Replacement, nil)
	return size
}

func (r RecordNAPTR) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt16(r.Order)
	size += w.AppendUInt16(r.Preference)
	size += appendCharacterString(w, r.Flags)
	size += appendCharacterString(w, r.Services)
	size += appendCharacterString(w, r.Regexp)
	size += w.AppendCanonicalDomainName(r.Replacement)
	return size
}

func (r RecordNAPTR) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Order":       r.Order,
		"Preference":  r.Preference,
		"Flags":       characterStringJSON(r.Flags),
		"Services":    characterStringJSON(r.Services),
		"Regexp":      characterStringJSON(r.Regexp),
		"Replacement": r.Replacement,
	})
}

func (r *RecordNAPTR) UnmarshalJSON(data []byte) error {
	var fields struct {
		Order       uint16     `json:"Order"`
		Preference  uint16     `json:"Preference"`
		Flags       string     `json:"Flags"`
		Services    string     `json:"Services"`
		Regexp      string     `json:"Regexp"`
		Replacement DomainName `json:"Replacement"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse NAPTR record: %w", err)
	}
	flags, err := parseJSONCharacterString(fields.Flags)
	if err != nil {
		return fmt.Errorf("invalid NAPTR flags: %w", err)
	}
	services, err := parseJSONCharacterString(fields.Services)
	if err != nil {
		return fmt.Errorf("invalid NAPTR services: %w", err)
	}
	regexp, err := parseJSONCharacterString(fields.Regexp)
	if err != nil {
		return fmt.Errorf("invalid NAPTR regexp: %w", err)
	}
	r.Order = fields.Order
	r.Preference = fields.Preference
	r.Flags = flags
	r.Services = services
	r.Regexp = regexp
	r.Replacement = fields.Replacement
	return nil
}

// NewRecordNAPTRFromString parses
// `order preference "flags" "services" "regexp" replacement` (RFC 3403): two
// decimal numbers, three character-strings (quoted or not) and a domain name.
func NewRecordNAPTRFromString(s string) (RecordNAPTR, error) {
	fields, err := splitCharacterStringFields(s)
	if err != nil {
		return RecordNAPTR{}, fmt.Errorf("invalid NAPTR record: %w", err)
	}
	if len(fields) != 6 {
		return RecordNAPTR{}, fmt.Errorf(`invalid NAPTR record format "%s"`, s)
	}
	order, err := strconv.ParseUint(string(fields[0].data), 10, 16)
	if err != nil {
		return RecordNAPTR{}, fmt.Errorf(`invalid NAPTR order "%s"`, fields[0].data)
	}
	preference, err := strconv.ParseUint(string(fields[1].data), 10, 16)
	if err != nil {
		return RecordNAPTR{}, fmt.Errorf(`invalid NAPTR preference "%s"`, fields[1].data)
	}
	for i, f := range fields[2:5] {
		if len(f.data) > 255 {
			return RecordNAPTR{}, fmt.Errorf("NAPTR character-string %d exceeds 255 octets", i)
		}
	}
	replacement, err := NewDomainNameFromString(string(fields[5].data))
	if err != nil {
		return RecordNAPTR{}, fmt.Errorf(`invalid NAPTR replacement "%s"`, fields[5].data)
	}
	return NewRecordNAPTR(uint16(order), uint16(preference), fields[2].data, fields[3].data, fields[4].data, replacement), nil
}

// ParseRecordNAPTR parses a NAPTR record from the RDATA in [begin, end).
func ParseRecordNAPTR(w WireFormat, begin uint32, end uint32) (r RecordNAPTR, pos uint32, err error) {
	if end > w.Size() || end < begin+4 {
		err = fmt.Errorf("invalid NAPTR record RDATA size")
		return
	}
	r.Order, _ = w.GetUInt16(begin)
	r.Preference, _ = w.GetUInt16(begin + 2)
	p := begin + 4
	if r.Flags, p, err = parseCharacterString(w, p, end); err != nil {
		err = fmt.Errorf("cannot parse NAPTR flags: %w", err)
		return RecordNAPTR{}, begin, err
	}
	if r.Services, p, err = parseCharacterString(w, p, end); err != nil {
		err = fmt.Errorf("cannot parse NAPTR services: %w", err)
		return RecordNAPTR{}, begin, err
	}
	if r.Regexp, p, err = parseCharacterString(w, p, end); err != nil {
		err = fmt.Errorf("cannot parse NAPTR regexp: %w", err)
		return RecordNAPTR{}, begin, err
	}
	replacement, p, err := NewDomainNameFromCompressedWireFormat(&w, p)
	if err != nil {
		err = fmt.Errorf("cannot parse NAPTR replacement: %w", err)
		return RecordNAPTR{}, begin, err
	}
	r.Replacement = replacement
	pos = p
	return
}
