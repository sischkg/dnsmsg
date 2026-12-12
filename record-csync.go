package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordCSYNC is the RDATA of a CSYNC resource record (RFC 7477): a SOA serial
// the child wants the parent to act on, a flags field, and a type bitmap of
// the record types to synchronise, encoded as in NSEC (RFC 4034 Section 4.1.2).
type RecordCSYNC struct {
	Serial uint32
	Flags  uint16
	Types  []ResourceType
}

func NewRecordCSYNC(serial uint32, flags uint16, types []ResourceType) RecordCSYNC {
	return RecordCSYNC{Serial: serial, Flags: flags, Types: types}
}

func (r RecordCSYNC) Type() ResourceType {
	return TYPE_CSYNC
}

func (r RecordCSYNC) String() string {
	typeNames := make([]string, 0, len(r.Types))
	for _, typ := range r.Types {
		typeNames = append(typeNames, typ.String())
	}
	s := fmt.Sprintf("%d %d", r.Serial, r.Flags)
	if len(typeNames) > 0 {
		s += " " + strings.Join(typeNames, " ")
	}
	return s
}

func (r RecordCSYNC) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordCSYNC) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordCSYNC) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt32(r.Serial)
	size += w.AppendUInt16(r.Flags)
	size += appendTypeBitMaps(w, r.Types)
	return size
}

func (r RecordCSYNC) MarshalJSON() ([]byte, error) {
	typeNames := make([]string, 0, len(r.Types))
	for _, typ := range r.Types {
		typeNames = append(typeNames, typ.String())
	}
	return json.Marshal(map[string]any{
		"Serial": r.Serial,
		"Flags":  r.Flags,
		"Types":  typeNames,
	})
}

func (r *RecordCSYNC) UnmarshalJSON(data []byte) error {
	var fields struct {
		Serial uint32          `json:"Serial"`
		Flags  uint16          `json:"Flags"`
		Types  json.RawMessage `json:"Types"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse CSYNC record: %w", err)
	}
	var types []ResourceType
	if len(fields.Types) != 0 {
		var items []json.RawMessage
		if err := json.Unmarshal(fields.Types, &items); err != nil {
			return fmt.Errorf("invalid CSYNC types: %w", err)
		}
		for _, item := range items {
			typ, err := decodeNSECTypeItem(item)
			if err != nil {
				return fmt.Errorf("invalid CSYNC type: %w", err)
			}
			types = append(types, typ)
		}
	}
	r.Serial = fields.Serial
	r.Flags = fields.Flags
	r.Types = types
	return nil
}

// NewRecordCSYNCFromString parses `serial flags [TYPE ...]` (RFC 7477 Section
// 2.2): the serial and flags as decimal numbers followed by zero or more type
// mnemonics or TYPEnnn codes.
func NewRecordCSYNCFromString(s string) (RecordCSYNC, error) {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return RecordCSYNC{}, fmt.Errorf(`invalid CSYNC record format "%s"`, s)
	}
	serial, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return RecordCSYNC{}, fmt.Errorf(`invalid CSYNC serial "%s"`, fields[0])
	}
	flags, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return RecordCSYNC{}, fmt.Errorf(`invalid CSYNC flags "%s"`, fields[1])
	}
	types := make([]ResourceType, 0, len(fields)-2)
	for _, f := range fields[2:] {
		typ, err := parseTypeString(f)
		if err != nil {
			return RecordCSYNC{}, fmt.Errorf(`invalid CSYNC type "%s": %w`, f, err)
		}
		types = append(types, typ)
	}
	return NewRecordCSYNC(uint32(serial), uint16(flags), types), nil
}

// ParseRecordCSYNC parses a CSYNC record from the RDATA in [begin, end).
func ParseRecordCSYNC(w WireFormat, begin uint32, end uint32) (r RecordCSYNC, pos uint32, err error) {
	if end > w.Size() || end < begin+6 {
		err = fmt.Errorf("invalid CSYNC record RDATA size")
		return
	}
	r.Serial, _ = w.GetUInt32(begin)
	r.Flags, _ = w.GetUInt16(begin + 4)
	types, p, err := parseTypeBitMaps(w, begin+6, end)
	if err != nil {
		err = fmt.Errorf("cannot parse CSYNC type bitmap: %w", err)
		return RecordCSYNC{}, begin, err
	}
	r.Types = types
	pos = p
	return
}
