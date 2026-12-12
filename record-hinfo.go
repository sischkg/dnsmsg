package dnsmsg

import (
	"encoding/json"
	"fmt"
)

// RecordHINFO is the RDATA of a HINFO resource record (RFC 1035 Section
// 3.3.2): the host's CPU and operating system, each a character-string.
type RecordHINFO struct {
	CPU []byte
	OS  []byte
}

func NewRecordHINFO(cpu, os []byte) RecordHINFO {
	return RecordHINFO{CPU: cpu, OS: os}
}

func (r RecordHINFO) Type() ResourceType {
	return TYPE_HINFO
}

func (r RecordHINFO) String() string {
	return quoteCharacterString(r.CPU) + " " + quoteCharacterString(r.OS)
}

func (r RecordHINFO) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordHINFO) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordHINFO) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return appendCharacterString(w, r.CPU) + appendCharacterString(w, r.OS)
}

func (r RecordHINFO) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"CPU": characterStringJSON(r.CPU),
		"OS":  characterStringJSON(r.OS),
	})
}

func (r *RecordHINFO) UnmarshalJSON(data []byte) error {
	var fields struct {
		CPU string `json:"CPU"`
		OS  string `json:"OS"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse HINFO record: %w", err)
	}
	cpu, err := parseJSONCharacterString(fields.CPU)
	if err != nil {
		return fmt.Errorf("invalid HINFO CPU: %w", err)
	}
	os, err := parseJSONCharacterString(fields.OS)
	if err != nil {
		return fmt.Errorf("invalid HINFO OS: %w", err)
	}
	r.CPU = cpu
	r.OS = os
	return nil
}

// NewRecordHINFOFromString parses `"CPU" "OS"`: two character-strings, quoted
// or not.
func NewRecordHINFOFromString(s string) (RecordHINFO, error) {
	fields, err := splitCharacterStringFields(s)
	if err != nil {
		return RecordHINFO{}, fmt.Errorf("invalid HINFO record: %w", err)
	}
	if len(fields) != 2 {
		return RecordHINFO{}, fmt.Errorf(`invalid HINFO record format "%s"`, s)
	}
	if len(fields[0].data) > 255 || len(fields[1].data) > 255 {
		return RecordHINFO{}, fmt.Errorf("HINFO character-string exceeds 255 octets")
	}
	return NewRecordHINFO(fields[0].data, fields[1].data), nil
}

// ParseRecordHINFO parses a HINFO record from the RDATA in [begin, end).
func ParseRecordHINFO(w WireFormat, begin uint32, end uint32) (r RecordHINFO, pos uint32, err error) {
	if end > w.Size() {
		err = fmt.Errorf("invalid HINFO record RDATA size")
		return
	}
	p := begin
	r.CPU, p, err = parseCharacterString(w, p, end)
	if err != nil {
		err = fmt.Errorf("cannot parse HINFO CPU: %w", err)
		return
	}
	r.OS, p, err = parseCharacterString(w, p, end)
	if err != nil {
		err = fmt.Errorf("cannot parse HINFO OS: %w", err)
		return
	}
	pos = p
	return
}
