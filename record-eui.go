package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordEUI48 is the RDATA of an EUI48 record (RFC 7043): a 48-bit IEEE
// EUI-48 address (6 octets), written as six lower-case hex octets joined by
// hyphens (xx-xx-xx-xx-xx-xx).
type RecordEUI48 struct {
	Address [6]byte
}

func NewRecordEUI48(address [6]byte) RecordEUI48 {
	return RecordEUI48{Address: address}
}

func (r RecordEUI48) Type() ResourceType { return TYPE_EUI48 }

func (r RecordEUI48) String() string { return euiString(r.Address[:]) }

func (r RecordEUI48) CanonicalWireFormat() []byte { return append([]byte{}, r.Address[:]...) }

func (r RecordEUI48) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return w.AppendBytes(r.Address[:])
}

func (r RecordEUI48) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendBytes(r.Address[:])
}

func (r RecordEUI48) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Address": euiString(r.Address[:])})
}

func (r *RecordEUI48) UnmarshalJSON(data []byte) error {
	var fields struct {
		Address string `json:"Address"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse EUI48 record: %w", err)
	}
	b, err := euiParse(fields.Address, 6)
	if err != nil {
		return fmt.Errorf("invalid EUI48 address: %w", err)
	}
	copy(r.Address[:], b)
	return nil
}

// NewRecordEUI48FromString parses "xx-xx-xx-xx-xx-xx".
func NewRecordEUI48FromString(s string) (RecordEUI48, error) {
	b, err := euiParse(strings.TrimSpace(s), 6)
	if err != nil {
		return RecordEUI48{}, fmt.Errorf("invalid EUI48 record: %w", err)
	}
	var r RecordEUI48
	copy(r.Address[:], b)
	return r, nil
}

// ParseRecordEUI48 parses an EUI48 record from the RDATA in [begin, end).
func ParseRecordEUI48(w WireFormat, begin uint32, end uint32) (r RecordEUI48, pos uint32, err error) {
	if end > w.Size() || end-begin != 6 {
		err = fmt.Errorf("invalid EUI48 record RDATA size")
		return
	}
	copy(r.Address[:], w[begin:end])
	pos = end
	return
}

// RecordEUI64 is the RDATA of an EUI64 record (RFC 7043): a 64-bit IEEE
// EUI-64 address (8 octets), written as eight lower-case hex octets joined by
// hyphens (xx-xx-xx-xx-xx-xx-xx-xx).
type RecordEUI64 struct {
	Address [8]byte
}

func NewRecordEUI64(address [8]byte) RecordEUI64 {
	return RecordEUI64{Address: address}
}

func (r RecordEUI64) Type() ResourceType { return TYPE_EUI64 }

func (r RecordEUI64) String() string { return euiString(r.Address[:]) }

func (r RecordEUI64) CanonicalWireFormat() []byte { return append([]byte{}, r.Address[:]...) }

func (r RecordEUI64) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return w.AppendBytes(r.Address[:])
}

func (r RecordEUI64) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendBytes(r.Address[:])
}

func (r RecordEUI64) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Address": euiString(r.Address[:])})
}

func (r *RecordEUI64) UnmarshalJSON(data []byte) error {
	var fields struct {
		Address string `json:"Address"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse EUI64 record: %w", err)
	}
	b, err := euiParse(fields.Address, 8)
	if err != nil {
		return fmt.Errorf("invalid EUI64 address: %w", err)
	}
	copy(r.Address[:], b)
	return nil
}

// NewRecordEUI64FromString parses "xx-xx-xx-xx-xx-xx-xx-xx".
func NewRecordEUI64FromString(s string) (RecordEUI64, error) {
	b, err := euiParse(strings.TrimSpace(s), 8)
	if err != nil {
		return RecordEUI64{}, fmt.Errorf("invalid EUI64 record: %w", err)
	}
	var r RecordEUI64
	copy(r.Address[:], b)
	return r, nil
}

// ParseRecordEUI64 parses an EUI64 record from the RDATA in [begin, end).
func ParseRecordEUI64(w WireFormat, begin uint32, end uint32) (r RecordEUI64, pos uint32, err error) {
	if end > w.Size() || end-begin != 8 {
		err = fmt.Errorf("invalid EUI64 record RDATA size")
		return
	}
	copy(r.Address[:], w[begin:end])
	pos = end
	return
}

// euiString renders octets as lower-case two-digit hex joined by hyphens.
func euiString(b []byte) string {
	const hexdigits = "0123456789abcdef"
	buf := make([]byte, 0, len(b)*3)
	for i, c := range b {
		if i > 0 {
			buf = append(buf, '-')
		}
		buf = append(buf, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(buf)
}

// euiParse parses exactly n hyphen-separated two-digit hex octets (RFC 7043):
// each group must be two hex digits, matching BIND's strict EUI syntax.
func euiParse(s string, n int) ([]byte, error) {
	parts := strings.Split(s, "-")
	if len(parts) != n {
		return nil, fmt.Errorf("expected %d hyphen-separated octets, got %d", n, len(parts))
	}
	out := make([]byte, n)
	for i, p := range parts {
		if len(p) != 2 {
			return nil, fmt.Errorf("octet %q is not two hex digits", p)
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("octet %q is not hex: %w", p, err)
		}
		out[i] = byte(v)
	}
	return out, nil
}
