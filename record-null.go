package dnsmsg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordNULL is the RDATA of a NULL resource record (RFC 1035 Section 3.3.10):
// up to 65535 octets of opaque data with no interpretation.  NULL RRs have no
// standard presentation format, so String and NewRecordNULLFromString use the
// RFC 3597 Section 5 generic encoding "\# <length> <hex>".
type RecordNULL struct {
	Data []byte
}

// NewRecordNULL builds a NULL record from its raw RDATA octets.
func NewRecordNULL(data []byte) RecordNULL {
	return RecordNULL{Data: data}
}

func (r RecordNULL) Type() ResourceType {
	return TYPE_NULL
}

// String renders the RDATA in the RFC 3597 Section 5 generic form
// "\# <length> <hex>", the representation BIND's totext_null also emits, since
// NULL has no type-specific presentation format.
func (r RecordNULL) String() string {
	if len(r.Data) == 0 {
		return `\# 0`
	}
	return fmt.Sprintf(`\# %d %s`, len(r.Data), hex.EncodeToString(r.Data))
}

func (r RecordNULL) CanonicalWireFormat() []byte {
	return r.Data
}

func (r RecordNULL) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return w.AppendBytes(r.Data)
}

func (r RecordNULL) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendBytes(r.Data)
}

// MarshalJSON encodes the record as a JSON object whose raw RDATA is a base64
// string, matching RecordRaw's JSON shape.
func (r RecordNULL) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Data": encodeBase64(r.Data),
	})
}

// UnmarshalJSON decodes the record from the JSON object MarshalJSON produces.
func (r *RecordNULL) UnmarshalJSON(data []byte) error {
	var fields struct {
		Data string `json:"Data"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse NULL record: %w", err)
	}
	raw, err := decodeBase64(fields.Data)
	if err != nil {
		return fmt.Errorf("invalid NULL record data: %w", err)
	}
	r.Data = raw
	return nil
}

// NewRecordNULLFromString parses the RFC 3597 Section 5 generic RDATA form
// "\# <length> <hex>" that String produces.  NULL has no other presentation
// format (RFC 1035 Section 3.3.10), so any other input is an error, matching
// BIND's refusal to read a NULL RR from zone-file text (DNS_R_SYNTAX).
func NewRecordNULLFromString(s string) (RecordNULL, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 || fields[0] != `\#` {
		return RecordNULL{}, fmt.Errorf(`NULL RDATA must use the RFC 3597 generic form "\# <length> <hex>"`)
	}
	fields = fields[1:]
	if len(fields) == 0 {
		return RecordNULL{}, fmt.Errorf(`RFC 3597 \# needs a length`)
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n < 0 {
		return RecordNULL{}, fmt.Errorf("RFC 3597 length %q is not a non-negative integer", fields[0])
	}
	data, err := hex.DecodeString(strings.Join(fields[1:], ""))
	if err != nil {
		return RecordNULL{}, fmt.Errorf("RFC 3597 RDATA hex is invalid: %w", err)
	}
	if len(data) != n {
		return RecordNULL{}, fmt.Errorf("RFC 3597 RDATA length %d does not match the %d hex octets", n, len(data))
	}
	return RecordNULL{Data: data}, nil
}

// ParseRecordNULL reads the opaque RDATA of a NULL record from the message
// bytes in [begin, end).
func ParseRecordNULL(w WireFormat, begin uint32, end uint32) (RecordNULL, uint32, error) {
	if end > w.Size() || end < begin {
		return RecordNULL{}, begin, fmt.Errorf("invalid NULL record RDATA size")
	}
	data := make([]byte, end-begin)
	copy(data, w[begin:end])
	return RecordNULL{Data: data}, end, nil
}
