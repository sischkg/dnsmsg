package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RecordDHCID is the RDATA of a DHCID record (RFC 4701): opaque data that ties
// a DNS name to a DHCP client.  The whole RDATA is the opaque blob, written in
// presentation format as base64.
type RecordDHCID struct {
	Data []byte
}

func NewRecordDHCID(data []byte) RecordDHCID {
	return RecordDHCID{Data: data}
}

func (r RecordDHCID) Type() ResourceType {
	return TYPE_DHCID
}

func (r RecordDHCID) String() string {
	return encodeBase64(r.Data)
}

func (r RecordDHCID) CanonicalWireFormat() []byte {
	return r.Data
}

func (r RecordDHCID) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return w.AppendBytes(r.Data)
}

func (r RecordDHCID) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendBytes(r.Data)
}

func (r RecordDHCID) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Data": encodeBase64(r.Data)})
}

func (r *RecordDHCID) UnmarshalJSON(data []byte) error {
	var fields struct {
		Data string `json:"Data"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse DHCID record: %w", err)
	}
	raw, err := decodeBase64(fields.Data)
	if err != nil {
		return fmt.Errorf("invalid DHCID data: %w", err)
	}
	r.Data = raw
	return nil
}

// NewRecordDHCIDFromString parses the base64 data, which may be wrapped across
// several white-space-separated tokens.
func NewRecordDHCIDFromString(s string) (RecordDHCID, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return RecordDHCID{}, fmt.Errorf("DHCID record has no data")
	}
	raw, err := decodeBase64(strings.Join(fields, ""))
	if err != nil {
		return RecordDHCID{}, fmt.Errorf("invalid DHCID data: %w", err)
	}
	return NewRecordDHCID(raw), nil
}

// ParseRecordDHCID parses a DHCID record from the RDATA in [begin, end).
func ParseRecordDHCID(w WireFormat, begin uint32, end uint32) (r RecordDHCID, pos uint32, err error) {
	if end > w.Size() || end < begin {
		err = fmt.Errorf("invalid DHCID record RDATA size")
		return
	}
	raw := make([]byte, end-begin)
	copy(raw, w[begin:end])
	r.Data = raw
	pos = end
	return
}
