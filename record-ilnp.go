package dnsmsg

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// RecordNID is the RDATA of a NID record (RFC 6742): a preference and a 64-bit
// ILNP Node Identifier, written as four colon-separated 16-bit hex groups.
type RecordNID struct {
	Preference uint16
	NodeID     [8]byte
}

func NewRecordNID(preference uint16, nodeID [8]byte) RecordNID {
	return RecordNID{Preference: preference, NodeID: nodeID}
}

func (r RecordNID) Type() ResourceType { return TYPE_NID }

func (r RecordNID) String() string {
	return fmt.Sprintf("%d %s", r.Preference, locator64String(r.NodeID[:]))
}

func (r RecordNID) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordNID) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordNID) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendUInt16(r.Preference) + w.AppendBytes(r.NodeID[:])
}

func (r RecordNID) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Preference": r.Preference, "NodeID": locator64String(r.NodeID[:])})
}

func (r *RecordNID) UnmarshalJSON(data []byte) error {
	var fields struct {
		Preference uint16 `json:"Preference"`
		NodeID     string `json:"NodeID"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse NID record: %w", err)
	}
	id, err := locator64Parse(fields.NodeID)
	if err != nil {
		return fmt.Errorf("invalid NID node id: %w", err)
	}
	r.Preference = fields.Preference
	r.NodeID = id
	return nil
}

// NewRecordNIDFromString parses "preference x:x:x:x".
func NewRecordNIDFromString(s string) (RecordNID, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordNID{}, fmt.Errorf(`invalid NID record format "%s"`, s)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordNID{}, fmt.Errorf(`invalid NID preference "%s"`, fields[0])
	}
	id, err := locator64Parse(fields[1])
	if err != nil {
		return RecordNID{}, fmt.Errorf("invalid NID node id: %w", err)
	}
	return NewRecordNID(uint16(pref), id), nil
}

// ParseRecordNID parses a NID record from wire format.
func ParseRecordNID(w WireFormat, begin uint32) (r RecordNID, end uint32, err error) {
	if begin+10 > w.Size() {
		err = fmt.Errorf("invalid NID record RDATA size")
		return
	}
	r.Preference, _ = w.GetUInt16(begin)
	copy(r.NodeID[:], w[begin+2:begin+10])
	end = begin + 10
	return
}

// RecordL64 is the RDATA of an L64 record (RFC 6742): a preference and a 64-bit
// ILNP Locator, written as four colon-separated 16-bit hex groups.
type RecordL64 struct {
	Preference uint16
	Locator    [8]byte
}

func NewRecordL64(preference uint16, locator [8]byte) RecordL64 {
	return RecordL64{Preference: preference, Locator: locator}
}

func (r RecordL64) Type() ResourceType { return TYPE_L64 }

func (r RecordL64) String() string {
	return fmt.Sprintf("%d %s", r.Preference, locator64String(r.Locator[:]))
}

func (r RecordL64) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordL64) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordL64) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendUInt16(r.Preference) + w.AppendBytes(r.Locator[:])
}

func (r RecordL64) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Preference": r.Preference, "Locator": locator64String(r.Locator[:])})
}

func (r *RecordL64) UnmarshalJSON(data []byte) error {
	var fields struct {
		Preference uint16 `json:"Preference"`
		Locator    string `json:"Locator"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse L64 record: %w", err)
	}
	loc, err := locator64Parse(fields.Locator)
	if err != nil {
		return fmt.Errorf("invalid L64 locator: %w", err)
	}
	r.Preference = fields.Preference
	r.Locator = loc
	return nil
}

// NewRecordL64FromString parses "preference x:x:x:x".
func NewRecordL64FromString(s string) (RecordL64, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordL64{}, fmt.Errorf(`invalid L64 record format "%s"`, s)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordL64{}, fmt.Errorf(`invalid L64 preference "%s"`, fields[0])
	}
	loc, err := locator64Parse(fields[1])
	if err != nil {
		return RecordL64{}, fmt.Errorf("invalid L64 locator: %w", err)
	}
	return NewRecordL64(uint16(pref), loc), nil
}

// ParseRecordL64 parses an L64 record from wire format.
func ParseRecordL64(w WireFormat, begin uint32) (r RecordL64, end uint32, err error) {
	if begin+10 > w.Size() {
		err = fmt.Errorf("invalid L64 record RDATA size")
		return
	}
	r.Preference, _ = w.GetUInt16(begin)
	copy(r.Locator[:], w[begin+2:begin+10])
	end = begin + 10
	return
}

// RecordL32 is the RDATA of an L32 record (RFC 6742): a preference and a 32-bit
// ILNP Locator, written as a dotted-quad IPv4 address.
type RecordL32 struct {
	Preference uint16
	Locator    [4]byte
}

func NewRecordL32(preference uint16, locator [4]byte) RecordL32 {
	return RecordL32{Preference: preference, Locator: locator}
}

func (r RecordL32) Type() ResourceType { return TYPE_L32 }

func (r RecordL32) String() string {
	return fmt.Sprintf("%d %s", r.Preference, net.IP(r.Locator[:]).String())
}

func (r RecordL32) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordL32) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordL32) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendUInt16(r.Preference) + w.AppendBytes(r.Locator[:])
}

func (r RecordL32) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"Preference": r.Preference, "Locator": net.IP(r.Locator[:]).String()})
}

func (r *RecordL32) UnmarshalJSON(data []byte) error {
	var fields struct {
		Preference uint16 `json:"Preference"`
		Locator    string `json:"Locator"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse L32 record: %w", err)
	}
	loc, err := locator32Parse(fields.Locator)
	if err != nil {
		return fmt.Errorf("invalid L32 locator: %w", err)
	}
	r.Preference = fields.Preference
	r.Locator = loc
	return nil
}

// NewRecordL32FromString parses "preference a.b.c.d".
func NewRecordL32FromString(s string) (RecordL32, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordL32{}, fmt.Errorf(`invalid L32 record format "%s"`, s)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordL32{}, fmt.Errorf(`invalid L32 preference "%s"`, fields[0])
	}
	loc, err := locator32Parse(fields[1])
	if err != nil {
		return RecordL32{}, fmt.Errorf("invalid L32 locator: %w", err)
	}
	return NewRecordL32(uint16(pref), loc), nil
}

// ParseRecordL32 parses an L32 record from wire format.
func ParseRecordL32(w WireFormat, begin uint32) (r RecordL32, end uint32, err error) {
	if begin+6 > w.Size() {
		err = fmt.Errorf("invalid L32 record RDATA size")
		return
	}
	r.Preference, _ = w.GetUInt16(begin)
	copy(r.Locator[:], w[begin+2:begin+6])
	end = begin + 6
	return
}

// locator64String formats an 8-octet ILNP locator as four colon-separated
// 16-bit hex groups (lower case, no leading zeros), matching BIND.
func locator64String(b []byte) string {
	return fmt.Sprintf("%x:%x:%x:%x",
		uint16(b[0])<<8|uint16(b[1]),
		uint16(b[2])<<8|uint16(b[3]),
		uint16(b[4])<<8|uint16(b[5]),
		uint16(b[6])<<8|uint16(b[7]))
}

// locator64Parse parses four colon-separated 16-bit hex groups into 8 octets.
func locator64Parse(s string) ([8]byte, error) {
	var out [8]byte
	parts := strings.Split(s, ":")
	if len(parts) != 4 {
		return out, fmt.Errorf("expected four colon-separated hex groups, got %d", len(parts))
	}
	for i, p := range parts {
		if p == "" || len(p) > 4 {
			return out, fmt.Errorf("invalid locator group %q", p)
		}
		v, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return out, fmt.Errorf("invalid locator group %q: %w", p, err)
		}
		out[i*2] = byte(v >> 8)
		out[i*2+1] = byte(v)
	}
	return out, nil
}

// locator32Parse parses a dotted-quad IPv4 address into 4 octets.
func locator32Parse(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s)
	if ip == nil {
		return out, fmt.Errorf("%q is not an IPv4 address", s)
	}
	v4 := ip.To4()
	if v4 == nil {
		return out, fmt.Errorf("%q is not an IPv4 address", s)
	}
	copy(out[:], v4)
	return out, nil
}
