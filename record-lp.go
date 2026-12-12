package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordLP is the RDATA of an LP record (RFC 6742): a preference and an FQDN
// whose L32/L64 records hold the ILNP locators.  The name is written
// uncompressed.
type RecordLP struct {
	Preference uint16
	FQDN       DomainName
}

func NewRecordLP(preference uint16, fqdn DomainName) RecordLP {
	return RecordLP{Preference: preference, FQDN: fqdn}
}

func (r RecordLP) Type() ResourceType {
	return TYPE_LP
}

func (r RecordLP) String() string {
	return fmt.Sprintf("%d %s", r.Preference, r.FQDN.String())
}

func (r RecordLP) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordLP) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	size := w.AppendUInt16(r.Preference)
	size += w.AppendDomainName(r.FQDN, nil)
	return size
}

func (r RecordLP) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	size := w.AppendUInt16(r.Preference)
	size += w.AppendCanonicalDomainName(r.FQDN)
	return size
}

func (r RecordLP) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Preference": r.Preference,
		"FQDN":       r.FQDN,
	})
}

func (r *RecordLP) UnmarshalJSON(data []byte) error {
	var fields struct {
		Preference uint16     `json:"Preference"`
		FQDN       DomainName `json:"FQDN"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse LP record: %w", err)
	}
	r.Preference = fields.Preference
	r.FQDN = fields.FQDN
	return nil
}

// NewRecordLPFromString parses "preference fqdn".
func NewRecordLPFromString(s string) (RecordLP, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordLP{}, fmt.Errorf(`invalid LP record format "%s"`, s)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordLP{}, fmt.Errorf(`invalid LP preference "%s"`, fields[0])
	}
	fqdn, err := NewDomainNameFromString(fields[1])
	if err != nil {
		return RecordLP{}, fmt.Errorf(`invalid LP FQDN "%s"`, fields[1])
	}
	return NewRecordLP(uint16(pref), fqdn), nil
}

// ParseRecordLP parses an LP record from wire format.
func ParseRecordLP(w WireFormat, begin uint32) (r RecordLP, end uint32, err error) {
	if r.Preference, err = w.GetUInt16(begin); err != nil {
		err = fmt.Errorf("cannot parse LP preference: %w", err)
		return
	}
	fqdn, p, err := NewDomainNameFromCompressedWireFormat(&w, begin+2)
	if err != nil {
		err = fmt.Errorf("cannot parse LP FQDN: %w", err)
		return RecordLP{}, begin, err
	}
	r.FQDN = fqdn
	end = p
	return
}
