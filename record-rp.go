package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RecordRP is the RDATA of an RP (Responsible Person) record (RFC 1183): a
// mailbox domain name and a domain name whose TXT records hold more
// information.  Both names are written uncompressed.
type RecordRP struct {
	Mbox DomainName
	Txt  DomainName
}

func NewRecordRP(mbox, txt DomainName) RecordRP {
	return RecordRP{Mbox: mbox, Txt: txt}
}

func (r RecordRP) Type() ResourceType {
	return TYPE_RP
}

func (r RecordRP) String() string {
	return r.Mbox.String() + " " + r.Txt.String()
}

func (r RecordRP) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordRP) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	size := w.AppendDomainName(r.Mbox, nil)
	size += w.AppendDomainName(r.Txt, nil)
	return size
}

func (r RecordRP) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	size := w.AppendCanonicalDomainName(r.Mbox)
	size += w.AppendCanonicalDomainName(r.Txt)
	return size
}

func (r RecordRP) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Mbox": r.Mbox,
		"Txt":  r.Txt,
	})
}

func (r *RecordRP) UnmarshalJSON(data []byte) error {
	var fields struct {
		Mbox DomainName `json:"Mbox"`
		Txt  DomainName `json:"Txt"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse RP record: %w", err)
	}
	r.Mbox = fields.Mbox
	r.Txt = fields.Txt
	return nil
}

// NewRecordRPFromString parses "mbox-dname txt-dname".
func NewRecordRPFromString(s string) (RecordRP, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordRP{}, fmt.Errorf(`invalid RP record format "%s"`, s)
	}
	mbox, err := NewDomainNameFromString(fields[0])
	if err != nil {
		return RecordRP{}, fmt.Errorf(`invalid RP mailbox "%s"`, fields[0])
	}
	txt, err := NewDomainNameFromString(fields[1])
	if err != nil {
		return RecordRP{}, fmt.Errorf(`invalid RP txt name "%s"`, fields[1])
	}
	return NewRecordRP(mbox, txt), nil
}

// ParseRecordRP parses an RP record from wire format.
func ParseRecordRP(w WireFormat, begin uint32) (r RecordRP, end uint32, err error) {
	mbox, p, err := NewDomainNameFromCompressedWireFormat(&w, begin)
	if err != nil {
		err = fmt.Errorf("cannot parse RP mailbox: %w", err)
		return
	}
	txt, p, err := NewDomainNameFromCompressedWireFormat(&w, p)
	if err != nil {
		err = fmt.Errorf("cannot parse RP txt name: %w", err)
		return RecordRP{}, begin, err
	}
	r.Mbox = mbox
	r.Txt = txt
	end = p
	return
}
