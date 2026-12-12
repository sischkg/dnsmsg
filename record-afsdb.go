package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordAFSDB is the RDATA of an AFSDB record (RFC 1183): a subtype and the
// host name of an AFS/DCE server.  The host name is written uncompressed.
type RecordAFSDB struct {
	Subtype  uint16
	Hostname DomainName
}

func NewRecordAFSDB(subtype uint16, hostname DomainName) RecordAFSDB {
	return RecordAFSDB{Subtype: subtype, Hostname: hostname}
}

func (r RecordAFSDB) Type() ResourceType {
	return TYPE_AFSDB
}

func (r RecordAFSDB) String() string {
	return fmt.Sprintf("%d %s", r.Subtype, r.Hostname.String())
}

func (r RecordAFSDB) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordAFSDB) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	size := w.AppendUInt16(r.Subtype)
	size += w.AppendDomainName(r.Hostname, nil)
	return size
}

func (r RecordAFSDB) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	size := w.AppendUInt16(r.Subtype)
	size += w.AppendCanonicalDomainName(r.Hostname)
	return size
}

func (r RecordAFSDB) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Subtype":  r.Subtype,
		"Hostname": r.Hostname,
	})
}

func (r *RecordAFSDB) UnmarshalJSON(data []byte) error {
	var fields struct {
		Subtype  uint16     `json:"Subtype"`
		Hostname DomainName `json:"Hostname"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse AFSDB record: %w", err)
	}
	r.Subtype = fields.Subtype
	r.Hostname = fields.Hostname
	return nil
}

// NewRecordAFSDBFromString parses "subtype hostname".
func NewRecordAFSDBFromString(s string) (RecordAFSDB, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return RecordAFSDB{}, fmt.Errorf(`invalid AFSDB record format "%s"`, s)
	}
	subtype, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordAFSDB{}, fmt.Errorf(`invalid AFSDB subtype "%s"`, fields[0])
	}
	hostname, err := NewDomainNameFromString(fields[1])
	if err != nil {
		return RecordAFSDB{}, fmt.Errorf(`invalid AFSDB hostname "%s"`, fields[1])
	}
	return NewRecordAFSDB(uint16(subtype), hostname), nil
}

// ParseRecordAFSDB parses an AFSDB record from wire format.
func ParseRecordAFSDB(w WireFormat, begin uint32) (r RecordAFSDB, end uint32, err error) {
	if r.Subtype, err = w.GetUInt16(begin); err != nil {
		err = fmt.Errorf("cannot parse AFSDB subtype: %w", err)
		return
	}
	hostname, p, err := NewDomainNameFromCompressedWireFormat(&w, begin+2)
	if err != nil {
		err = fmt.Errorf("cannot parse AFSDB hostname: %w", err)
		return RecordAFSDB{}, begin, err
	}
	r.Hostname = hostname
	end = p
	return
}
