package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordSRV is the RDATA of an SRV resource record (RFC 2782): the location of
// the service described by the owner name, as a priority, weight, port and
// target host name.  The target name is written uncompressed on the wire
// (RFC 2782).
type RecordSRV struct {
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   DomainName
}

func NewRecordSRV(priority, weight, port uint16, target DomainName) RecordSRV {
	return RecordSRV{Priority: priority, Weight: weight, Port: port, Target: target}
}

func (r RecordSRV) Type() ResourceType {
	return TYPE_SRV
}

func (r RecordSRV) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target.String())
}

func (r RecordSRV) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordSRV) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32
	size += w.AppendUInt16(r.Priority)
	size += w.AppendUInt16(r.Weight)
	size += w.AppendUInt16(r.Port)
	// RFC 2782: the target name is not compressed.
	size += w.AppendDomainName(r.Target, nil)
	return size
}

func (r RecordSRV) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt16(r.Priority)
	size += w.AppendUInt16(r.Weight)
	size += w.AppendUInt16(r.Port)
	size += w.AppendCanonicalDomainName(r.Target)
	return size
}

func (r RecordSRV) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Priority": r.Priority,
		"Weight":   r.Weight,
		"Port":     r.Port,
		"Target":   r.Target,
	})
}

func (r *RecordSRV) UnmarshalJSON(data []byte) error {
	var fields struct {
		Priority uint16     `json:"Priority"`
		Weight   uint16     `json:"Weight"`
		Port     uint16     `json:"Port"`
		Target   DomainName `json:"Target"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse SRV record: %w", err)
	}
	r.Priority = fields.Priority
	r.Weight = fields.Weight
	r.Port = fields.Port
	r.Target = fields.Target
	return nil
}

// NewRecordSRVFromString parses "priority weight port target".
func NewRecordSRVFromString(s string) (RecordSRV, error) {
	fields := strings.Fields(s)
	if len(fields) != 4 {
		return RecordSRV{}, fmt.Errorf(`invalid SRV record format "%s"`, s)
	}
	priority, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordSRV{}, fmt.Errorf(`invalid SRV priority "%s"`, fields[0])
	}
	weight, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return RecordSRV{}, fmt.Errorf(`invalid SRV weight "%s"`, fields[1])
	}
	port, err := strconv.ParseUint(fields[2], 10, 16)
	if err != nil {
		return RecordSRV{}, fmt.Errorf(`invalid SRV port "%s"`, fields[2])
	}
	target, err := NewDomainNameFromString(fields[3])
	if err != nil {
		return RecordSRV{}, fmt.Errorf(`invalid SRV target "%s"`, fields[3])
	}
	return NewRecordSRV(uint16(priority), uint16(weight), uint16(port), target), nil
}

// ParseRecordSRV parses an SRV record from wire format.
func ParseRecordSRV(w WireFormat, begin uint32) (r RecordSRV, end uint32, err error) {
	p := begin
	if r.Priority, err = w.GetUInt16(p); err != nil {
		err = fmt.Errorf("cannot parse SRV priority: %w", err)
		return
	}
	p += 2
	if r.Weight, err = w.GetUInt16(p); err != nil {
		err = fmt.Errorf("cannot parse SRV weight: %w", err)
		return
	}
	p += 2
	if r.Port, err = w.GetUInt16(p); err != nil {
		err = fmt.Errorf("cannot parse SRV port: %w", err)
		return
	}
	p += 2
	target, p, err := NewDomainNameFromCompressedWireFormat(&w, p)
	if err != nil {
		err = fmt.Errorf("cannot parse SRV target: %w", err)
		return RecordSRV{}, begin, err
	}
	r.Target = target
	end = p
	return
}
