package dnsmsg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordZONEMD is the RDATA of a ZONEMD record (RFC 8976): a message digest of
// the zone, as a SOA serial, a digest scheme, a digest hash algorithm and the
// digest itself.
type RecordZONEMD struct {
	Serial   uint32
	Scheme   uint8
	HashAlgo uint8
	Digest   []byte
}

func NewRecordZONEMD(serial uint32, scheme, hashAlgo uint8, digest []byte) RecordZONEMD {
	return RecordZONEMD{Serial: serial, Scheme: scheme, HashAlgo: hashAlgo, Digest: digest}
}

func (r RecordZONEMD) Type() ResourceType {
	return TYPE_ZONEMD
}

func (r RecordZONEMD) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Serial, r.Scheme, r.HashAlgo, hex.EncodeToString(r.Digest))
}

func (r RecordZONEMD) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordZONEMD) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordZONEMD) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt32(r.Serial)
	size += w.AppendUInt8(r.Scheme)
	size += w.AppendUInt8(r.HashAlgo)
	size += w.AppendBytes(r.Digest)
	return size
}

func (r RecordZONEMD) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Serial":   r.Serial,
		"Scheme":   r.Scheme,
		"HashAlgo": r.HashAlgo,
		"Digest":   hex.EncodeToString(r.Digest),
	})
}

func (r *RecordZONEMD) UnmarshalJSON(data []byte) error {
	var fields struct {
		Serial   uint32 `json:"Serial"`
		Scheme   uint8  `json:"Scheme"`
		HashAlgo uint8  `json:"HashAlgo"`
		Digest   string `json:"Digest"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse ZONEMD record: %w", err)
	}
	digest, err := hex.DecodeString(fields.Digest)
	if err != nil {
		return fmt.Errorf("invalid ZONEMD digest: %w", err)
	}
	r.Serial = fields.Serial
	r.Scheme = fields.Scheme
	r.HashAlgo = fields.HashAlgo
	r.Digest = digest
	return nil
}

// NewRecordZONEMDFromString parses "serial scheme hashalgo hex-digest"; the
// digest may be wrapped across several white-space-separated tokens.
func NewRecordZONEMDFromString(s string) (RecordZONEMD, error) {
	fields := strings.Fields(s)
	if len(fields) < 4 {
		return RecordZONEMD{}, fmt.Errorf(`invalid ZONEMD record format "%s"`, s)
	}
	serial, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return RecordZONEMD{}, fmt.Errorf(`invalid ZONEMD serial "%s"`, fields[0])
	}
	scheme, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return RecordZONEMD{}, fmt.Errorf(`invalid ZONEMD scheme "%s"`, fields[1])
	}
	hashAlgo, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return RecordZONEMD{}, fmt.Errorf(`invalid ZONEMD hash algorithm "%s"`, fields[2])
	}
	digest, err := hex.DecodeString(strings.Join(fields[3:], ""))
	if err != nil {
		return RecordZONEMD{}, fmt.Errorf("invalid ZONEMD digest: %w", err)
	}
	return NewRecordZONEMD(uint32(serial), uint8(scheme), uint8(hashAlgo), digest), nil
}

// ParseRecordZONEMD parses a ZONEMD record from the RDATA in [begin, end).
func ParseRecordZONEMD(w WireFormat, begin uint32, end uint32) (r RecordZONEMD, pos uint32, err error) {
	if end > w.Size() || end < begin+6 {
		err = fmt.Errorf("invalid ZONEMD record RDATA size")
		return
	}
	r.Serial, _ = w.GetUInt32(begin)
	r.Scheme, _ = w.GetUInt8(begin + 4)
	r.HashAlgo, _ = w.GetUInt8(begin + 5)
	digest := make([]byte, end-(begin+6))
	copy(digest, w[begin+6:end])
	r.Digest = digest
	pos = end
	return
}
