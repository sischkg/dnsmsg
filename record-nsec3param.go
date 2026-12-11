package dnsmsg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordNSEC3PARAM represents an NSEC3PARAM record per RFC 5155 Section 6.
//
// NSEC3PARAM RDATA wire format:
//
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	| Hash Alg. |   Flags   |     Iterations      |  Salt Length  |  Salt   |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// NSEC3PARAM is used in NSEC3-signed zones to indicate the parameters used
// for hashing owner names. Its RDATA is exactly Hash Algorithm, Flags,
// Iterations, Salt Length and Salt (RFC 5155 Section 4.2): it does not
// contain a Next Hashed Owner Name (unlike NSEC3) and it does not carry a
// Type Bit Maps field.
type RecordNSEC3PARAM struct {
	HashAlgorithm uint8
	Flags         uint8
	Iterations    uint16
	Salt          []byte
}

func (r RecordNSEC3PARAM) Type() ResourceType {
	return TYPE_NSEC3PARAM
}

func (r RecordNSEC3PARAM) String() string {
	return fmt.Sprintf("%d %d %d %s",
		r.HashAlgorithm,
		r.Flags,
		r.Iterations,
		hex.EncodeToString(r.Salt),
	)
}

func (r RecordNSEC3PARAM) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordNSEC3PARAM) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	size += w.AppendUInt8(r.HashAlgorithm)
	size += w.AppendUInt8(r.Flags)
	size += w.AppendUInt16(r.Iterations)
	size += w.AppendUInt8(uint8(len(r.Salt)))
	size += w.AppendBytes(r.Salt)
	return size
}

func (r RecordNSEC3PARAM) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return r.AppendWireFormat(w, nil)
}

// MarshalJSON encodes the record as a JSON object.  Salt is encoded as a
// lower-case hexadecimal string.
func (r RecordNSEC3PARAM) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"HashAlgorithm": r.HashAlgorithm,
		"Flags":         r.Flags,
		"Iterations":    r.Iterations,
		"Salt":          hex.EncodeToString(r.Salt),
	})
}

// UnmarshalJSON decodes the record from the JSON object MarshalJSON
// produces.  Salt is taken from a hexadecimal string.
func (r *RecordNSEC3PARAM) UnmarshalJSON(data []byte) error {
	var fields struct {
		HashAlgorithm uint8  `json:"HashAlgorithm"`
		Flags         uint8  `json:"Flags"`
		Iterations    uint16 `json:"Iterations"`
		Salt          string `json:"Salt"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse NSEC3PARAM record: %w", err)
	}
	salt, err := hex.DecodeString(fields.Salt)
	if err != nil {
		return fmt.Errorf("invalid NSEC3PARAM salt %q: %w", fields.Salt, err)
	}
	*r = RecordNSEC3PARAM{
		HashAlgorithm: fields.HashAlgorithm,
		Flags:         fields.Flags,
		Iterations:    fields.Iterations,
		Salt:          salt,
	}
	return nil
}

// NewRecordNSEC3PARAM creates a new RecordNSEC3PARAM from structured values.
func NewRecordNSEC3PARAM(hashAlgorithm uint8, flags uint8, iterations uint16,
	salt []byte) RecordNSEC3PARAM {
	return RecordNSEC3PARAM{
		HashAlgorithm: hashAlgorithm,
		Flags:         flags,
		Iterations:    iterations,
		Salt:          salt,
	}
}

// NewRecordNSEC3PARAMFromString parses an NSEC3PARAM record from presentation format string
// Format: <hash-algorithm> <flags> <iterations> <salt-hex>
func NewRecordNSEC3PARAMFromString(s string) (RecordNSEC3PARAM, error) {
	fields := strings.Fields(s)
	if len(fields) != 4 {
		return RecordNSEC3PARAM{}, fmt.Errorf(`invalid NSEC3PARAM record format "%s"`, s)
	}

	hashAlgorithm, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return RecordNSEC3PARAM{}, fmt.Errorf(`invalid hash algorithm "%s"`, fields[0])
	}

	flags, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return RecordNSEC3PARAM{}, fmt.Errorf(`invalid flags "%s"`, fields[1])
	}

	iterations, err := strconv.ParseUint(fields[2], 10, 16)
	if err != nil {
		return RecordNSEC3PARAM{}, fmt.Errorf(`invalid iterations "%s"`, fields[2])
	}

	salt, err := hex.DecodeString(fields[3])
	if err != nil {
		return RecordNSEC3PARAM{}, fmt.Errorf(`invalid salt "%s"`, fields[3])
	}

	return NewRecordNSEC3PARAM(
		uint8(hashAlgorithm),
		uint8(flags),
		uint16(iterations),
		salt,
	), nil
}

// ParseRecordNSEC3PARAM parses an NSEC3PARAM record from wire format
// (RFC 5155 Section 4.2): Hash Algorithm, Flags, Iterations, Salt Length and
// Salt. The record is bounded by end, the RDLENGTH-derived offset.
func ParseRecordNSEC3PARAM(w WireFormat, begin uint32, end uint32) (r RecordNSEC3PARAM, pos uint32, err error) {
	var p uint32 = begin

	// Hash Algorithm (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM hash algorithm")
	}
	hashAlgorithm, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM hash algorithm: %w", err)
	}
	p++

	// Flags (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM flags")
	}
	flags, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM flags: %w", err)
	}
	p++

	// Iterations (2 octets, network byte order)
	if p+2 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM iterations")
	}
	iterations, err := w.GetUInt16(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM iterations: %w", err)
	}
	p += 2

	// Salt Length (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM salt length")
	}
	saltLength, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3PARAM salt length: %w", err)
	}
	p++

	// Salt (Salt Length octets)
	if p+uint32(saltLength) > end {
		return r, begin, fmt.Errorf("NSEC3PARAM salt extends beyond record")
	}
	salt := w[p : p+uint32(saltLength)]
	p += uint32(saltLength)

	r = RecordNSEC3PARAM{
		HashAlgorithm: hashAlgorithm,
		Flags:         flags,
		Iterations:    iterations,
		Salt:          salt,
	}
	pos = p
	return
}
