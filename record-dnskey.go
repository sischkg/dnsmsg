package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordDNSKEY represents a DNSKEY record per RFC 4034 Section 5.1
type RecordDNSKEY struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey []byte
}

func (r RecordDNSKEY) Type() ResourceType {
	return TYPE_DNSKEY
}

func (r RecordDNSKEY) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Flags, r.Protocol, r.Algorithm, encodeBase64(r.PublicKey))
}

func (r RecordDNSKEY) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordDNSKEY) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	size += w.AppendUInt16(r.Flags)
	size += w.AppendUInt8(r.Protocol)
	size += w.AppendUInt8(r.Algorithm)
	size += w.AppendBytes(r.PublicKey)
	return size
}

func (r RecordDNSKEY) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return r.AppendWireFormat(w, nil)
}

// MarshalJSON encodes the record as a JSON object.  The public key is
// encoded as a base64 string.
func (r RecordDNSKEY) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Flags":     r.Flags,
		"Protocol":  r.Protocol,
		"Algorithm": r.Algorithm,
		"PublicKey": encodeBase64(r.PublicKey),
	})
}

// UnmarshalJSON decodes the record from the JSON object MarshalJSON
// produces, taking the public key from its base64 string.
func (r *RecordDNSKEY) UnmarshalJSON(data []byte) error {
	var fields struct {
		Flags     uint16 `json:"Flags"`
		Protocol  uint8  `json:"Protocol"`
		Algorithm uint8  `json:"Algorithm"`
		PublicKey string `json:"PublicKey"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse DNSKEY record: %w", err)
	}
	publicKey, err := decodeBase64(fields.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid DNSKEY public key: %w", err)
	}
	*r = RecordDNSKEY{
		Flags:     fields.Flags,
		Protocol:  fields.Protocol,
		Algorithm: fields.Algorithm,
		PublicKey: publicKey,
	}
	return nil
}

// NewRecordDNSKEY creates a new RecordDNSKEY from structured values
func NewRecordDNSKEY(flags uint16, protocol uint8, algorithm uint8, publicKey []byte) RecordDNSKEY {
	return RecordDNSKEY{
		Flags:     flags,
		Protocol:  protocol,
		Algorithm: algorithm,
		PublicKey: publicKey,
	}
}

// NewRecordDNSKEYFromString parses a DNSKEY record from presentation format string
// Format: <flags> <protocol> <algorithm> <base64-public-key>
func NewRecordDNSKEYFromString(s string) (RecordDNSKEY, error) {
	// Fields: flags protocol algorithm base64-public-key.  The public key is
	// the rest of the line: a dnssec-signzone master file wraps it across
	// several tokens inside a ( ) group, so trailing tokens are concatenated
	// before decoding.
	fields := strings.Fields(s)
	if len(fields) < 4 {
		return RecordDNSKEY{}, fmt.Errorf(`invalid DNSKEY record format "%s"`, s)
	}

	flags, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return RecordDNSKEY{}, fmt.Errorf(`invalid flags "%s"`, fields[0])
	}

	protocol, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return RecordDNSKEY{}, fmt.Errorf(`invalid protocol "%s"`, fields[1])
	}

	algorithm, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return RecordDNSKEY{}, fmt.Errorf(`invalid algorithm "%s"`, fields[2])
	}

	publicKey, err := decodeBase64(strings.Join(fields[3:], ""))
	if err != nil {
		return RecordDNSKEY{}, fmt.Errorf(`invalid public key "%s"`, strings.Join(fields[3:], " "))
	}

	return RecordDNSKEY{
		Flags:     uint16(flags),
		Protocol:  uint8(protocol),
		Algorithm: uint8(algorithm),
		PublicKey: publicKey,
	}, nil
}

// ParseRecordDNSKEY parses a DNSKEY record from wire format. The public key
// is bounded by end, the RDLENGTH-derived offset of the record, rather than
// the remainder of the whole message.
func ParseRecordDNSKEY(w WireFormat, begin uint32, end uint32) (r RecordDNSKEY, pos uint32, err error) {
	var p uint32 = begin

	flags, err := w.GetUInt16(p)
	if err != nil {
		err = fmt.Errorf("cannot parse flags: %w", err)
		return
	}
	p += 2

	protocol, err := w.GetUInt8(p)
	if err != nil {
		err = fmt.Errorf("cannot parse protocol: %w", err)
		return
	}
	p += 1

	algorithm, err := w.GetUInt8(p)
	if err != nil {
		err = fmt.Errorf("cannot parse algorithm: %w", err)
		return
	}
	p += 1

	// The public key occupies the remainder of the record's RDATA, bounded by
	// end rather than the end of the whole message.
	if end > uint32(w.Size()) {
		err = fmt.Errorf("invalid DNSKEY record RDATA size")
		return
	}
	if end < p {
		err = fmt.Errorf("empty public key")
		return
	}
	publicKey := w[p:end]
	if len(publicKey) == 0 {
		err = fmt.Errorf("empty public key")
		return
	}

	r = RecordDNSKEY{
		Flags:     flags,
		Protocol:  protocol,
		Algorithm: algorithm,
		PublicKey: publicKey,
	}
	pos = end
	return
}
