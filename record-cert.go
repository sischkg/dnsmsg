package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordCERT is the RDATA of a CERT record (RFC 4398): a certificate or CRL,
// as a certificate type, a key tag, an algorithm and the certificate data.
type RecordCERT struct {
	CertType    uint16
	KeyTag      uint16
	Algorithm   uint8
	Certificate []byte
}

func NewRecordCERT(certType, keyTag uint16, algorithm uint8, certificate []byte) RecordCERT {
	return RecordCERT{CertType: certType, KeyTag: keyTag, Algorithm: algorithm, Certificate: certificate}
}

func (r RecordCERT) Type() ResourceType {
	return TYPE_CERT
}

func (r RecordCERT) String() string {
	return fmt.Sprintf("%d %d %d %s", r.CertType, r.KeyTag, r.Algorithm, encodeBase64(r.Certificate))
}

func (r RecordCERT) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordCERT) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordCERT) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt16(r.CertType)
	size += w.AppendUInt16(r.KeyTag)
	size += w.AppendUInt8(r.Algorithm)
	size += w.AppendBytes(r.Certificate)
	return size
}

func (r RecordCERT) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"CertType":    r.CertType,
		"KeyTag":      r.KeyTag,
		"Algorithm":   r.Algorithm,
		"Certificate": encodeBase64(r.Certificate),
	})
}

func (r *RecordCERT) UnmarshalJSON(data []byte) error {
	var fields struct {
		CertType    uint16 `json:"CertType"`
		KeyTag      uint16 `json:"KeyTag"`
		Algorithm   uint8  `json:"Algorithm"`
		Certificate string `json:"Certificate"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse CERT record: %w", err)
	}
	cert, err := decodeBase64(fields.Certificate)
	if err != nil {
		return fmt.Errorf("invalid CERT certificate: %w", err)
	}
	r.CertType = fields.CertType
	r.KeyTag = fields.KeyTag
	r.Algorithm = fields.Algorithm
	r.Certificate = cert
	return nil
}

// certTypeMnemonics maps the RFC 4398 Section 2.1 certificate-type mnemonics to
// their numbers, so a zone file using "PKIX" etc. loads as well as a number.
var certTypeMnemonics = map[string]uint16{
	"PKIX": 1, "SPKI": 2, "PGP": 3, "IPKIX": 4, "ISPKI": 5,
	"IPGP": 6, "ACPKIX": 7, "IACPKIX": 8, "URI": 253, "OID": 254,
}

// NewRecordCERTFromString parses "<type> <key-tag> <algorithm> <base64-cert>".
// The type is a number or one of the RFC 4398 mnemonics; the base64 certificate
// may be wrapped across several white-space-separated tokens.
func NewRecordCERTFromString(s string) (RecordCERT, error) {
	fields := strings.Fields(s)
	if len(fields) < 4 {
		return RecordCERT{}, fmt.Errorf(`invalid CERT record format "%s"`, s)
	}
	var certType uint16
	if n, ok := certTypeMnemonics[strings.ToUpper(fields[0])]; ok {
		certType = n
	} else {
		v, err := strconv.ParseUint(fields[0], 10, 16)
		if err != nil {
			return RecordCERT{}, fmt.Errorf(`invalid CERT type "%s"`, fields[0])
		}
		certType = uint16(v)
	}
	keyTag, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return RecordCERT{}, fmt.Errorf(`invalid CERT key tag "%s"`, fields[1])
	}
	algorithm, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return RecordCERT{}, fmt.Errorf(`invalid CERT algorithm "%s"`, fields[2])
	}
	cert, err := decodeBase64(strings.Join(fields[3:], ""))
	if err != nil {
		return RecordCERT{}, fmt.Errorf("invalid CERT certificate: %w", err)
	}
	return NewRecordCERT(certType, uint16(keyTag), uint8(algorithm), cert), nil
}

// ParseRecordCERT parses a CERT record from the RDATA in [begin, end).
func ParseRecordCERT(w WireFormat, begin uint32, end uint32) (r RecordCERT, pos uint32, err error) {
	if end > w.Size() || end < begin+5 {
		err = fmt.Errorf("invalid CERT record RDATA size")
		return
	}
	r.CertType, _ = w.GetUInt16(begin)
	r.KeyTag, _ = w.GetUInt16(begin + 2)
	r.Algorithm, _ = w.GetUInt8(begin + 4)
	cert := make([]byte, end-(begin+5))
	copy(cert, w[begin+5:end])
	r.Certificate = cert
	pos = end
	return
}
