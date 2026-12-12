package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RecordOPENPGPKEY is the RDATA of an OPENPGPKEY record (RFC 7929): an OpenPGP
// public key (a transferable public key packet).  The whole RDATA is the key,
// written in presentation format as base64.
type RecordOPENPGPKEY struct {
	PublicKey []byte
}

func NewRecordOPENPGPKEY(publicKey []byte) RecordOPENPGPKEY {
	return RecordOPENPGPKEY{PublicKey: publicKey}
}

func (r RecordOPENPGPKEY) Type() ResourceType {
	return TYPE_OPENPGPKEY
}

func (r RecordOPENPGPKEY) String() string {
	return encodeBase64(r.PublicKey)
}

func (r RecordOPENPGPKEY) CanonicalWireFormat() []byte {
	return r.PublicKey
}

func (r RecordOPENPGPKEY) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return w.AppendBytes(r.PublicKey)
}

func (r RecordOPENPGPKEY) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return w.AppendBytes(r.PublicKey)
}

func (r RecordOPENPGPKEY) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"PublicKey": encodeBase64(r.PublicKey)})
}

func (r *RecordOPENPGPKEY) UnmarshalJSON(data []byte) error {
	var fields struct {
		PublicKey string `json:"PublicKey"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse OPENPGPKEY record: %w", err)
	}
	key, err := decodeBase64(fields.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid OPENPGPKEY public key: %w", err)
	}
	r.PublicKey = key
	return nil
}

// NewRecordOPENPGPKEYFromString parses the base64 public key, which may be
// wrapped across several white-space-separated tokens.
func NewRecordOPENPGPKEYFromString(s string) (RecordOPENPGPKEY, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return RecordOPENPGPKEY{}, fmt.Errorf("OPENPGPKEY record has no public key")
	}
	key, err := decodeBase64(strings.Join(fields, ""))
	if err != nil {
		return RecordOPENPGPKEY{}, fmt.Errorf("invalid OPENPGPKEY public key: %w", err)
	}
	return NewRecordOPENPGPKEY(key), nil
}

// ParseRecordOPENPGPKEY parses an OPENPGPKEY record from the RDATA in
// [begin, end).
func ParseRecordOPENPGPKEY(w WireFormat, begin uint32, end uint32) (r RecordOPENPGPKEY, pos uint32, err error) {
	if end > w.Size() || end < begin {
		err = fmt.Errorf("invalid OPENPGPKEY record RDATA size")
		return
	}
	key := make([]byte, end-begin)
	copy(key, w[begin:end])
	r.PublicKey = key
	pos = end
	return
}
