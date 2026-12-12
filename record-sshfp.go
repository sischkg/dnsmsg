package dnsmsg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordSSHFP is the RDATA of an SSHFP resource record (RFC 4255): the
// fingerprint of an SSH public key, as an algorithm number, a fingerprint
// type and the fingerprint octets.
type RecordSSHFP struct {
	Algorithm       uint8
	FingerprintType uint8
	Fingerprint     []byte
}

func NewRecordSSHFP(algorithm, fingerprintType uint8, fingerprint []byte) RecordSSHFP {
	return RecordSSHFP{Algorithm: algorithm, FingerprintType: fingerprintType, Fingerprint: fingerprint}
}

func (r RecordSSHFP) Type() ResourceType {
	return TYPE_SSHFP
}

func (r RecordSSHFP) String() string {
	return fmt.Sprintf("%d %d %s", r.Algorithm, r.FingerprintType, hex.EncodeToString(r.Fingerprint))
}

func (r RecordSSHFP) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordSSHFP) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordSSHFP) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt8(r.Algorithm)
	size += w.AppendUInt8(r.FingerprintType)
	size += w.AppendBytes(r.Fingerprint)
	return size
}

func (r RecordSSHFP) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Algorithm":       r.Algorithm,
		"FingerprintType": r.FingerprintType,
		"Fingerprint":     hex.EncodeToString(r.Fingerprint),
	})
}

func (r *RecordSSHFP) UnmarshalJSON(data []byte) error {
	var fields struct {
		Algorithm       uint8  `json:"Algorithm"`
		FingerprintType uint8  `json:"FingerprintType"`
		Fingerprint     string `json:"Fingerprint"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse SSHFP record: %w", err)
	}
	fp, err := hex.DecodeString(fields.Fingerprint)
	if err != nil {
		return fmt.Errorf("invalid SSHFP fingerprint: %w", err)
	}
	r.Algorithm = fields.Algorithm
	r.FingerprintType = fields.FingerprintType
	r.Fingerprint = fp
	return nil
}

// NewRecordSSHFPFromString parses "algorithm fptype hex-fingerprint"; the
// fingerprint may be split across white space.
func NewRecordSSHFPFromString(s string) (RecordSSHFP, error) {
	fields := strings.Fields(s)
	if len(fields) < 3 {
		return RecordSSHFP{}, fmt.Errorf(`invalid SSHFP record format "%s"`, s)
	}
	algorithm, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return RecordSSHFP{}, fmt.Errorf(`invalid SSHFP algorithm "%s"`, fields[0])
	}
	fpType, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return RecordSSHFP{}, fmt.Errorf(`invalid SSHFP fingerprint type "%s"`, fields[1])
	}
	fp, err := hex.DecodeString(strings.Join(fields[2:], ""))
	if err != nil {
		return RecordSSHFP{}, fmt.Errorf("invalid SSHFP fingerprint: %w", err)
	}
	return NewRecordSSHFP(uint8(algorithm), uint8(fpType), fp), nil
}

// ParseRecordSSHFP parses an SSHFP record from the RDATA in [begin, end).
func ParseRecordSSHFP(w WireFormat, begin uint32, end uint32) (r RecordSSHFP, pos uint32, err error) {
	if end > w.Size() || end < begin+2 {
		err = fmt.Errorf("invalid SSHFP record RDATA size")
		return
	}
	r.Algorithm, _ = w.GetUInt8(begin)
	r.FingerprintType, _ = w.GetUInt8(begin + 1)
	fp := make([]byte, end-(begin+2))
	copy(fp, w[begin+2:end])
	r.Fingerprint = fp
	pos = end
	return
}
