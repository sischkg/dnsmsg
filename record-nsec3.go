package dnsmsg

import (
	"bytes"
	"crypto/sha1"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Hash algorithm constants for NSEC3 records (RFC 5155 Section 3.2).
const (
	HashAlgorithmSHA1 uint8 = 1
)

// NSEC3 flag constants (RFC 5155 Section 3.2).
const (
	FlagOptOut uint8 = 0x01
)

// RecordNSEC3 represents an NSEC3 (NSEC version 3) record per RFC 5155 Section 3.2.
//
// NSEC3 RDATA wire format:
//
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	| Hash Alg. |   Flags   |     Iterations      |  Salt Length  |  Salt   /
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	/      Hash Length    /   Next Hashed Owner Name  /    Type Bit Maps    /
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// NextHashedName holds the raw Next Hashed Owner Name (RFC 5155
// Section 3.2.1): the unmodified binary hash value, without a length prefix.
// On the wire it is preceded by the single Hash Length octet; it is not a
// length-prefixed label and is not base32hex encoded.
type RecordNSEC3 struct {
	HashAlgorithm  uint8
	Flags          uint8
	Iterations     uint16
	Salt           []byte
	NextHashedName []byte
	Types          []ResourceType
}

func (r RecordNSEC3) Type() ResourceType {
	return TYPE_NSEC3
}

func (r RecordNSEC3) String() string {
	typeNames := make([]string, 0, len(r.Types))
	for _, typ := range r.Types {
		typeNames = append(typeNames, typ.String())
	}
	return fmt.Sprintf("%d %d %d %s %s %s",
		r.HashAlgorithm,
		r.Flags,
		r.Iterations,
		hex.EncodeToString(r.Salt),
		hex.EncodeToString(r.NextHashedName),
		strings.Join(typeNames, " "),
	)
}

func (r RecordNSEC3) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordNSEC3) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	size += w.AppendUInt8(r.HashAlgorithm)
	size += w.AppendUInt8(r.Flags)
	size += w.AppendUInt16(r.Iterations)
	size += w.AppendUInt8(uint8(len(r.Salt)))
	size += w.AppendBytes(r.Salt)
	// Hash Length (1 octet) + Next Hashed Owner Name (raw hash, Hash Length
	// octets; RFC 5155 Section 3.2.1).
	size += w.AppendUInt8(uint8(len(r.NextHashedName)))
	size += w.AppendBytes(r.NextHashedName)
	size += appendTypeBitMaps(w, r.Types)
	return size
}

func (r RecordNSEC3) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return r.AppendWireFormat(w, nil)
}

// MarshalJSON encodes the record as a JSON object.  Salt, hash length, and
// next hashed name are encoded as lower-case hexadecimal strings, and types
// as an array of resource type names.
func (r RecordNSEC3) MarshalJSON() ([]byte, error) {
	typeNames := make([]string, 0, len(r.Types))
	for _, typ := range r.Types {
		typeNames = append(typeNames, typ.String())
	}
	return json.Marshal(map[string]any{
		"HashAlgorithm":  r.HashAlgorithm,
		"Flags":          r.Flags,
		"Iterations":     r.Iterations,
		"Salt":           hex.EncodeToString(r.Salt),
		"NextHashedName": hex.EncodeToString(r.NextHashedName),
		"Types":          typeNames,
	})
}

// UnmarshalJSON decodes the record from the JSON object MarshalJSON
// produces.  Salt and next hashed name are taken from hexadecimal strings,
// and each type from a resource type name or a numeric code.
func (r *RecordNSEC3) UnmarshalJSON(data []byte) error {
	var fields struct {
		HashAlgorithm  uint8           `json:"HashAlgorithm"`
		Flags          uint8           `json:"Flags"`
		Iterations     uint16          `json:"Iterations"`
		Salt           string          `json:"Salt"`
		NextHashedName string          `json:"NextHashedName"`
		Types          json.RawMessage `json:"Types"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse NSEC3 record: %w", err)
	}
	salt, err := hex.DecodeString(fields.Salt)
	if err != nil {
		return fmt.Errorf("invalid NSEC3 salt %q: %w", fields.Salt, err)
	}
	nextHashedName, err := hex.DecodeString(fields.NextHashedName)
	if err != nil {
		return fmt.Errorf("invalid NSEC3 next hashed name %q: %w", fields.NextHashedName, err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(fields.Types, &items); err != nil {
		return fmt.Errorf("invalid NSEC3 types: %w", err)
	}
	types := make([]ResourceType, 0, len(items))
	for _, item := range items {
		typ, err := decodeNSECTypeItem(item)
		if err != nil {
			return fmt.Errorf("invalid NSEC3 type: %w", err)
		}
		types = append(types, typ)
	}
	*r = RecordNSEC3{
		HashAlgorithm:  fields.HashAlgorithm,
		Flags:          fields.Flags,
		Iterations:     fields.Iterations,
		Salt:           salt,
		NextHashedName: nextHashedName,
		Types:          types,
	}
	return nil
}

// NewRecordNSEC3 creates a new RecordNSEC3 from structured values.  The types
// are sorted for deterministic wire-format encoding.
func NewRecordNSEC3(hashAlgorithm uint8, flags uint8, iterations uint16,
	salt []byte, nextHashedName []byte, types []ResourceType) RecordNSEC3 {
	sorted := make([]ResourceType, len(types))
	copy(sorted, types)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return RecordNSEC3{
		HashAlgorithm:  hashAlgorithm,
		Flags:          flags,
		Iterations:     iterations,
		Salt:           salt,
		NextHashedName: nextHashedName,
		Types:          sorted,
	}
}

// NewRecordNSEC3FromString parses an NSEC3 record from presentation format string
// Format: <hash-algorithm> <flags> <iterations> <salt-hex> <next-hashed-hex> <type> [<type> ...]
func NewRecordNSEC3FromString(s string) (RecordNSEC3, error) {
	fields := strings.Fields(s)
	if len(fields) < 6 {
		return RecordNSEC3{}, fmt.Errorf(`invalid NSEC3 record format "%s"`, s)
	}

	hashAlgorithm, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return RecordNSEC3{}, fmt.Errorf(`invalid hash algorithm "%s"`, fields[0])
	}

	flags, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return RecordNSEC3{}, fmt.Errorf(`invalid flags "%s"`, fields[1])
	}

	iterations, err := strconv.ParseUint(fields[2], 10, 16)
	if err != nil {
		return RecordNSEC3{}, fmt.Errorf(`invalid iterations "%s"`, fields[2])
	}

	salt, err := hex.DecodeString(fields[3])
	if err != nil {
		return RecordNSEC3{}, fmt.Errorf(`invalid salt "%s"`, fields[3])
	}

	nextHashedName, err := hex.DecodeString(fields[4])
	if err != nil {
		return RecordNSEC3{}, fmt.Errorf(`invalid next hashed name "%s"`, fields[4])
	}

	var types []ResourceType
	for _, f := range fields[5:] {
		typ, err := parseTypeString(f)
		if err != nil {
			return RecordNSEC3{}, err
		}
		types = append(types, typ)
	}

	return NewRecordNSEC3(
		uint8(hashAlgorithm),
		uint8(flags),
		uint16(iterations),
		salt,
		nextHashedName,
		types,
	), nil
}

// ParseRecordNSEC3 parses an NSEC3 record from wire format. The type bit maps
// are bounded by end, the RDLENGTH-derived offset of the record, rather than
// the remainder of the whole message.
func ParseRecordNSEC3(w WireFormat, begin uint32, end uint32) (r RecordNSEC3, pos uint32, err error) {
	var p uint32 = begin

	// Hash Algorithm (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3 hash algorithm")
	}
	hashAlgorithm, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 hash algorithm: %w", err)
	}
	p++

	// Flags (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3 flags")
	}
	flags, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 flags: %w", err)
	}
	p++

	// Iterations (2 octets, network byte order)
	if p+2 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3 iterations")
	}
	iterations, err := w.GetUInt16(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 iterations: %w", err)
	}
	p += 2

	// Salt Length (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3 salt length")
	}
	saltLength, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 salt length: %w", err)
	}
	p++

	// Salt (Salt Length octets)
	if p+uint32(saltLength) > end {
		return r, begin, fmt.Errorf("NSEC3 salt extends beyond record")
	}
	salt := w[p : p+uint32(saltLength)]
	p += uint32(saltLength)

	// Hash Length (1 octet)
	if p+1 > end {
		return r, begin, fmt.Errorf("cannot parse NSEC3 hash length")
	}
	hashLength, err := w.GetUInt8(p)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 hash length: %w", err)
	}
	p++

	// Next Hashed Owner Name (Hash Length octets of raw hash; RFC 5155
	// Section 3.2.1).
	if p+uint32(hashLength) > end {
		return r, begin, fmt.Errorf("NSEC3 next hashed owner name extends beyond record")
	}
	nextHashedName := w[p : p+uint32(hashLength)]
	p += uint32(hashLength)

	// Type Bit Maps (remainder of the record, bounded by end)
	types, p, err := parseTypeBitMaps(w, p, end)
	if err != nil {
		return r, begin, fmt.Errorf("cannot parse NSEC3 type bit maps: %w", err)
	}

	r = RecordNSEC3{
		HashAlgorithm:  hashAlgorithm,
		Flags:          flags,
		Iterations:     iterations,
		Salt:           salt,
		NextHashedName: nextHashedName,
		Types:          types,
	}
	pos = p
	return
}

// NSEC3Hash returns the raw NSEC3 hash of name (RFC 5155 Section 5):
//
//	H(0) = hash(canonical_name || salt)
//	H(i) = hash(H(i-1) || salt) for i = 1 to iterations
//
// canonical_name is the lower-case, uncompressed wire format of name
// (DomainName.CanonicalWireFormat), so a hash matches regardless of the case
// in which the name was written. This is the same computation Zone.SignNSEC3
// performs for every owner name, exposed so a responder can hash a query
// name, its closest encloser, the next closer name and the wildcard name the
// same way the zone was signed.
//
// hashAlgorithm must be HashAlgorithmSHA1 (1), the only algorithm RFC 5155
// defines; any other value is an error. The returned digest is the input to
// NSEC3OwnerName and the value carried in RecordNSEC3.NextHashedName.
func NSEC3Hash(name DomainName, hashAlgorithm uint8, iterations uint16, salt []byte) ([]byte, error) {
	if hashAlgorithm != HashAlgorithmSHA1 {
		return nil, fmt.Errorf("unsupported NSEC3 hash algorithm %d", hashAlgorithm)
	}
	return nsec3Hash(name, salt, iterations), nil
}

// NSEC3OwnerName returns the NSEC3 owner name for a hash (RFC 5155
// Section 7.1): the hash encoded as a single base32hex label (RFC 4648
// Section 7, lower case, no padding) prepended to origin. It is the inverse
// of NSEC3HashFromOwnerName and produces exactly the owner names
// Zone.SignNSEC3 writes, so a responder can match an NSEC3 RR to a hash it
// computed with NSEC3Hash.
func NSEC3OwnerName(hash []byte, origin DomainName) (DomainName, error) {
	return nsec3OwnerName(hash, origin)
}

// NSEC3HashFromOwnerName decodes the first label of an NSEC3 owner name back
// to the raw hash it encodes (RFC 5155 Section 7.1), the inverse of
// NSEC3OwnerName. The first label must be valid base32hex (RFC 4648
// Section 7), case insensitive; owner must have at least one non-root label.
// It lets a caller walk an NSEC3 chain, whose RecordNSEC3.NextHashedName
// fields are raw hashes, against owner names that are base32hex labels.
func NSEC3HashFromOwnerName(owner DomainName) ([]byte, error) {
	labels := owner.significantLabels()
	if len(labels) == 0 {
		return nil, fmt.Errorf("NSEC3 owner name %s has no labels", owner)
	}
	hash, err := nsec3HexEncoding.DecodeString(strings.ToUpper(string(labels[0].data)))
	if err != nil {
		return nil, fmt.Errorf("cannot decode NSEC3 owner name %s: %w", owner, err)
	}
	return hash, nil
}

// nsec3HexEncoding is the base32hex alphabet (RFC 4648 Section 7) with no
// padding, used to encode NSEC3 hashed owner names (RFC 5155 Section 1.3).
var nsec3HexEncoding = base32.HexEncoding.WithPadding(base32.NoPadding)

// nsec3Hash computes the NSEC3 hash of a domain name (RFC 5155 Section 5):
//
//	IH(0) = SHA-1(canonical_name || salt)
//	IH(k) = SHA-1(IH(k-1) || salt) for k = 1 to iterations
//
// It returns IH(iterations): SHA-1 applied once when iterations is 0 and N+1
// times when iterations is N (iterations is the number of rounds *after* IH(0),
// i.e. the NSEC3 Iterations field itself). canonical_name is the lower-case,
// uncompressed wire format (DomainName.CanonicalWireFormat). This is a
// name-level primitive on which NSEC3Hash and the zone signer both depend.
func nsec3Hash(name DomainName, salt []byte, iterations uint16) []byte {
	nameWire := name.CanonicalWireFormat()

	// IH(0) = SHA-1(name || salt)
	h := sha1.New()
	h.Write(nameWire)
	h.Write(salt)
	digest := h.Sum(nil)

	// IH(k) = SHA-1(IH(k-1) || salt), iterations more rounds.
	for i := uint16(0); i < iterations; i++ {
		h = sha1.New()
		h.Write(digest)
		h.Write(salt)
		digest = h.Sum(nil)
	}

	return digest
}

// nsec3OwnerName builds an NSEC3 RR owner name from a hash (RFC 5155
// Section 7.1): the hash encoded as a single base32hex label (lower case, no
// padding) prepended to origin.
func nsec3OwnerName(hash []byte, origin DomainName) (DomainName, error) {
	encoded := strings.ToLower(nsec3HexEncoding.EncodeToString(hash))
	label, err := NewLabel([]byte(encoded))
	if err != nil {
		return DomainName{}, fmt.Errorf("cannot build NSEC3 owner name: %w", err)
	}
	labels := make([]Label, 0, 1+len(origin.labels))
	labels = append(labels, label)
	labels = append(labels, origin.labels...)
	return NewDomainNameFromLabel(labels)
}

// nsec3CoversInterval reports whether hash falls strictly inside the half-open
// interval of raw hashes (owner, next] endpoints excluded — RFC 5155 Section
// 8.2's ordered-hash comparison. When owner sorts before next it is the
// ordinary case owner < hash < next. When owner is not less than next the
// interval wraps around (the last NSEC3 of the chain, whose next is the first
// owner, or a single-NSEC3 chain where owner == next), and the interval is
// everything above owner together with everything below next. The owner hash
// is never covered: that is a match, a separate relation.
func nsec3CoversInterval(owner, next, hash []byte) bool {
	if bytes.Compare(owner, next) < 0 {
		return bytes.Compare(owner, hash) < 0 && bytes.Compare(hash, next) < 0
	}
	return bytes.Compare(hash, owner) > 0 || bytes.Compare(hash, next) < 0
}

// MatchesHash reports whether qnameHash equals ownerHash, i.e. whether this
// NSEC3 RR (owned by ownerHash) matches the name whose hash is qnameHash.
// Both are raw hashes, as produced by NSEC3Hash and carried by
// NextHashedName; ownerHash is the hash the owner name encodes
// (NSEC3HashFromOwnerName), which the RDATA does not itself carry.
func (r RecordNSEC3) MatchesHash(ownerHash, qnameHash []byte) bool {
	return bytes.Equal(ownerHash, qnameHash)
}

// CoversHash reports whether qnameHash falls strictly between ownerHash and
// this NSEC3 RR's NextHashedName in raw-hash order (RFC 5155 Section 8.2),
// i.e. whether this NSEC3 RR proves the non-existence of the name whose hash
// is qnameHash. The wrap-around of the last NSEC3 in the chain is handled;
// the owner hash itself is not covered (that is a match).
func (r RecordNSEC3) CoversHash(ownerHash, qnameHash []byte) bool {
	return nsec3CoversInterval(ownerHash, r.NextHashedName, qnameHash)
}

// Matches reports whether this NSEC3 RR matches name: name is hashed with
// this RR's own HashAlgorithm, Iterations and Salt (NSEC3Hash), owner's first
// label is decoded to the owner hash (NSEC3HashFromOwnerName), and the two
// hashes are compared. An error is returned when the hash algorithm is
// unsupported or owner's first label is not valid base32hex.
func (r RecordNSEC3) Matches(owner, name DomainName) (bool, error) {
	ownerHash, qnameHash, err := r.hashes(owner, name)
	if err != nil {
		return false, err
	}
	return r.MatchesHash(ownerHash, qnameHash), nil
}

// Covers reports whether this NSEC3 RR covers name (proves its
// non-existence): name is hashed with this RR's own parameters and compared
// against the interval (owner hash, NextHashedName). Errors as Matches does.
func (r RecordNSEC3) Covers(owner, name DomainName) (bool, error) {
	ownerHash, qnameHash, err := r.hashes(owner, name)
	if err != nil {
		return false, err
	}
	return r.CoversHash(ownerHash, qnameHash), nil
}

// hashes decodes owner's hash and computes name's hash under this RR's
// parameters, the shared step of Matches and Covers.
func (r RecordNSEC3) hashes(owner, name DomainName) (ownerHash, qnameHash []byte, err error) {
	ownerHash, err = NSEC3HashFromOwnerName(owner)
	if err != nil {
		return nil, nil, err
	}
	qnameHash, err = NSEC3Hash(name, r.HashAlgorithm, r.Iterations, r.Salt)
	if err != nil {
		return nil, nil, err
	}
	return ownerHash, qnameHash, nil
}

// HasType reports whether t is set in this NSEC3 RR's type bit maps, i.e.
// whether the name owning this NSEC3 RR has a record of that type.
func (r RecordNSEC3) HasType(t ResourceType) bool {
	for _, x := range r.Types {
		if x == t {
			return true
		}
	}
	return false
}
