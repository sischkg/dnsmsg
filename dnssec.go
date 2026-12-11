package dnsmsg

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DNSSECKey is a DNSSEC key read from a dnssec-keygen key file.
//
// The .key file holds the public key material (flags, protocol, algorithm and
// public key) which corresponds to a DNSKEY record.  The .private file holds
// the private key material which is used to sign RRsets.
//
// The owner name and the public key material are recorded by the .key file
// only: the BIND .private format has no field for either.  A key read from a
// .private file alone therefore has an empty Name and an empty PublicKey;
// InferDNSSECKeyNameFromFileName recovers the owner name from the file's own
// name, which carries it too, and KeyTag and ToDNSKEY report the missing
// public key material with an error.  ReadDNSSECKeyPair reads both files and
// returns a key with both filled.
type DNSSECKey struct {
	// Name is the domain name the key is for (the owner name of the DNSKEY
	// record).
	//
	// It is the Name line of the key's public half, so ReadKeyFile and
	// ReadDNSSECKeyPair fill it and a key read from a .private file alone
	// has it empty, because the .private file format has no Name field
	// (ParseDNSSECPrivateKeyWithSource).  Use InferDNSSECKeyNameFromFileName
	// on the file's own name to complete such a key.
	Name DomainName
	// Flags are the DNSKEY flags (256 = zone key, 257 = secure entry point).
	Flags uint16
	// Protocol is the security protocol (always 3 for DNSSEC).
	Protocol uint8
	// Algorithm is the DNSSEC algorithm number (RFC 4034 Section 5.1.1).
	Algorithm uint8
	// PublicKey is the public key material.  It is populated when the key is
	// read from a .key file.
	PublicKey []byte
	// PrivateKey is the primary private key material.  It is populated when
	// the key is read from a .private file; its meaning depends on the
	// algorithm (for RSA it is the private exponent, for ECDSA it is the
	// private scalar).
	PrivateKey []byte
	// PrivateParams holds the named private key parameters parsed from a
	// .private file (for example "Modulus", "PrivateExponent", "PrivateKey").
	// It is nil when the key is read from a .key file.
	PrivateParams map[string][]byte
}

// ToDNSKEY converts the key into a RecordDNSKEY suitable for publishing in a
// zone file.  The private key material is not part of the DNSKEY record.
func (k *DNSSECKey) ToDNSKEY() RecordDNSKEY {
	return NewRecordDNSKEY(k.Flags, k.Protocol, k.Algorithm, k.PublicKey)
}

// DNSSECKeyTag computes the key tag of DNSKEY RDATA (RFC 4034 Appendix B,
// RFC 4034 Section 5.1.1).  The rdata argument is the RDATA of a DNSKEY
// record - flags, protocol, algorithm and public key, and nothing else - as
// produced by RecordDNSKEY.CanonicalWireFormat.
//
// The octets are treated as big-endian 16-bit words which are summed; a
// trailing octet that does not form a complete word is the high-order byte
// of the last word.  The carry of that sum is added back in and the low
// 16 bits are returned.
func DNSSECKeyTag(rdata []byte) uint16 {
	var ac uint32
	for i, b := range rdata {
		if i&1 == 0 {
			ac += uint32(b) << 8
		} else {
			ac += uint32(b)
		}
	}
	ac += ac >> 16
	return uint16(ac & 0xffff)
}

// KeyTag returns the key tag of the DNSKEY record, computed over its RDATA
// by DNSSECKeyTag.  This is the value the KeyTag field of an RRSIG made by
// this key carries (RFC 4034 Section 3.1.1), so a verifier can match
// RecordRRSIG.KeyTag to the DNSKEY that produced the signature.
func (r RecordDNSKEY) KeyTag() uint16 {
	return DNSSECKeyTag(r.CanonicalWireFormat())
}

// KeyTag returns the key tag of the DNSKEY record this key corresponds to,
// which is the key tag to pass to SignRRSet and the value the KeyTag field
// of the RRSIGs it creates carries.  An error is returned when the key
// carries no public key material, as a key read from a .private file alone
// does: the tag of such a key would be the sum of the four octets of flags,
// protocol and algorithm, which looks like a key tag but is not one.  The key
// tag dnssec-keygen computed for such a key is the <keytag> field of its
// "K<name>+<algorithm>+<keytag>" file name, which NewDNSSECKeyFileNameFromString
// reads and InferDNSSECKeyNameFromFileName reads the <name> field of; the
// key pair's .key file is the source the tag is computed from.
func (k *DNSSECKey) KeyTag() (uint16, error) {
	if k == nil {
		return 0, fmt.Errorf("DNSSEC key is nil")
	}
	if len(k.PublicKey) == 0 {
		return 0, fmt.Errorf("cannot compute the key tag of DNSSEC key %s: no public key material", k.Name)
	}
	return k.ToDNSKEY().KeyTag(), nil
}

// ReadKeyFile reads a dnssec-keygen .key file and returns the DNSSEC key it
// contains.  The file is expected to contain a DNSKEY record in zone file
// format, for example:
//
//	example.com. IN DNSKEY 256 3 5 <base64-public-key>
//
// Only the first DNSKEY record in the file is returned; comment and blank
// lines are skipped.
func ReadKeyFile(filename string) (*DNSSECKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("cannot read key file %s: %w", filename, err)
	}
	return parseKeyData(data, filename, "key file "+filename)
}

// ReadPrivateKeyFile reads a dnssec-keygen .private file and returns the
// DNSSEC key it contains.  The private key material and parameters are
// populated; the public key is not present in a .private file and is left nil,
// and neither is the owner name: the .private format has no Name field, so
// the returned key's Name is empty even though the file's own name records
// the owner name.  Pass that file name to InferDNSSECKeyNameFromFileName to
// fill key.Name from it, or read the pair with ReadDNSSECKeyPair, which takes
// the owner name from the .key file.
func ReadPrivateKeyFile(filename string) (*DNSSECKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("cannot read private key file %s: %w", filename, err)
	}
	return parsePrivateKeyData(data, filename, "private key file "+filename)
}

// parseKeyData parses the contents of a .key file (or an equivalent byte
// string).  source and desc say where data came from, for error messages:
// source is named bare ("no DNSKEY record found in %s"), desc is the phrase
// that introduces it ("cannot parse %s").  ReadKeyFile passes the file path
// and "key file <path>"; the byte-string API in dnssec_parse.go passes the
// same source label for both.
func parseKeyData(data []byte, source, desc string) (*DNSSECKey, error) {
	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		// Skip zone file directives such as $ORIGIN and $TTL.
		if strings.HasPrefix(line, "$") {
			continue
		}
		key, err := parseKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", desc, err)
		}
		return key, nil
	}
	return nil, fmt.Errorf("no DNSKEY record found in %s", source)
}

// parseKeyLine parses a single DNSKEY record line from a .key file.
//
// Format: <name> IN DNSKEY <flags> <protocol> <algorithm> <base64-public-key>
//
// The base64 public key may be split into space separated chunks, which is what
// dnssec-keygen does for keys whose material is longer than one line.
func parseKeyLine(line string) (*DNSSECKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 7 {
		return nil, fmt.Errorf("invalid DNSKEY key line %q: expected at least 7 fields", line)
	}
	if fields[1] != "IN" {
		return nil, fmt.Errorf("invalid DNSKEY key line %q: expected class IN", line)
	}
	if fields[2] != "DNSKEY" {
		return nil, fmt.Errorf("invalid DNSKEY key line %q: expected type DNSKEY", line)
	}

	name, err := NewDomainNameFromString(fields[0])
	if err != nil {
		return nil, fmt.Errorf("invalid DNSKEY name %q: %w", fields[0], err)
	}

	flags, err := strconvParseUint16(fields[3], "flags")
	if err != nil {
		return nil, err
	}

	protocol, err := strconvParseUint8(fields[4], "protocol")
	if err != nil {
		return nil, err
	}

	algorithm, err := strconvParseUint8(fields[5], "algorithm")
	if err != nil {
		return nil, err
	}

	// dnssec-keygen wraps long public keys into space separated chunks, so the
	// public key material is every field that follows the algorithm.
	encodedPublicKey := strings.Join(fields[6:], "")
	publicKey, err := decodeBase64(encodedPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid DNSKEY public key %q: %w", encodedPublicKey, err)
	}

	return &DNSSECKey{
		Name:      name,
		Flags:     flags,
		Protocol:  protocol,
		Algorithm: algorithm,
		PublicKey: publicKey,
	}, nil
}

// parsePrivateKeyData parses the contents of a dnssec-keygen .private file
// (Private-key-format v1.3).  source and desc describe where data came for
// error messages, the same way parseKeyData uses them: ReadPrivateKeyFile
// passes the file path and "private key file <path>", the byte-string API in
// dnssec_parse.go passes the same source label for both.
func parsePrivateKeyData(data []byte, source, desc string) (*DNSSECKey, error) {
	key := &DNSSECKey{
		PrivateParams: make(map[string][]byte),
	}

	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}

		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)

		switch strings.ToLower(name) {
		case "private-key-format":
			// Informational only.
		case "algorithm":
			alg, err := parsePrivateAlgorithm(value)
			if err != nil {
				return nil, fmt.Errorf("cannot parse %s: %w", desc, err)
			}
			key.Algorithm = alg
		case "created", "publish", "activate":
			// Timestamps are informational only.
		default:
			// Any other line is a named private key parameter carrying
			// base64-encoded material.
			decoded, err := decodeBase64(value)
			if err != nil {
				return nil, fmt.Errorf("cannot decode private key parameter %q in %s: %w", name, source, err)
			}
			key.PrivateParams[name] = decoded
			if strings.EqualFold(name, "privatekey") || strings.EqualFold(name, "privateexponent") {
				key.PrivateKey = decoded
			}
		}
	}

	if key.Algorithm == 0 {
		return nil, fmt.Errorf("no algorithm found in %s", desc)
	}
	return key, nil
}

// parsePrivateAlgorithm parses the "Algorithm: N (name)" line of a .private
// file and returns the algorithm number.
func parsePrivateAlgorithm(value string) (uint8, error) {
	// Value is like "5 (RSASHA1)" or just "5".
	parts := strings.Fields(value)
	if len(parts) == 0 {
		return 0, fmt.Errorf("empty algorithm value %q", value)
	}
	alg, err := strconv.ParseUint(parts[0], 10, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid algorithm number %q: %w", parts[0], err)
	}
	return uint8(alg), nil
}

// strconvParseUint16 parses a decimal string into a uint16.
func strconvParseUint16(s, field string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", field, s, err)
	}
	return uint16(n), nil
}

// strconvParseUint8 parses a decimal string into a uint8.
func strconvParseUint8(s, field string) (uint8, error) {
	n, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", field, s, err)
	}
	return uint8(n), nil
}

// DNSSECAlgorithm is a DNSSEC algorithm number, as it appears in the
// Algorithm field of a DNSKEY record, the Algorithm field of an RRSIG
// record, the "Algorithm:" line of a .private key file, and the
// <algorithm> field of a dnssec-keygen file name (RFC 4034 Section 5.1.1,
// RFC 5702, RFC 6605, RFC 8078, RFC 8624, IANA "DNSSEC Algorithm
// Numbers").
//
// It is a distinct type only so that the algorithm names are written down
// once with String; every DNSSEC field of this library keeps holding a
// plain uint8, and the constants convert to it without a cast being needed
// at the call site of a function that takes one.
type DNSSECAlgorithm uint8

const (
	// DNSSECAlgorithmRSAMD5 is algorithm 1, RSA/MD5 (RFC 2535).  Named for
	// completeness: this library does not sign with it.
	DNSSECAlgorithmRSAMD5 DNSSECAlgorithm = 1
	// DNSSECAlgorithmDH is algorithm 2, Diffie-Hellman key agreement
	// (RFC 2535), which has no private key to sign with.
	DNSSECAlgorithmDH DNSSECAlgorithm = 2
	// DNSSECAlgorithmDSA is algorithm 3, DSA/SHA1 (RFC 2535).
	DNSSECAlgorithmDSA DNSSECAlgorithm = 3
	// DNSSECAlgorithmECC is algorithm 4, ECC (RFC 2535), which the registry
	// names but no format defines.
	DNSSECAlgorithmECC DNSSECAlgorithm = 4
	// DNSSECAlgorithmRSASHA1 is algorithm 5, RSA/SHA-1 (RFC 3110).
	DNSSECAlgorithmRSASHA1 DNSSECAlgorithm = 5
	// DNSSECAlgorithmDSANSEC3SHA1 is algorithm 6, DSA-NSEC3-SHA1 (RFC 5155).
	DNSSECAlgorithmDSANSEC3SHA1 DNSSECAlgorithm = 6
	// DNSSECAlgorithmRSASHA1NSEC3SHA1 is algorithm 7, RSASHA1-NSEC3-SHA1
	// (RFC 5155).
	DNSSECAlgorithmRSASHA1NSEC3SHA1 DNSSECAlgorithm = 7
	// DNSSECAlgorithmRSASHA256 is algorithm 8, RSA/SHA-256 (RFC 5702).
	DNSSECAlgorithmRSASHA256 DNSSECAlgorithm = 8
	// DNSSECAlgorithmRSASHA512 is algorithm 10, RSA/SHA-512 (RFC 5702).
	DNSSECAlgorithmRSASHA512 DNSSECAlgorithm = 10
	// DNSSECAlgorithmECCGOST is algorithm 12, ECC/GOST (RFC 5702).
	DNSSECAlgorithmECCGOST DNSSECAlgorithm = 12
	// DNSSECAlgorithmECDSAP256SHA256 is algorithm 13, ECDSA with a
	// P-256 curve (RFC 6605).
	DNSSECAlgorithmECDSAP256SHA256 DNSSECAlgorithm = 13
	// DNSSECAlgorithmECDSAP384SHA384 is algorithm 14, ECDSA with a P-384
	// curve (RFC 6605).
	DNSSECAlgorithmECDSAP384SHA384 DNSSECAlgorithm = 14
	// DNSSECAlgorithmED25519 is algorithm 15, Ed25519 (RFC 8078).
	DNSSECAlgorithmED25519 DNSSECAlgorithm = 15
	// DNSSECAlgorithmED448 is algorithm 16, Ed448 (RFC 8078).
	DNSSECAlgorithmED448 DNSSECAlgorithm = 16
)

// String returns the algorithm's name: the spelling "dnssec-keygen -a" and
// the BIND configuration accept for it (NSEC3RSASHA1 for algorithm 7,
// NSEC3DSA for algorithm 6), which is what a caller that builds a
// "K<name>.+<algorithm>.+<keytag>" file name or names a key for a tool
// needs.  An algorithm number that is not one of the constants is reported
// as "ALGORITHM<digits>", in the form ResourceType and ResourceClass
// report an unregistered number.
func (a DNSSECAlgorithm) String() string {
	switch a {
	case DNSSECAlgorithmRSAMD5:
		return "RSAMD5"
	case DNSSECAlgorithmDH:
		return "DH"
	case DNSSECAlgorithmDSA:
		return "DSA"
	case DNSSECAlgorithmECC:
		return "ECC"
	case DNSSECAlgorithmRSASHA1:
		return "RSASHA1"
	case DNSSECAlgorithmDSANSEC3SHA1:
		return "NSEC3DSA"
	case DNSSECAlgorithmRSASHA1NSEC3SHA1:
		return "NSEC3RSASHA1"
	case DNSSECAlgorithmRSASHA256:
		return "RSASHA256"
	case DNSSECAlgorithmRSASHA512:
		return "RSASHA512"
	case DNSSECAlgorithmECCGOST:
		return "ECC-GOST"
	case DNSSECAlgorithmECDSAP256SHA256:
		return "ECDSAP256SHA256"
	case DNSSECAlgorithmECDSAP384SHA384:
		return "ECDSAP384SHA384"
	case DNSSECAlgorithmED25519:
		return "ED25519"
	case DNSSECAlgorithmED448:
		return "ED448"
	}
	return fmt.Sprintf("ALGORITHM%d", uint8(a))
}

// dnssecAlgorithmHash returns the hash function used by the given DNSSEC
// algorithm number (RFC 4034 Section 5.1.1, RFC 5702, RFC 6605,
// RFC 8078, RFC 8624).  Zero (crypto.Hash(0)) is returned for algorithms
// which do not pre-hash (for example Ed25519).  ok is false for algorithms
// this implementation does not know how to sign with.
func dnssecAlgorithmHash(algorithm uint8) (crypto.Hash, bool) {
	switch algorithm {
	case 5: // RSASHA1
		return crypto.SHA1, true
	case 7: // RSASHA1-NSEC3-SHA1
		return crypto.SHA1, true
	case 8: // RSASHA256
		return crypto.SHA256, true
	case 10: // RSASHA512
		return crypto.SHA512, true
	case 12: // ECC-GOST (not supported)
		return 0, false
	case 13: // ECDSAP256SHA256
		return crypto.SHA256, true
	case 14: // ECDSAP384SHA384
		return crypto.SHA384, true
	case 15: // ED25519
		return 0, true
	default:
		return 0, false
	}
}

// SupportedDNSSECAlgorithms returns the list of DNSSEC algorithm numbers this
// implementation can sign with, in ascending numeric order.  All returned
// algorithms are accepted by dnssecAlgorithmHash and SignRRSet.
func SupportedDNSSECAlgorithms() []uint8 {
	algs := []uint8{5, 7, 8, 10, 13, 14, 15}
	sort.Slice(algs, func(i, j int) bool {
		return algs[i] < algs[j]
	})
	return algs
}

// labelCount returns the number of labels in the domain name, excluding the
// terminating root label.  For example "www.example.com." has 3 labels and
// the root domain "." has 0 labels.
func labelCount(name DomainName) int {
	// DomainName はルートラベルを終端ラベルとして保持する。
	n := len(name.labels)
	if n > 0 {
		n-- // 終端のルートラベルを除外
	}
	return n
}

// DNSSECSignOptions describes how an RRSet is signed to produce an RRSIG
// record (RFC 4034 Section 5.3).
type DNSSECSignOptions struct {
	// Inception is the signature inception time (Unix seconds).  The zero
	// value means the current time.
	Inception uint32
	// Expiration is the signature expiration time (Unix seconds).  The zero
	// value means no expiration (the signature is valid indefinitely).
	Expiration uint32
	// KeyTag is the DNSKEY key tag of the signing key.
	KeyTag uint16
	// SignerName is the name of the signing key (the owner name of the
	// DNSKEY record).  The zero value means the root domain name.
	SignerName DomainName
}

// inceptionTime returns the inception time to use.  Zero means now.
func (o *DNSSECSignOptions) inceptionTime() uint32 {
	if o != nil && o.Inception != 0 {
		return o.Inception
	}
	return uint32(time.Now().UTC().Unix())
}

// expirationTime returns the expiration time to use.  Zero means no
// expiration.
func (o *DNSSECSignOptions) expirationTime() uint32 {
	if o != nil {
		return o.Expiration
	}
	return 0
}

// keyTag returns the key tag to use.
func (o *DNSSECSignOptions) keyTag() uint16 {
	if o != nil {
		return o.KeyTag
	}
	return 0
}

// signerName returns the signer name to use.  Zero means the root domain.
func (o *DNSSECSignOptions) signerName() DomainName {
	if o != nil && !o.SignerName.IsRoot() {
		return o.SignerName
	}
	return NewRootDomainName()
}

// SignRRSet signs the RRSet with the given private key and returns an
// RRSIG record covering the RRSet.  The signature is computed over the
// canonical wire format of the RRSet (RFC 4034 Section 6.2).
//
// signer is a crypto.Signer implementing the private key operation.  The
// algorithm parameter is the DNSSEC algorithm number (for example 8 for
// RSASHA256, 13 for ECDSAP256SHA256).  keyTag is the DNSKEY key tag of the
// signing key, and signerName is the owner name of the DNSKEY record.
//
// The returned RRSIG has TypeCovered set to rs.Type, Algorithm set to the
// given algorithm, Labels set to the label count of rs.Name (RFC 4034
// Section 3.1.3: the terminating root label and the leftmost wildcard label
// of a wildcard domain name such as *.example.com are not counted), OrigTTL
// set to rs.TTL, and Signature set to the signature bytes.
func SignRRSet(rs *RRSet, signer crypto.Signer, algorithm uint8, keyTag uint16, signerName DomainName, inception, expiration uint32) (*RecordRRSIG, error) {
	if rs == nil {
		return nil, fmt.Errorf("RRSet is nil")
	}
	if signer == nil {
		return nil, fmt.Errorf("signer is nil")
	}

	labels := uint8(labelCount(rs.Name))
	if isWildcardDomainName(rs.Name) {
		// The leftmost wildcard label is part of the owner name in the zone
		// but is not counted by the Labels field (RFC 4034 Section 3.1.3).
		labels--
	}

	// Build the RRSIG with an empty signature first: the data signed is the
	// RRSIG RDATA (without the signature) followed by the canonical RRset
	// (RFC 4034 Section 3.1.8.1), so the RRSIG fields are needed before the
	// signature is computed.
	rrsig := NewRecordRRSIG(
		uint16(rs.Type),
		algorithm,
		labels,
		rs.TTL,
		expiration,
		inception,
		keyTag,
		signerName,
		nil,
	)

	signData, opts, err := dnssecSignData(&rrsig, rs, algorithm)
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(rand.Reader, signData, opts)
	if err != nil {
		return nil, fmt.Errorf("cannot sign RRSet: %w", err)
	}
	rrsig.Signature = signature
	return &rrsig, nil
}

// appendRRSIGRDataForSigning appends the RRSIG RDATA fields that precede the
// RRset in the signed data (RFC 4034 Section 3.1.8.1): every RDATA field of
// the RRSIG except the signature itself, with the signer's name in canonical
// (uncompressed, lower-case) form.
func appendRRSIGRDataForSigning(w *WireFormat, rrsig *RecordRRSIG) {
	w.AppendUInt16(rrsig.TypeCovered)
	w.AppendUInt8(rrsig.Algorithm)
	w.AppendUInt8(rrsig.Labels)
	w.AppendUInt32(rrsig.OrigTTL)
	w.AppendUInt32(rrsig.Expiration)
	w.AppendUInt32(rrsig.Inception)
	w.AppendUInt16(rrsig.KeyTag)
	w.AppendCanonicalDomainName(rrsig.SignersName)
}

// dnssecSignData returns the data that is signed for the given algorithm and
// the crypto.SignerOpts to pass to crypto.Signer.Sign.  The signed data is
// the RRSIG RDATA without its signature, followed by the canonical form of
// the RRset (RFC 4034 Section 3.1.8.1): each RR as NAME | TYPE | CLASS |
// Original TTL | RDLENGTH | RDATA (Section 6.2), the records in canonical
// RDATA order (Section 6.3).  It is hashed with the algorithm's hash function
// when the algorithm pre-hashes (RFC 4034 Section 5.1.1); for algorithms
// which do not pre-hash (for example Ed25519) the data itself is returned and
// opts is crypto.Hash(0), which crypto/ed25519 requires in place of nil.
func dnssecSignData(rrsig *RecordRRSIG, rs *RRSet, algorithm uint8) (signData []byte, opts crypto.SignerOpts, err error) {
	hash, ok := dnssecAlgorithmHash(algorithm)
	if !ok {
		return nil, nil, fmt.Errorf("unsupported DNSSEC algorithm %d", algorithm)
	}

	w := new(WireFormat)
	appendRRSIGRDataForSigning(w, rrsig)
	// The RR's TTL is replaced by the RRSIG's Original TTL in the canonical
	// form (RFC 4034 Section 6.2), independent of the RRset's current TTL.
	rs.appendCanonicalRecords(w, rrsig.OrigTTL)
	data := []byte(*w)

	if hash != 0 {
		opts = hash
		// crypto/rsa と crypto/ecdsa の Sign は crypto.SHA256 などの
		// crypto.SignerOpts を受け取ると、データを「すでにハッシュ済み」
		// とみなす。そのため、ここでデータをハッシュしてから渡す。
		h := hash.New()
		h.Write(data)
		signData = h.Sum(nil)
	} else {
		// Ed25519 などハッシュを指定しないアルゴリズムでは生データを渡す。
		// opts は nil ではなく crypto.Hash(0) でなければならない
		// （crypto/ed25519 の Sign は opts.Hash() を参照する）。
		signData = data
		opts = crypto.Hash(0)
	}
	return signData, opts, nil
}

// signerNameCovers reports whether signerName is the name of the zone
// containing ownerName: it equals the owner name or one of its parent
// domains (RFC 4034 Section 3.1.8.1).  Comparison is case insensitive.  The
// root domain name covers every name, because DNSSECSignOptions uses the
// root name when no signer name is given.
func signerNameCovers(signerName, ownerName DomainName) bool {
	if signerName.IsRoot() {
		return true
	}
	for _, parent := range ownerName.ParentDomainNames() {
		if parent.Equal(signerName) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Wildcard-expanded owner names (RFC 4035 Section 5.3.4)
// ---------------------------------------------------------------------------

// isWildcardDomainName reports whether the leftmost label of name is the
// wildcard label "*".  The owner name of an RRset created as a result of
// wildcard expansion is such a domain name in the zone, while the
// wildcard-expanded name a validator verifies is not.
func isWildcardDomainName(name DomainName) bool {
	if len(name.labels) < 2 {
		return false
	}
	return string(name.labels[0].data) == "*"
}

// wildcardExpandedName reconstructs the original owner name of an RRset that
// was created as a result of wildcard expansion, following the pseudocode of
// RFC 4035 Section 5.3.2: the original owner name is the wildcard label
// followed by the rightmost rrsigLabels labels of fqdn, the name the
// validator is asked to verify.  rrsigLabels is the Labels field of the
// covering RRSIG RR, which counts the labels of the wildcard pattern without
// the wildcard label itself (RFC 4034 Section 3.1.3).
//
//   - rrsigLabels equal to the number of labels in fqdn: no wildcard
//     expansion took place, and fqdn is returned unchanged.
//   - rrsigLabels smaller than that number: the RRset and its covering RRSIG
//     were created as a result of wildcard expansion, and the wildcard
//     pattern they were expanded from is returned.
//   - rrsigLabels greater than that number: the RRSIG MUST NOT be used
//     (RFC 4035 Section 5.3.2), which is reported as an error.
func wildcardExpandedName(fqdn DomainName, rrsigLabels uint8) (DomainName, error) {
	fqdnLabels := labelCount(fqdn)
	if int(rrsigLabels) > fqdnLabels {
		return DomainName{}, fmt.Errorf(
			"RRSIG Labels field %d is greater than the %d labels in %s: the RRSIG MUST NOT be used",
			rrsigLabels, fqdnLabels, fqdn.String())
	}
	labels := make([]Label, 0, fqdnLabels+1)
	// The leftmost wildcard label (RFC 1034 Section 4.3.3) replaces the
	// labels the wildcard pattern stands for.
	labels = append(labels, Label{data: []byte("*")})
	labels = append(labels, fqdn.labels[fqdnLabels-int(rrsigLabels):]...)
	return NewDomainNameFromLabel(labels)
}

// VerifyRRSet verifies that rrsig is a valid signature over rs produced by
// the private key corresponding to pubkey (RFC 4034 Section 3.1).
//
// The signed data is reconstructed exactly as SignRRSet produces it, per
// RFC 4034 Section 3.1.8.1: the RRSIG RDATA without its signature, followed
// by the RRset in canonical form (each RR as NAME | TYPE | CLASS | Original
// TTL | RDLENGTH | RDATA, RFC 4034 Section 6.2, in canonical RDATA order,
// Section 6.3), hashed with the hash function of the RRSIG's algorithm.  The
// RR's TTL in the canonical form is the RRSIG's Original TTL, so a signature
// verifies regardless of the RRset's current TTL.  Because the signed data
// is the one RFC 4034 defines, signatures this package produces verify with
// other validators (for example delv and BIND) and vice versa.
//
// In addition to the cryptographic check, VerifyRRSet enforces the
// consistency requirements of RFC 4034 Section 3.1.8.1: the Type Covered
// field must equal the RRSet type, the Labels field must not exceed the
// label count of the owner name, and the Signer's Name must be the owner
// name or one of its parent domains (the root name is accepted for any
// name).
//
// An RRset whose owner name has more labels than the Labels field of its
// covering RRSIG was created as a result of wildcard expansion (RFC 4035
// Section 5.3.4).  For such an RRset the signature covers the RRset under the
// wildcard owner name it was expanded from, because a wildcard RRset is
// signed in the zone under its unexpanded name (RFC 4034 Section 6.2).
// VerifyRRSet reconstructs that original owner name following the pseudocode
// of RFC 4035 Section 5.3.2 - the wildcard label followed by the rightmost
// Labels labels of the owner name, so www.example.com with a Labels field of
// 2 becomes *.example.com - and verifies the signature over the RRset with
// that owner name and the RRSIG's Original TTL.  An RRset whose owner name is
// a wildcard domain name itself, such as *.example.com with a Labels field of
// 2, is verified under that name unchanged.
//
// The signature validity period is checked against now: the signature is
// rejected when now is before the Inception field or after the Expiration
// field.  An Expiration field of zero means no expiration, matching
// DNSSECSignOptions.  A zero time.Time skips the validity period check.
//
// pubkey is the public key corresponding to the signing key: *rsa.PublicKey
// for RSA algorithms (5, 7, 8, 10), *ecdsa.PublicKey for ECDSA algorithms
// (13, 14) and ed25519.PublicKey for Ed25519 (15).  Use
// NewDNSSECPublicKey to convert DNSKEY public key material, or
// VerifyRRSetWithDNSKEY to verify directly against a DNSKEY record.
func VerifyRRSet(rs *RRSet, rrsig *RecordRRSIG, pubkey crypto.PublicKey, now time.Time) error {
	if rs == nil {
		return fmt.Errorf("RRSet is nil")
	}
	if rrsig == nil {
		return fmt.Errorf("RRSIG is nil")
	}
	if pubkey == nil {
		return fmt.Errorf("public key is nil")
	}

	if rrsig.TypeCovered != uint16(rs.Type) {
		return fmt.Errorf("RRSIG Type Covered is %d, RRSet type is %d", rrsig.TypeCovered, uint16(rs.Type))
	}
	if int(rrsig.Labels) > labelCount(rs.Name) {
		return fmt.Errorf("RRSIG Labels is %d, exceeds label count %d of %s", rrsig.Labels, labelCount(rs.Name), rs.Name.String())
	}
	if !signerNameCovers(rrsig.SignersName, rs.Name) {
		return fmt.Errorf("RRSIG Signer's Name %s does not cover owner name %s", rrsig.SignersName.String(), rs.Name.String())
	}

	if !now.IsZero() {
		t := now.UTC().Unix()
		if t < int64(rrsig.Inception) {
			return fmt.Errorf("RRSIG inception time %d is after verification time %d", rrsig.Inception, t)
		}
		if rrsig.Expiration != 0 && t > int64(rrsig.Expiration) {
			return fmt.Errorf("RRSIG expired at %d, verification time is %d", rrsig.Expiration, t)
		}
	}

	// An owner name with more labels than the Labels field of the covering
	// RRSIG means the RRset and its RRSIG were created as a result of
	// wildcard expansion (RFC 4035 Section 5.3.4).  Verify the signature over
	// the RRset with the original wildcard owner name instead (RFC 4035
	// Section 5.3.2).
	signed := rs
	if int(rrsig.Labels) < labelCount(rs.Name) {
		original, err := wildcardExpandedName(rs.Name, rrsig.Labels)
		if err != nil {
			return err
		}
		signed = &RRSet{
			Name:  original,
			Class: rs.Class,
			Type:  rs.Type,
			TTL:   rrsig.OrigTTL,
			RData: rs.RData,
		}
	}

	signData, _, err := dnssecSignData(rrsig, signed, rrsig.Algorithm)
	if err != nil {
		return err
	}
	return verifyDNSSECSignature(rrsig.Algorithm, pubkey, signData, rrsig.Signature)
}

// verifyDNSSECSignature checks a DNSSEC signature produced by SignRRSet
// against the given public key.  signData is the value dnssecSignData
// returns for the algorithm: the hash digest for algorithms which
// pre-hash, the raw signed data for algorithms which do not (Ed25519).
func verifyDNSSECSignature(algorithm uint8, pubkey crypto.PublicKey, signData, signature []byte) error {
	hash, ok := dnssecAlgorithmHash(algorithm)
	if !ok {
		return fmt.Errorf("unsupported DNSSEC algorithm %d for verification", algorithm)
	}

	switch algorithm {
	case 5, 7, 8, 10: // RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512
		pub, ok := pubkey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %d requires an *rsa.PublicKey", algorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, hash, signData, signature); err != nil {
			return fmt.Errorf("RSA signature does not match: %w", err)
		}
		return nil

	case 13, 14: // ECDSAP256SHA256, ECDSAP384SHA384
		pub, ok := pubkey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %d requires an *ecdsa.PublicKey", algorithm)
		}
		// crypto/ecdsa の Sign は署名を ASN.1 DER（SEQUENCE of INTEGER）で
		// 返すため、同じ形式で復号して検証する。
		var ecdsaSig struct {
			R *big.Int
			S *big.Int
		}
		if _, err := asn1.Unmarshal(signature, &ecdsaSig); err != nil {
			return fmt.Errorf("cannot parse ECDSA signature: %w", err)
		}
		if !ecdsa.Verify(pub, signData, ecdsaSig.R, ecdsaSig.S) {
			return fmt.Errorf("ECDSA signature does not match")
		}
		return nil

	case 15: // ED25519
		pub, ok := pubkey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %d requires an ed25519.PublicKey", algorithm)
		}
		if !ed25519.Verify(pub, signData, signature) {
			return fmt.Errorf("Ed25519 signature does not match")
		}
		return nil
	}

	return fmt.Errorf("unsupported DNSSEC algorithm %d for verification", algorithm)
}

// NewDNSSECSigner converts the private key material of a DNSSEC key, as read
// from a .private file by ReadPrivateKeyFile, into the crypto.Signer to pass
// to SignRRSet: *rsa.PrivateKey for the RSA algorithms, *ecdsa.PrivateKey on
// P-256 or P-384 for the ECDSA algorithms and ed25519.PrivateKey for
// Ed25519.  The signer carries no hashing wrapper: SignRRSet hashes the
// canonical RRset itself and passes the matching crypto.SignerOpts.
//
// The named private key parameters are those dnssec-keygen writes (RFC 4034
// Appendix D): "Modulus", "PublicExponent", "PrivateExponent", "Prime1" and
// "Prime2" for RSA, and a single "PrivateKey" private scalar for ECDSA and
// Ed25519.  ReadPrivateKeyFile mirrors "PrivateExponent" and the "PrivateKey"
// scalar into DNSSECKey.PrivateKey, so either spelling is accepted; the RSA
// primes are only read from the named parameters, because a single byte string
// cannot hold two integers.  A key read from a .key file alone carries
// no private material and is rejected, as are algorithm numbers this package
// cannot sign with (see SupportedDNSSECAlgorithms), private parameters of the
// wrong length, and private material which does not correspond to the public
// key the key also carries.
//
// The errors name the key by key.Name, which ReadPrivateKeyFile leaves empty
// because a .private file does not declare the owner name (see DNSSECKey).  A
// caller that wants a rejected key named in its own error messages sets that
// name from the file name with InferDNSSECKeyNameFromFileName before calling
// this; the signer, and every decision this function makes, is unaffected by
// it.
func NewDNSSECSigner(key *DNSSECKey) (crypto.Signer, error) {
	if key == nil {
		return nil, fmt.Errorf("DNSSEC key is nil")
	}
	if len(key.PrivateKey) == 0 && len(key.PrivateParams) == 0 {
		return nil, fmt.Errorf("DNSSEC key %s has no private key material: read the .private file", key.Name)
	}

	switch key.Algorithm {
	case 5, 7, 8, 10: // RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512
		return dnssecRSASigner(key)
	case 13, 14: // ECDSAP256SHA256, ECDSAP384SHA384
		curve := elliptic.P256()
		if key.Algorithm == 14 {
			curve = elliptic.P384()
		}
		return dnssecECDSASigner(key, curve)
	case 15: // ED25519
		return dnssecEd25519Signer(key)
	}

	return nil, fmt.Errorf("unsupported DNSSEC algorithm %d for signing", key.Algorithm)
}

// dnssecRSASigner builds an *rsa.PrivateKey from the RSA private key
// parameters of a .private file (RFC 4034 Appendix D).
func dnssecRSASigner(key *DNSSECKey) (*rsa.PrivateKey, error) {
	var (
		modulus         = dnssecPrivateKeyParam(key, "Modulus")
		publicExponent  = dnssecPrivateKeyParam(key, "PublicExponent")
		privateExponent = dnssecPrivateKeyParam(key, "PrivateExponent")
		prime1          = dnssecPrivateKeyParam(key, "Prime1")
		prime2          = dnssecPrivateKeyParam(key, "Prime2")
	)
	for _, param := range []struct {
		name  string
		value []byte
	}{
		{"Modulus", modulus},
		{"PublicExponent", publicExponent},
		{"PrivateExponent", privateExponent},
	} {
		if len(param.value) == 0 {
			return nil, fmt.Errorf("DNSSEC key %s has no RSA private key parameter %q", key.Name, param.name)
		}
	}
	if (len(prime1) == 0) != (len(prime2) == 0) {
		return nil, fmt.Errorf("DNSSEC key %s has no RSA private key parameter %q", key.Name, "Prime1 and Prime2")
	}

	e := new(big.Int).SetBytes(publicExponent)
	if e.Cmp(big.NewInt(2)) < 0 || e.BitLen() > 31 {
		// The same range rsa.checkPub applies, so that a key which cannot be used
		// is reported here rather than from inside a signature.
		return nil, fmt.Errorf("invalid RSA public exponent in DNSSEC key %s: it must be at least 2 and less than 2^31", key.Name)
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).SetBytes(modulus),
			E: int(e.Int64()),
		},
		D: new(big.Int).SetBytes(privateExponent),
	}

	if len(prime1) > 0 {
		priv.Primes = []*big.Int{new(big.Int).SetBytes(prime1), new(big.Int).SetBytes(prime2)}
		// "Exponent1", "Exponent2" and "Coefficient" are the same values
		// rsa.PrivateKey.Precompute derives from the primes and D, so they are not
		// read: Precompute stops as soon as it finds a CRT value already set, and
		// deriving them here keeps a wrong value in a file from being trusted.
		if err := priv.Validate(); err != nil {
			return nil, fmt.Errorf("invalid RSA private key in DNSSEC key %s: %w", key.Name, err)
		}
		// SignRRSet signs with this key many times over; the CRT values are worth
		// computing once here.  Precompute comes after Validate because it trusts
		// what it is given.
		priv.Precompute()
	} else if err := checkDNSSECRSAKeyWithoutPrimes(priv); err != nil {
		// rsa.Validate compares N with the product of Primes, so a key that
		// carries no primes fails it even when N, E and D are consistent.  Check
		// the three numbers against each other instead; rsa.PrivateKey.Sign then
		// takes its general path, which only needs N, E and D.
		return nil, fmt.Errorf("invalid RSA private key in DNSSEC key %s: %s", key.Name, err)
	}

	if err := dnssecPublicKeyMatches(key, &priv.PublicKey); err != nil {
		return nil, err
	}
	return priv, nil
}

// checkDNSSECRSAKeyWithoutPrimes reports whether the modulus, public exponent and
// private exponent of an RSA key are usable on their own, without the prime
// factors: the range checks crypto/rsa applies to a public key, an odd modulus
// (rsa builds a bigmod.Modulus from it when signing, which rejects an even one),
// plus a private exponent which is neither 0 nor as large as the modulus.  The
// public exponent is already known to be at least 2 and below 2^31 when this is
// called, so only its size relative to the modulus is checked here.
func checkDNSSECRSAKeyWithoutPrimes(priv *rsa.PrivateKey) error {
	if priv.N == nil || priv.N.Cmp(big.NewInt(2)) < 0 {
		return fmt.Errorf("the modulus must be at least 3")
	}
	if priv.N.Bit(0) == 0 {
		return fmt.Errorf("the modulus must be odd")
	}
	if big.NewInt(int64(priv.E)).Cmp(priv.N) >= 0 {
		return fmt.Errorf("the public exponent must be smaller than the modulus")
	}
	if priv.D.Sign() <= 0 || priv.D.Cmp(priv.N) >= 0 {
		return fmt.Errorf("the private exponent must be greater than 0 and smaller than the modulus")
	}
	return nil
}

// dnssecECDSASigner builds an *ecdsa.PrivateKey from the private scalar a
// .private file carries for the given curve, and derives the public point
// from it (RFC 6605).
func dnssecECDSASigner(key *DNSSECKey, curve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	scalar := dnssecPrivateKeyParam(key, "PrivateKey", "PrivateScalar")
	size := (curve.Params().N.BitLen() + 7) / 8
	if len(scalar) == 0 {
		return nil, fmt.Errorf("DNSSEC key %s has no ECDSA private key parameter %q", key.Name, "PrivateKey")
	}
	// dnssec-keygen encodes the private scalar as the base64 of the big-endian
	// integer, so a scalar whose high octets are zero is written shorter than
	// the curve's octet size (about one key in 256 for P-256).  Left-pad such
	// a scalar to the fixed size rather than rejecting it; only a scalar
	// longer than the curve size is malformed.
	if len(scalar) > size {
		return nil, fmt.Errorf("invalid ECDSA private key in DNSSEC key %s: the private scalar must be at most %d octets, got %d", key.Name, size, len(scalar))
	}
	if len(scalar) < size {
		padded := make([]byte, size)
		copy(padded[size-len(scalar):], scalar)
		scalar = padded
	}

	d := new(big.Int).SetBytes(scalar)
	if d.Sign() == 0 || d.Cmp(curve.Params().N) >= 0 {
		return nil, fmt.Errorf("invalid ECDSA private scalar in DNSSEC key %s: it must be greater than 0 and less than the curve order", key.Name)
	}

	x, y := curve.ScalarBaseMult(scalar)
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         d,
	}
	if err := dnssecPublicKeyMatches(key, &priv.PublicKey); err != nil {
		return nil, err
	}
	return priv, nil
}

// dnssecEd25519Signer builds an ed25519.PrivateKey from the 32-octet seed a
// .private file carries (RFC 8080).
func dnssecEd25519Signer(key *DNSSECKey) (ed25519.PrivateKey, error) {
	seed := dnssecPrivateKeyParam(key, "PrivateKey")
	if len(seed) == 0 {
		return nil, fmt.Errorf("DNSSEC key %s has no Ed25519 private key parameter %q", key.Name, "PrivateKey")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid Ed25519 private key in DNSSEC key %s: the seed must be %d octets, got %d", key.Name, ed25519.SeedSize, len(seed))
	}

	priv := ed25519.NewKeyFromSeed(seed)
	if err := dnssecPublicKeyMatches(key, priv.Public()); err != nil {
		return nil, err
	}
	return priv, nil
}

// dnssecPrivateKeyParam returns the decoded octets of the first named private
// key parameter it finds in a DNSSEC key.  Parameter names are matched
// case-insensitively because the spelling of the ECDSA and Ed25519 private
// scalar varies between versions of BIND ("PrivateKey" and "Privatekey").
// When no name matches, DNSSECKey.PrivateKey is returned: ReadPrivateKeyFile
// mirrors the private exponent and the private scalar there, and a hand-built
// key may carry its material there alone.
func dnssecPrivateKeyParam(key *DNSSECKey, names ...string) []byte {
	for _, name := range names {
		for stored, value := range key.PrivateParams {
			if strings.EqualFold(stored, name) {
				return value
			}
		}
	}
	return key.PrivateKey
}

// dnssecPublicKeyMatches reports whether the public key derived from private
// key material is the public key the DNSSEC key also carries, which is the
// public key of the DNSKEY record its .key file holds.  A key with no public
// key material (one read from a .private file alone) matches anything: there
// is nothing to compare against.
func dnssecPublicKeyMatches(key *DNSSECKey, derived crypto.PublicKey) error {
	if len(key.PublicKey) == 0 {
		return nil
	}

	switch want := derived.(type) {
	case *rsa.PublicKey:
		have, err := rsaPublicKeyFromDNSKEY(key.PublicKey)
		if err != nil {
			return fmt.Errorf("DNSSEC key %s: %w", key.Name, err)
		}
		if have.N.Cmp(want.N) != 0 || have.E != want.E {
			return fmt.Errorf("DNSSEC key %s: its private key does not match its DNSKEY public key", key.Name)
		}
		return nil

	case *ecdsa.PublicKey:
		have, err := ecdsaPublicKeyFromDNSKEY(key.PublicKey, want.Curve)
		if err != nil {
			return fmt.Errorf("DNSSEC key %s: %w", key.Name, err)
		}
		if have.X.Cmp(want.X) != 0 || have.Y.Cmp(want.Y) != 0 {
			return fmt.Errorf("DNSSEC key %s: its private key does not match its DNSKEY public key", key.Name)
		}
		return nil

	case ed25519.PublicKey:
		have, err := NewDNSSECPublicKey(key.Algorithm, key.PublicKey)
		if err != nil {
			return fmt.Errorf("DNSSEC key %s: %w", key.Name, err)
		}
		haveBytes, ok := have.(ed25519.PublicKey)
		if !ok || !bytes.Equal(haveBytes, want) {
			return fmt.Errorf("DNSSEC key %s: its private key does not match its DNSKEY public key", key.Name)
		}
		return nil
	}

	return fmt.Errorf("DNSSEC key %s: unexpected private key type %T", key.Name, derived)
}

// NewDNSSECPublicKey converts DNSKEY public key material (the Public Key
// field of a DNSKEY RDATA, RFC 4034 Section 2.1 for RSA, RFC 6605
// Section 4 for ECDSA, RFC 8080 Section 3 for Ed25519) into the Go public
// key type used by VerifyRRSet: *rsa.PublicKey for RSA algorithms,
// *ecdsa.PublicKey for ECDSA algorithms and ed25519.PublicKey for Ed25519.
func NewDNSSECPublicKey(algorithm uint8, material []byte) (crypto.PublicKey, error) {
	switch algorithm {
	case 5, 7, 8, 10:
		return rsaPublicKeyFromDNSKEY(material)
	case 13:
		return ecdsaPublicKeyFromDNSKEY(material, elliptic.P256())
	case 14:
		return ecdsaPublicKeyFromDNSKEY(material, elliptic.P384())
	case 15:
		if len(material) != 32 {
			return nil, fmt.Errorf("Ed25519 DNSKEY public key must be 32 octets, got %d", len(material))
		}
		return ed25519.PublicKey(append([]byte(nil), material...)), nil
	default:
		return nil, fmt.Errorf("unsupported DNSSEC algorithm %d", algorithm)
	}
}

// rsaPublicKeyFromDNSKEY decodes RSA public key material as described in
// RFC 4034 Section 2.1: one or three octets give the length of the public
// exponent in octets (a zero length means the exponent is 65537), followed
// by the exponent and the modulus, both in big-endian order.
func rsaPublicKeyFromDNSKEY(material []byte) (*rsa.PublicKey, error) {
	if len(material) == 0 {
		return nil, fmt.Errorf("empty RSA DNSKEY public key")
	}
	var e int
	switch material[0] {
	case 0:
		// 指数の長さが 0 の場合、指数は 65537 である（RFC 4034 Section 2.1）。
		e = 65537
		material = material[1:]
	case 1:
		if len(material) < 2 {
			return nil, fmt.Errorf("truncated RSA DNSKEY public key")
		}
		e = int(material[1])
		material = material[2:]
	case 3:
		if len(material) < 4 {
			return nil, fmt.Errorf("truncated RSA DNSKEY public key")
		}
		e = int(material[1])<<16 | int(material[2])<<8 | int(material[3])
		material = material[4:]
	default:
		return nil, fmt.Errorf("invalid RSA DNSKEY public exponent length %d", material[0])
	}
	if len(material) == 0 {
		return nil, fmt.Errorf("truncated RSA DNSKEY public key: missing modulus")
	}
	if e < 3 {
		return nil, fmt.Errorf("invalid RSA public exponent %d", e)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(material), E: e}, nil
}

// ecdsaPublicKeyFromDNSKEY decodes ECDSA public key material as described
// in RFC 6605 Section 4: the x and y coordinates of the public point, each
// fixed-length big-endian, concatenated.
func ecdsaPublicKeyFromDNSKEY(material []byte, curve elliptic.Curve) (*ecdsa.PublicKey, error) {
	size := (curve.Params().N.BitLen() + 7) / 8
	if len(material) != 2*size {
		return nil, fmt.Errorf("ECDSA DNSKEY public key must be %d octets, got %d", 2*size, len(material))
	}
	x := new(big.Int).SetBytes(material[:size])
	y := new(big.Int).SetBytes(material[size:])
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("ECDSA DNSKEY public key is not a point on the curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// VerifyRRSetWithDNSKEY verifies rrsig over rs using the public key carried
// in a DNSKEY record.  The DNSKEY must use the same algorithm as the RRSIG.
// Selecting the DNSKEY by Key Tag (RFC 4034 Section 3.1.1) is left to the
// caller.
func VerifyRRSetWithDNSKEY(rs *RRSet, rrsig *RecordRRSIG, dnskey *RecordDNSKEY, now time.Time) error {
	if dnskey == nil {
		return fmt.Errorf("DNSKEY is nil")
	}
	if dnskey.Algorithm != rrsig.Algorithm {
		return fmt.Errorf("DNSKEY algorithm %d does not match RRSIG algorithm %d", dnskey.Algorithm, rrsig.Algorithm)
	}
	pubkey, err := NewDNSSECPublicKey(dnskey.Algorithm, dnskey.PublicKey)
	if err != nil {
		return err
	}
	return VerifyRRSet(rs, rrsig, pubkey, now)
}
