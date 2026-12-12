package dnsmsg

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// ParseZone reads an RFC 1035 Section 5 master-file (zone file) from r and
// returns the Zone it describes.
//
// origin and defaultTTL are the defaults in effect before the file sets its
// own: a $ORIGIN directive overrides origin for the names that follow, and a
// $TTL directive (RFC 2308) overrides defaultTTL. The returned Zone's Origin
// and DefaultTTL are the values in effect at the first record (so a leading
// $ORIGIN / $TTL becomes the zone's apex origin and default TTL).
//
// Supported syntax (the subset BIND and NSD share): ';' comments and blank
// lines; the $ORIGIN and $TTL directives; '@' for the current origin; owner
// names omitted via leading whitespace (inherited from the previous record);
// relative owner names completed against the current origin; the field orders
// "[owner] [TTL] [class] <type> <rdata>" and "[owner] [class] [TTL] …";
// parenthesised multi-line RDATA; quoted character-strings and '\' / '\DDD'
// escapes; the TTL unit suffixes s, m, h, d and w on a single number; the
// RFC 3597 generic encoding (\# <len> <hex>) for any type; and every record
// type that has a NewRecordXXXFromString parser.
//
// Limitations in this version: $INCLUDE is reported as an error (it is not
// resolved); $GENERATE is not supported; a TTL with more than one unit (such
// as 1w12h) is an error; and domain names inside RDATA are parsed by the
// per-type parser, which treats them as absolute — write RDATA names as
// fully-qualified (trailing dot). Owner names, by contrast, are completed
// against the origin as usual.
func ParseZone(r io.Reader, origin DomainName, defaultTTL uint32) (Zone, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return Zone{}, fmt.Errorf("cannot read zone: %w", err)
	}
	return parseZoneData(string(data), origin, defaultTTL)
}

// ReadZoneFile reads a master file from the local filesystem, the same way
// ParseZone reads an io.Reader. Errors are wrapped with the path.
func ReadZoneFile(path string, origin DomainName, defaultTTL uint32) (Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return Zone{}, err
	}
	defer f.Close()
	z, err := ParseZone(f, origin, defaultTTL)
	if err != nil {
		return Zone{}, fmt.Errorf("%s: %w", path, err)
	}
	return z, nil
}

var zoneClassNumberPattern = regexp.MustCompile(`^CLASS(\d+)$`)

// parseZoneData is the body of ParseZone, over the file contents as a string.
func parseZoneData(src string, origin DomainName, defaultTTL uint32) (Zone, error) {
	sc := &zoneScanner{src: src, line: 1}

	curOrigin := origin
	curTTL := defaultTTL
	ttlDefined := defaultTTL != 0 // a zero argument default means "not set"

	var prevOwner DomainName
	havePrevOwner := false

	zoneOrigin := origin
	zoneTTL := defaultTTL
	zoneDefaultsCaptured := false

	type groupKey struct {
		name  string
		class ResourceClass
		typ   ResourceType
	}
	groups := make(map[groupKey]int)
	var sets []RRSet

	for {
		tokens, startLine, ownerOmitted, ok, err := sc.next()
		if err != nil {
			return Zone{}, fmt.Errorf("line %d: %w", startLine, err)
		}
		if !ok {
			break
		}

		// Directives begin with '$'.
		if !ownerOmitted && strings.HasPrefix(tokens[0], "$") {
			switch strings.ToUpper(tokens[0]) {
			case "$ORIGIN":
				if len(tokens) != 2 {
					return Zone{}, fmt.Errorf("line %d: $ORIGIN takes one name", startLine)
				}
				name, err := qualifyZoneName(tokens[1], curOrigin)
				if err != nil {
					return Zone{}, fmt.Errorf("line %d: $ORIGIN: %w", startLine, err)
				}
				curOrigin = name
			case "$TTL":
				if len(tokens) != 2 {
					return Zone{}, fmt.Errorf("line %d: $TTL takes one value", startLine)
				}
				ttl, ok := parseZoneTTL(tokens[1])
				if !ok {
					return Zone{}, fmt.Errorf("line %d: invalid $TTL %q", startLine, tokens[1])
				}
				curTTL = ttl
				ttlDefined = true
			case "$INCLUDE":
				return Zone{}, fmt.Errorf("line %d: $INCLUDE is not supported", startLine)
			default:
				return Zone{}, fmt.Errorf("line %d: unknown directive %q", startLine, tokens[0])
			}
			continue
		}

		// Owner name: the first token, or inherited when omitted (the line
		// began with whitespace).
		var owner DomainName
		if ownerOmitted {
			if !havePrevOwner {
				return Zone{}, fmt.Errorf("line %d: record omits the owner name but no previous owner is set", startLine)
			}
			owner = prevOwner
		} else {
			name, err := qualifyZoneName(tokens[0], curOrigin)
			if err != nil {
				return Zone{}, fmt.Errorf("line %d: owner name: %w", startLine, err)
			}
			owner = name
			tokens = tokens[1:]
		}
		prevOwner = owner
		havePrevOwner = true

		// Optional TTL and class in either order.
		class := CLASS_IN
		ttl := curTTL
		ttlGiven := false
		classGiven := false
		for len(tokens) > 0 && (!ttlGiven || !classGiven) {
			if !classGiven {
				if c, ok := classFromZoneToken(tokens[0]); ok {
					class = c
					classGiven = true
					tokens = tokens[1:]
					continue
				}
			}
			if !ttlGiven {
				if v, ok := parseZoneTTL(tokens[0]); ok {
					ttl = v
					ttlGiven = true
					tokens = tokens[1:]
					continue
				}
			}
			break
		}
		if !ttlGiven && !ttlDefined {
			return Zone{}, fmt.Errorf("line %d: no TTL on the record and no $TTL or default TTL in effect", startLine)
		}

		// Type.
		if len(tokens) == 0 {
			return Zone{}, fmt.Errorf("line %d: missing record type", startLine)
		}
		typ, err := NewType(tokens[0])
		if err != nil {
			return Zone{}, fmt.Errorf("line %d: %w", startLine, err)
		}
		tokens = tokens[1:]

		// RDATA (the remainder of the logical line).
		rdataStr := strings.Join(tokens, " ")
		if strings.TrimSpace(rdataStr) == "" {
			return Zone{}, fmt.Errorf("line %d: %s record has no RDATA", startLine, typ)
		}
		rdata, err := rdataFromZoneString(typ, rdataStr)
		if err != nil {
			return Zone{}, fmt.Errorf("line %d: %w", startLine, err)
		}

		if !zoneDefaultsCaptured {
			zoneOrigin = curOrigin
			zoneTTL = curTTL
			zoneDefaultsCaptured = true
		}

		key := groupKey{name: owner.String(), class: class, typ: typ}
		if idx, ok := groups[key]; ok {
			sets[idx].Add(rdata)
		} else {
			groups[key] = len(sets)
			sets = append(sets, NewRRSet(owner, class, typ, ttl, rdata))
		}
	}

	z := NewZone(zoneOrigin, zoneTTL)
	for i := range sets {
		z.AddRRSet(sets[i])
	}
	return z, nil
}

// qualifyZoneName turns a master-file name token into a DomainName. "@" is the
// current origin; a name ending in an unescaped dot is absolute; any other
// name is completed against origin.
func qualifyZoneName(token string, origin DomainName) (DomainName, error) {
	if token == "@" {
		return origin, nil
	}
	if zoneNameIsFQDN(token) {
		return NewDomainNameFromString(token)
	}
	if origin.IsRoot() {
		return NewDomainNameFromString(token + ".")
	}
	return NewDomainNameFromString(token + "." + origin.String())
}

// zoneNameIsFQDN reports whether token ends in an unescaped '.', i.e. it is
// already fully qualified.
func zoneNameIsFQDN(token string) bool {
	if !strings.HasSuffix(token, ".") {
		return false
	}
	backslashes := 0
	for i := len(token) - 2; i >= 0 && token[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// classFromZoneToken recognises a class token (IN, CH, HS, ANY, or CLASS<n>)
// without the substring leniency of NewClass, so it can be used to tell a
// class apart from a type during field-order detection.
func classFromZoneToken(token string) (ResourceClass, bool) {
	switch strings.ToUpper(token) {
	case "IN":
		return CLASS_IN, true
	case "CH":
		return CLASS_CHAOS, true
	case "HS":
		return CLASS_HESIOD, true
	case "ANY":
		return CLASS_ANY, true
	}
	if m := zoneClassNumberPattern.FindStringSubmatch(strings.ToUpper(token)); m != nil {
		if v, err := strconv.ParseUint(m[1], 10, 16); err == nil {
			return ResourceClass(v), true
		}
	}
	return 0, false
}

// parseZoneTTL parses a TTL: a decimal number of seconds, optionally followed
// by a single unit suffix s, m, h, d or w (case insensitive). A compound value
// such as 1w12h is rejected. ok is false when the token is not a TTL.
func parseZoneTTL(token string) (uint32, bool) {
	if token == "" {
		return 0, false
	}
	mult := uint64(1)
	numPart := token
	switch token[len(token)-1] {
	case 's', 'S':
		mult, numPart = 1, token[:len(token)-1]
	case 'm', 'M':
		mult, numPart = 60, token[:len(token)-1]
	case 'h', 'H':
		mult, numPart = 3600, token[:len(token)-1]
	case 'd', 'D':
		mult, numPart = 86400, token[:len(token)-1]
	case 'w', 'W':
		mult, numPart = 604800, token[:len(token)-1]
	}
	if numPart == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(numPart, 10, 64)
	if err != nil {
		return 0, false
	}
	total := v * mult
	if total > 0xFFFFFFFF {
		return 0, false
	}
	return uint32(total), true
}

// rdataFromZoneString builds the RDATA for a record of the given type from its
// presentation string. A string beginning with the RFC 3597 token "\#" is read
// as the generic encoding (length then hex) regardless of whether the type is
// known, producing a RecordRaw; otherwise the type's NewRecordXXXFromString
// parser is used.
func rdataFromZoneString(typ ResourceType, s string) (RDATA, error) {
	if fields := strings.Fields(s); len(fields) > 0 && fields[0] == `\#` {
		return parseZoneRFC3597(typ, fields[1:])
	}

	switch typ {
	case TYPE_A:
		return NewRecordAFromString(s)
	case TYPE_NS:
		return NewRecordNSFromString(s)
	case TYPE_CNAME:
		return NewRecordCNAMEFromString(s)
	case TYPE_SOA:
		return NewRecordSOAFromString(s)
	case TYPE_PTR:
		return NewRecordPTRFromString(s)
	case TYPE_HINFO:
		return NewRecordHINFOFromString(s)
	case TYPE_MX:
		return NewRecordMXFromString(s)
	case TYPE_TXT:
		return NewRecordTXTFromString(s)
	case TYPE_LOC:
		return NewRecordLOCFromString(s)
	case TYPE_SRV:
		return NewRecordSRVFromString(s)
	case TYPE_NAPTR:
		return NewRecordNAPTRFromString(s)
	case TYPE_SSHFP:
		return NewRecordSSHFPFromString(s)
	case TYPE_CSYNC:
		return NewRecordCSYNCFromString(s)
	case TYPE_URI:
		return NewRecordURIFromString(s)
	case TYPE_CAA:
		return NewRecordCAAFromString(s)
	case TYPE_RP:
		return NewRecordRPFromString(s)
	case TYPE_AFSDB:
		return NewRecordAFSDBFromString(s)
	case TYPE_KX:
		return NewRecordKXFromString(s)
	case TYPE_CERT:
		return NewRecordCERTFromString(s)
	case TYPE_APL:
		return NewRecordAPLFromString(s)
	case TYPE_IPSECKEY:
		return NewRecordIPSECKEYFromString(s)
	case TYPE_DHCID:
		return NewRecordDHCIDFromString(s)
	case TYPE_SMIMEA:
		return NewRecordSMIMEAFromString(s)
	case TYPE_HIP:
		return NewRecordHIPFromString(s)
	case TYPE_CDS:
		return NewRecordCDSFromString(s)
	case TYPE_CDNSKEY:
		return NewRecordCDNSKEYFromString(s)
	case TYPE_OPENPGPKEY:
		return NewRecordOPENPGPKEYFromString(s)
	case TYPE_ZONEMD:
		return NewRecordZONEMDFromString(s)
	case TYPE_NID:
		return NewRecordNIDFromString(s)
	case TYPE_L32:
		return NewRecordL32FromString(s)
	case TYPE_L64:
		return NewRecordL64FromString(s)
	case TYPE_LP:
		return NewRecordLPFromString(s)
	case TYPE_EUI48:
		return NewRecordEUI48FromString(s)
	case TYPE_EUI64:
		return NewRecordEUI64FromString(s)
	case TYPE_AAAA:
		return NewRecordAAAAFromString(s)
	case TYPE_NSEC:
		return NewRecordNSECFromString(s)
	case TYPE_DNAME:
		return NewRecordDNAMEFromString(s)
	case TYPE_DS:
		return NewRecordDSFromString(s)
	case TYPE_RRSIG:
		return NewRecordRRSIGFromString(s)
	case TYPE_DNSKEY:
		return NewRecordDNSKEYFromString(s)
	case TYPE_NSEC3:
		return NewRecordNSEC3FromString(s)
	case TYPE_NSEC3PARAM:
		return NewRecordNSEC3PARAMFromString(s)
	case TYPE_TLSA:
		return NewRecordTLSAFromString(s)
	case TYPE_SVCB:
		return NewRecordSVCBFromString(s)
	case TYPE_HTTPS:
		return NewRecordHTTPSFromString(s)
	case TYPE_TKEY:
		return NewRecordTKEYFromString(s)
	case TYPE_TSIG:
		return NewRecordTSIGFromString(s)
	default:
		return nil, fmt.Errorf("type %s has no presentation RDATA parser; use the RFC 3597 \\# generic form", typ)
	}
}

// parseZoneRFC3597 decodes the RFC 3597 generic RDATA "<len> <hex...>" (the
// "\#" token has already been consumed).
func parseZoneRFC3597(typ ResourceType, fields []string) (RDATA, error) {
	if len(fields) == 0 {
		return nil, fmt.Errorf(`RFC 3597 \# needs a length`)
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("RFC 3597 length %q is not a non-negative integer", fields[0])
	}
	hexStr := strings.Join(fields[1:], "")
	data, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("RFC 3597 RDATA hex is invalid: %w", err)
	}
	if len(data) != n {
		return nil, fmt.Errorf("RFC 3597 RDATA length %d does not match the %d hex octets", n, len(data))
	}
	return NewRecordRaw(typ, data), nil
}

// zoneScanner tokenises a master file into logical lines: one record (or
// directive) per call, with parenthesised groups joined across physical lines,
// comments and blank lines skipped, and quoted strings and '\' escapes kept
// intact in the tokens.
type zoneScanner struct {
	src  string
	pos  int
	line int
}

// next returns the tokens of the next logical line, the physical line it began
// on, and whether that line began with whitespace (ownerOmitted). ok is false
// at end of input.
func (s *zoneScanner) next() (tokens []string, startLine int, ownerOmitted bool, ok bool, err error) {
	depth := 0
	var cur []byte
	inToken := false
	inQuote := false
	atLineStart := true
	lineLeadingWS := false
	firstTokenLeadingWS := false
	haveStart := false

	flush := func() {
		if inToken {
			tokens = append(tokens, string(cur))
			cur = cur[:0]
			inToken = false
		}
	}
	begin := func() {
		if !inToken {
			inToken = true
			if !haveStart {
				startLine = s.line
				firstTokenLeadingWS = lineLeadingWS
				haveStart = true
			}
		}
	}

	for s.pos < len(s.src) {
		c := s.src[s.pos]

		if inQuote {
			if c == '\\' && s.pos+1 < len(s.src) {
				cur = append(cur, c, s.src[s.pos+1])
				s.pos += 2
				continue
			}
			cur = append(cur, c)
			s.pos++
			if c == '"' {
				inQuote = false
			} else if c == '\n' {
				s.line++
			}
			continue
		}

		switch c {
		case '\n':
			s.pos++
			s.line++
			if depth == 0 {
				flush()
				if len(tokens) > 0 {
					return tokens, startLine, firstTokenLeadingWS, true, nil
				}
				atLineStart = true
				lineLeadingWS = false
				continue
			}
			flush()
			atLineStart = true
			lineLeadingWS = false
		case ';':
			flush()
			for s.pos < len(s.src) && s.src[s.pos] != '\n' {
				s.pos++
			}
		case ' ', '\t', '\r':
			if atLineStart {
				lineLeadingWS = true
			}
			flush()
			s.pos++
		case '(':
			flush()
			depth++
			s.pos++
			atLineStart = false
		case ')':
			flush()
			if depth == 0 {
				return nil, startLine, false, false, fmt.Errorf("unbalanced ')'")
			}
			depth--
			s.pos++
			atLineStart = false
		case '"':
			begin()
			cur = append(cur, c)
			inQuote = true
			s.pos++
			atLineStart = false
		case '\\':
			begin()
			if s.pos+1 < len(s.src) {
				cur = append(cur, c, s.src[s.pos+1])
				s.pos += 2
			} else {
				cur = append(cur, c)
				s.pos++
			}
			atLineStart = false
		default:
			begin()
			cur = append(cur, c)
			s.pos++
			atLineStart = false
		}
	}

	if inQuote {
		return nil, startLine, false, false, fmt.Errorf("unterminated quoted string")
	}
	flush()
	if depth != 0 {
		return nil, startLine, false, false, fmt.Errorf("unbalanced '(' at end of input")
	}
	if len(tokens) > 0 {
		return tokens, startLine, firstTokenLeadingWS, true, nil
	}
	return nil, startLine, false, false, nil
}
