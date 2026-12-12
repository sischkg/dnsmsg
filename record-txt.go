package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RecordTXT represents a TXT (text) record per RFC 1035 Section 3.3.14.
//
// TXT RDATA wire format:
//
//	<character-string> <character-string> ...
//
// A <character-string> is one length octet followed by that many octets
// (RFC 1035 Section 3.3), so it holds 0 to 255 octets.  The RDATA is one
// or more character-strings.  The text is not interpreted: the octets are
// kept exactly as they appear on the wire.  A character-string longer than
// 255 octets cannot be encoded as a single string and is written as several
// consecutive character-strings.
type RecordTXT struct {
	Strings [][]byte
}

const txtMaxStringLength = 255

func (r RecordTXT) Type() ResourceType {
	return TYPE_TXT
}

// String returns the record in presentation format: the character-strings
// separated by spaces, each enclosed in double quotes.  Inside a quoted
// string '"' and '\' are backslash-escaped and non-printable octets are
// printed as three-digit decimal escapes such as "\065"; the other printable
// octets, including spaces and '.', are printed as-is.
func (r RecordTXT) String() string {
	parts := make([]string, 0, len(r.Strings))
	for _, s := range r.Strings {
		parts = append(parts, quoteCharacterString(s))
	}
	return strings.Join(parts, " ")
}

func (r RecordTXT) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

// AppendWireFormat writes each character-string as its length octet followed
// by its octets.  A character-string holds at most 255 octets (RFC 1035
// Section 3.3), so a longer string is written as several consecutive
// character-strings of at most 255 octets each, the way a name server
// publishes a text longer than 255 octets.  TXT RDATA holds no domain
// names, so no name compression is involved and db is unused.
func (r RecordTXT) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	for _, s := range r.Strings {
		for {
			n := len(s)
			if n > txtMaxStringLength {
				n = txtMaxStringLength
			}
			size += w.AppendUInt8(uint8(n))
			size += w.AppendBytes(s[:n])
			s = s[n:]
			if len(s) == 0 {
				break
			}
		}
	}
	return size
}

// AppendCanonicalWireFormat writes the RDATA unchanged: the canonical form
// of RFC 4034 Section 6.2 transforms the domain names in RDATA, and a TXT
// RDATA holds none, so the character-strings are written as stored.  A
// character-string longer than 255 octets is split as in AppendWireFormat.
func (r RecordTXT) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return r.AppendWireFormat(w, nil)
}

// MarshalJSON encodes the record as a JSON object.  The character-strings
// are exported as plain strings in the presentation format of
// RecordTXT.String rather than base64: '"' and '\' are backslash-escaped,
// non-printable octets are written as three-digit decimal escapes such as
// "\065", and the other printable octets are written as themselves.  No
// quotes enclose a character-string: the JSON string syntax supplies the
// quoting.
func (r RecordTXT) MarshalJSON() ([]byte, error) {
	stringsJSON := make([]string, 0, len(r.Strings))
	for _, s := range r.Strings {
		stringsJSON = append(stringsJSON, characterStringJSON(s))
	}
	return json.Marshal(map[string]any{
		"Strings": stringsJSON,
	})
}

// UnmarshalJSON decodes the record from the JSON object MarshalJSON
// produces, taking each character-string from its presentation-format
// string.  A TXT record is also accepted as a plain array of its
// character-strings: ["v=spf1 -all"] imports the same record as
// {"Strings":["v=spf1 -all"]}.
func (r *RecordTXT) UnmarshalJSON(data []byte) error {
	var fields struct {
		Strings []string `json:"Strings"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		var strs []string
		if errArray := json.Unmarshal(data, &strs); errArray != nil {
			return fmt.Errorf("cannot parse TXT record: %w", err)
		}
		fields.Strings = strs
	}
	var stringsDecoded [][]byte
	for _, s := range fields.Strings {
		octets, err := parseJSONCharacterString(s)
		if err != nil {
			return fmt.Errorf("invalid TXT character-string %q: %w", s, err)
		}
		stringsDecoded = append(stringsDecoded, octets)
	}
	r.Strings = stringsDecoded
	return nil
}

// NewRecordTXT creates a new RecordTXT from the given character-strings.
// Each string is an octet string of 0 to 255 octets; the record holds one
// or more character-strings.  A string longer than 255 octets is written
// as several consecutive character-strings.
func NewRecordTXT(strs ...[]byte) RecordTXT {
	return RecordTXT{Strings: strs}
}

// NewRecordTXTFromString parses a TXT record from a presentation-format
// string: one or more character-strings separated by white space.  A string
// enclosed in double quotes may contain spaces; an unquoted string ends at
// white space or a quote.  Inside either form a backslash introduces an
// escape: three decimal digits denote that octet (RFC 4343) and a backslash
// before any other character quotes it.  A quoted empty string denotes an
// empty character-string.
// Format: <character-string> [ <character-string> ... ]
func NewRecordTXTFromString(s string) (r RecordTXT, err error) {
	for pos := 0; pos < len(s); {
		if isTXTDelimiter(s[pos]) {
			pos++
			continue
		}

		var str []byte
		var next int
		if s[pos] == '"' {
			str, next, err = parseQuotedCharacterString(s, pos)
		} else {
			str, next, err = parseUnquotedCharacterString(s, pos)
		}
		if err != nil {
			r = RecordTXT{}
			return
		}
		r.Strings = append(r.Strings, str)
		pos = next
	}

	if len(r.Strings) == 0 {
		err = fmt.Errorf("TXT record %q has no character-strings", s)
		return
	}
	return
}

// ParseRecordTXT parses a TXT record from the wire format.  The
// character-strings are read from begin up to end, the RDLENGTH-derived end
// of the RDATA, so the parsed record is bounded by its own RDLENGTH rather
// than by the remainder of the message.  An RDATA of zero character-strings
// (RDLENGTH 0), and a length octet describing a character-string that does
// not fit in the remaining RDATA, are errors.
func ParseRecordTXT(w WireFormat, begin uint32, end uint32) (r RecordTXT, pos uint32, err error) {
	var p uint32 = begin

	if end > uint32(w.Size()) {
		err = fmt.Errorf("invalid TXT record RDATA size")
		return
	}

	for p < end {
		length, e := w.GetUInt8(p)
		if e != nil {
			err = fmt.Errorf("cannot parse character-string length: %w", e)
			return
		}
		p += 1
		if uint32(length) > end-p {
			err = fmt.Errorf("character-string exceeds RDATA(length: %d, remaining: %d)", length, end-p)
			return
		}
		str, e := w.GetBytes(p, uint32(length))
		if e != nil {
			err = fmt.Errorf("cannot parse character-string: %w", e)
			return
		}
		p += uint32(length)

		r.Strings = append(r.Strings, str)
	}

	if len(r.Strings) == 0 {
		err = fmt.Errorf("TXT record has no character-strings")
		return
	}

	pos = end
	return
}

// quoteCharacterString returns s as a quoted presentation-format
// character-string, following the escaping rules of RecordTXT.String.
func quoteCharacterString(s []byte) string {
	return `"` + characterStringJSON(s) + `"`
}

// characterStringJSON returns s as the content of a JSON string, following
// the escaping rules of quoteCharacterString but without the enclosing
// quotes: the JSON string syntax supplies the quoting.
func characterStringJSON(s []byte) string {
	var buf strings.Builder
	buf.Grow(len(s))
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		case c >= 0x20 && c <= 0x7e:
			buf.WriteByte(c)
		default:
			buf.WriteByte('\\')
			buf.WriteByte('0' + c/100)
			buf.WriteByte('0' + (c/10)%10)
			buf.WriteByte('0' + c%10)
		}
	}
	return buf.String()
}

// parseJSONCharacterString parses the octets of a character-string from the
// content of a JSON string as produced by characterStringJSON: a backslash
// introduces an escape as in the presentation format (RFC 4343), and every
// other octet, including '"', is taken as itself.  A content longer than
// one character-string is an error.
func parseJSONCharacterString(s string) ([]byte, error) {
	// The empty non-nil slice keeps the result consistent with
	// ParseRecordTXT, whose zero-length character-string is also non-nil.
	str := []byte{}
	for pos := 0; pos < len(s); {
		var octet byte
		var next int
		if s[pos] == '\\' {
			var err error
			octet, next, err = parsePresentationOctet(s, pos)
			if err != nil {
				return nil, err
			}
		} else {
			octet = s[pos]
			next = pos + 1
		}
		if len(str) >= txtMaxStringLength {
			return nil, fmt.Errorf("character-string is too long(length exceeds %d)", txtMaxStringLength)
		}
		str = append(str, octet)
		pos = next
	}
	return str, nil
}

// isTXTDelimiter reports whether c separates two character-strings in
// presentation format.
func isTXTDelimiter(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// parseQuotedCharacterString parses a character-string enclosed in double
// quotes at pos in s, and returns the octets and the offset just past the
// closing quote.
func parseQuotedCharacterString(s string, pos int) ([]byte, int, error) {
	// The empty non-nil slice keeps the result consistent with
	// ParseRecordTXT, whose zero-length character-string is also non-nil.
	str := []byte{}
	pos++ // opening quote
	for pos < len(s) && s[pos] != '"' {
		var octet byte
		var next int
		if s[pos] == '\\' {
			var err error
			octet, next, err = parsePresentationOctet(s, pos)
			if err != nil {
				return nil, pos, err
			}
		} else {
			octet = s[pos]
			next = pos + 1
		}
		if len(str) >= txtMaxStringLength {
			return nil, pos, fmt.Errorf("character-string is too long(length exceeds %d)", txtMaxStringLength)
		}
		str = append(str, octet)
		pos = next
	}
	if pos >= len(s) {
		return nil, pos, fmt.Errorf("unterminated character-string in %q", s)
	}
	return str, pos + 1, nil
}

// parseUnquotedCharacterString parses a character-string not enclosed in
// quotes at pos in s.  It ends at white space, a quote, or the end of s.
func parseUnquotedCharacterString(s string, pos int) ([]byte, int, error) {
	var str []byte
	for pos < len(s) && !isTXTDelimiter(s[pos]) && s[pos] != '"' {
		var octet byte
		var next int
		if s[pos] == '\\' {
			var err error
			octet, next, err = parsePresentationOctet(s, pos)
			if err != nil {
				return nil, pos, err
			}
		} else {
			octet = s[pos]
			next = pos + 1
		}
		if len(str) >= txtMaxStringLength {
			return nil, pos, fmt.Errorf("character-string is too long(length exceeds %d)", txtMaxStringLength)
		}
		str = append(str, octet)
		pos = next
	}
	return str, pos, nil
}

// presentationField is one white-space-delimited field of an RDATA
// presentation string, with its character-string octets decoded and a note of
// whether it was double-quoted.
type presentationField struct {
	data   []byte
	quoted bool
}

// splitCharacterStringFields splits an RDATA presentation string into fields,
// honouring the character-string quoting and escaping rules of RecordTXT: a
// double-quoted field may contain white space, an unquoted field ends at white
// space, and a backslash escape (\DDD or \<char>) is decoded in both forms.
// It is shared by the record types whose RDATA mixes character-strings with
// other fields (HINFO, CAA, NAPTR, URI).
func splitCharacterStringFields(s string) ([]presentationField, error) {
	var fields []presentationField
	for pos := 0; pos < len(s); {
		if isTXTDelimiter(s[pos]) {
			pos++
			continue
		}
		var (
			data   []byte
			next   int
			err    error
			quoted bool
		)
		if s[pos] == '"' {
			data, next, err = parseQuotedCharacterString(s, pos)
			quoted = true
		} else {
			data, next, err = parseUnquotedCharacterString(s, pos)
		}
		if err != nil {
			return nil, err
		}
		fields = append(fields, presentationField{data: data, quoted: quoted})
		pos = next
	}
	return fields, nil
}

// appendCharacterString writes s as a wire character-string: one length octet
// followed by its octets.  The caller must ensure s is at most 255 octets.
func appendCharacterString(w *WireFormat, s []byte) uint32 {
	size := w.AppendUInt8(uint8(len(s)))
	size += w.AppendBytes(s)
	return size
}

// parseCharacterString reads one wire character-string (a length octet and
// that many octets) from begin, bounded by end.
func parseCharacterString(w WireFormat, begin uint32, end uint32) ([]byte, uint32, error) {
	if begin >= end {
		return nil, begin, fmt.Errorf("character-string: no length octet")
	}
	length, err := w.GetUInt8(begin)
	if err != nil {
		return nil, begin, fmt.Errorf("cannot parse character-string length: %w", err)
	}
	p := begin + 1
	if uint32(length) > end-p {
		return nil, begin, fmt.Errorf("character-string exceeds RDATA(length: %d, remaining: %d)", length, end-p)
	}
	str, err := w.GetBytes(p, uint32(length))
	if err != nil {
		return nil, begin, fmt.Errorf("cannot parse character-string: %w", err)
	}
	return str, p + uint32(length), nil
}
