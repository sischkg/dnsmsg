package dnsmsg

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordLOC is the RDATA of a LOC resource record (RFC 1876): a geographic
// location.  The fields are stored in their wire encoding: Size, HorizPre and
// VertPre as (mantissa<<4)|exponent values in centimetres, Latitude and
// Longitude as milliarcsecond offsets from 2^31 (equator / prime meridian),
// and Altitude in centimetres from a base 100000 m below the reference
// spheroid (so 10000000 is 0 m).
type RecordLOC struct {
	Version   uint8
	Size      uint8
	HorizPre  uint8
	VertPre   uint8
	Latitude  uint32
	Longitude uint32
	Altitude  uint32
}

// Default size/precision values (RFC 1876 Section 3): 1 m, 10000 m, 10 m.
const (
	locDefaultSize     uint8 = 0x12
	locDefaultHorizPre uint8 = 0x16
	locDefaultVertPre  uint8 = 0x13
)

func NewRecordLOC(size, horizPre, vertPre uint8, latitude, longitude, altitude uint32) RecordLOC {
	return RecordLOC{
		Version:   0,
		Size:      size,
		HorizPre:  horizPre,
		VertPre:   vertPre,
		Latitude:  latitude,
		Longitude: longitude,
		Altitude:  altitude,
	}
}

func (r RecordLOC) Type() ResourceType {
	return TYPE_LOC
}

func (r RecordLOC) String() string {
	d1, m1, s1, north := decodeLocCoordinate(r.Latitude, 'N', 'S')
	d2, m2, s2, east := decodeLocCoordinate(r.Longitude, 'E', 'W')

	alt := r.Altitude
	below := ""
	if alt < 10000000 {
		below = "-"
		alt = 10000000 - alt
	} else {
		alt -= 10000000
	}

	return fmt.Sprintf("%d %d %d.%03d %c %d %d %d.%03d %c %s%d.%02dm %s %s %s",
		d1, m1, s1/1000, s1%1000, north,
		d2, m2, s2/1000, s2%1000, east,
		below, alt/100, alt%100,
		locPrecisionString(r.Size),
		locPrecisionString(r.HorizPre),
		locPrecisionString(r.VertPre))
}

// decodeLocCoordinate splits a wire latitude/longitude into degrees, minutes,
// milli-arcseconds and the hemisphere letter (pos when at or above 2^31).
func decodeLocCoordinate(v uint32, pos, neg byte) (d, m, s uint32, dir byte) {
	if v >= 0x80000000 {
		dir = pos
		v -= 0x80000000
	} else {
		dir = neg
		v = 0x80000000 - v
	}
	s = v % 60000
	v /= 60000
	m = v % 60
	v /= 60
	d = v
	return
}

func (r RecordLOC) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordLOC) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordLOC) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt8(r.Version)
	size += w.AppendUInt8(r.Size)
	size += w.AppendUInt8(r.HorizPre)
	size += w.AppendUInt8(r.VertPre)
	size += w.AppendUInt32(r.Latitude)
	size += w.AppendUInt32(r.Longitude)
	size += w.AppendUInt32(r.Altitude)
	return size
}

func (r RecordLOC) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Version":   r.Version,
		"Size":      r.Size,
		"HorizPre":  r.HorizPre,
		"VertPre":   r.VertPre,
		"Latitude":  r.Latitude,
		"Longitude": r.Longitude,
		"Altitude":  r.Altitude,
	})
}

func (r *RecordLOC) UnmarshalJSON(data []byte) error {
	var fields struct {
		Version   uint8  `json:"Version"`
		Size      uint8  `json:"Size"`
		HorizPre  uint8  `json:"HorizPre"`
		VertPre   uint8  `json:"VertPre"`
		Latitude  uint32 `json:"Latitude"`
		Longitude uint32 `json:"Longitude"`
		Altitude  uint32 `json:"Altitude"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse LOC record: %w", err)
	}
	r.Version = fields.Version
	r.Size = fields.Size
	r.HorizPre = fields.HorizPre
	r.VertPre = fields.VertPre
	r.Latitude = fields.Latitude
	r.Longitude = fields.Longitude
	r.Altitude = fields.Altitude
	return nil
}

// NewRecordLOCFromString parses the RFC 1876 Section 3 presentation form:
//
//	d1 [m1 [s1]] {N|S} d2 [m2 [s2]] {E|W} alt[m] [size[m] [hp[m] [vp[m]]]]
func NewRecordLOCFromString(s string) (RecordLOC, error) {
	tokens := strings.Fields(s)
	idx := 0

	lat, err := parseLocCoordinate(tokens, &idx, 'N', 'S', 90)
	if err != nil {
		return RecordLOC{}, fmt.Errorf("invalid LOC latitude: %w", err)
	}
	lon, err := parseLocCoordinate(tokens, &idx, 'E', 'W', 180)
	if err != nil {
		return RecordLOC{}, fmt.Errorf("invalid LOC longitude: %w", err)
	}

	if idx >= len(tokens) {
		return RecordLOC{}, fmt.Errorf("invalid LOC record: missing altitude")
	}
	alt, err := parseLocAltitude(tokens[idx])
	if err != nil {
		return RecordLOC{}, fmt.Errorf("invalid LOC altitude: %w", err)
	}
	idx++

	size, horizPre, vertPre := locDefaultSize, locDefaultHorizPre, locDefaultVertPre
	if idx < len(tokens) {
		if size, err = parseLocPrecision(tokens[idx]); err != nil {
			return RecordLOC{}, fmt.Errorf("invalid LOC size: %w", err)
		}
		idx++
	}
	if idx < len(tokens) {
		if horizPre, err = parseLocPrecision(tokens[idx]); err != nil {
			return RecordLOC{}, fmt.Errorf("invalid LOC horizontal precision: %w", err)
		}
		idx++
	}
	if idx < len(tokens) {
		if vertPre, err = parseLocPrecision(tokens[idx]); err != nil {
			return RecordLOC{}, fmt.Errorf("invalid LOC vertical precision: %w", err)
		}
		idx++
	}
	if idx != len(tokens) {
		return RecordLOC{}, fmt.Errorf("invalid LOC record: trailing data %q", strings.Join(tokens[idx:], " "))
	}

	return NewRecordLOC(size, horizPre, vertPre, lat, lon, alt), nil
}

// ParseRecordLOC parses a LOC record from the RDATA in [begin, end).  Only the
// version-0 16-octet form is defined (RFC 1876).
func ParseRecordLOC(w WireFormat, begin uint32, end uint32) (r RecordLOC, pos uint32, err error) {
	if end > w.Size() || end-begin != 16 {
		err = fmt.Errorf("invalid LOC record RDATA size")
		return
	}
	r.Version, _ = w.GetUInt8(begin)
	r.Size, _ = w.GetUInt8(begin + 1)
	r.HorizPre, _ = w.GetUInt8(begin + 2)
	r.VertPre, _ = w.GetUInt8(begin + 3)
	r.Latitude, _ = w.GetUInt32(begin + 4)
	r.Longitude, _ = w.GetUInt32(begin + 8)
	r.Altitude, _ = w.GetUInt32(begin + 12)
	pos = end
	return
}

var locPowerOfTen = [...]uint64{1, 10, 100, 1000, 10000, 100000, 1000000, 10000000}

// locPrecisionString renders a (mantissa<<4)|exponent size/precision octet as
// metres (RFC 1876), e.g. 0x12 -> "1m", 0x16 -> "10000m", 0x33 -> "30m".
func locPrecisionString(enc uint8) string {
	mantissa := uint64(enc >> 4)
	exp := int(enc & 0x0f)
	if exp > 1 {
		i := exp - 2
		if i >= len(locPowerOfTen) {
			i = len(locPowerOfTen) - 1
		}
		return fmt.Sprintf("%dm", mantissa*locPowerOfTen[i])
	}
	return fmt.Sprintf("0.%02dm", mantissa*locPowerOfTen[exp])
}

// parseLocPrecision parses a size/precision value in metres (optionally with a
// trailing "m" and up to two fractional digits) into its (mantissa<<4)|exponent
// encoding (RFC 1876).
func parseLocPrecision(str string) (uint8, error) {
	m, cm, err := parseLocMeters(str, 90000000)
	if err != nil {
		return 0, err
	}
	var man, exp uint64
	switch {
	case m > 0:
		for exp < 7 {
			if m < locPowerOfTen[exp+1] {
				break
			}
			exp++
		}
		man = m / locPowerOfTen[exp]
		exp += 2
	case cm >= 10:
		man = cm / 10
		exp = 1
	default:
		man = cm
		exp = 0
	}
	if man > 9 {
		return 0, fmt.Errorf("precision %q out of range", str)
	}
	return uint8((man << 4) | exp), nil
}

// parseLocAltitude parses an altitude in metres (optional sign, optional "m"
// suffix, up to two fractional digits) into the wire value: centimetres above
// a base 100000 m below the reference spheroid (RFC 1876).
func parseLocAltitude(str string) (uint32, error) {
	if strings.HasPrefix(str, "-") {
		m, cm, err := parseLocMeters(str[1:], 100000)
		if err != nil {
			return 0, err
		}
		total := m*100 + cm
		if total > 10000000 {
			return 0, fmt.Errorf("altitude %q out of range", str)
		}
		return uint32(10000000 - total), nil
	}
	m, cm, err := parseLocMeters(str, 42849672)
	if err != nil {
		return 0, err
	}
	total := m*100 + cm
	if total > 4284967295 {
		return 0, fmt.Errorf("altitude %q out of range", str)
	}
	return uint32(10000000 + total), nil
}

// parseLocMeters parses "<int>[.<cc>][m]" into integer metres and the two-digit
// centimetre remainder, enforcing that the integer part does not exceed max.
func parseLocMeters(str string, max uint64) (meters, centimetres uint64, err error) {
	j := 0
	for j < len(str) && str[j] >= '0' && str[j] <= '9' {
		j++
	}
	if j < len(str) && str[j] != '.' && str[j] != 'm' {
		return 0, 0, fmt.Errorf("%q is not a valid metre value", str)
	}
	ok := j > 0
	if j > 0 {
		if meters, err = strconv.ParseUint(str[:j], 10, 64); err != nil {
			return 0, 0, fmt.Errorf("%q is not a valid metre value", str)
		}
	}
	if meters > max {
		return 0, 0, fmt.Errorf("%q exceeds the maximum of %d m", str, max)
	}
	k := j
	if k < len(str) && str[k] == '.' {
		k++
		digits := 0
		for digits < 2 {
			if k >= len(str) || str[k] == 'm' {
				break
			}
			if str[k] < '0' || str[k] > '9' {
				return 0, 0, fmt.Errorf("%q has a non-digit fraction", str)
			}
			centimetres = centimetres*10 + uint64(str[k]-'0')
			k++
			digits++
			ok = true
		}
		for ; digits < 2; digits++ {
			centimetres *= 10
		}
	}
	if k < len(str) && str[k] == 'm' {
		k++
	}
	if !ok || k != len(str) {
		return 0, 0, fmt.Errorf("%q is not a valid metre value", str)
	}
	return meters, centimetres, nil
}

// parseLocCoordinate parses "d [m [s]] <dir>" from tokens starting at *idx,
// where dir is pos or neg (case insensitive), and returns the wire-encoded
// milliarcsecond value.  maxd is 90 for latitude, 180 for longitude.
func parseLocCoordinate(tokens []string, idx *int, pos, neg byte, maxd uint64) (uint32, error) {
	var d, m, s uint64

	var err error
	if d, err = locUint(tokens, idx, "degrees"); err != nil {
		return 0, err
	}
	if err = checkLocCoordinate(d, m, s, maxd); err != nil {
		return 0, err
	}

	dir, ok := matchLocDirection(tokens, idx, pos, neg)
	if ok {
		return encodeLocCoordinate(d, m, s, dir, pos), nil
	}

	if m, err = locUint(tokens, idx, "minutes"); err != nil {
		return 0, err
	}
	if err = checkLocCoordinate(d, m, s, maxd); err != nil {
		return 0, err
	}

	dir, ok = matchLocDirection(tokens, idx, pos, neg)
	if ok {
		return encodeLocCoordinate(d, m, s, dir, pos), nil
	}

	if *idx >= len(tokens) {
		return 0, fmt.Errorf("missing seconds")
	}
	if s, err = parseLocSeconds(tokens[*idx]); err != nil {
		return 0, err
	}
	*idx++
	if err = checkLocCoordinate(d, m, s, maxd); err != nil {
		return 0, err
	}

	dir, ok = matchLocDirection(tokens, idx, pos, neg)
	if !ok {
		return 0, fmt.Errorf("missing %c/%c direction", pos, neg)
	}
	return encodeLocCoordinate(d, m, s, dir, pos), nil
}

func encodeLocCoordinate(d, m, s uint64, dir, pos byte) uint32 {
	offset := (d*3600+m*60)*1000 + s
	if dir == pos {
		return uint32(0x80000000 + offset)
	}
	return uint32(0x80000000 - offset)
}

func checkLocCoordinate(d, m, s, maxd uint64) error {
	if d > maxd || m > 59 {
		return fmt.Errorf("coordinate out of range")
	}
	if d == maxd && (m != 0 || s != 0) {
		return fmt.Errorf("coordinate out of range")
	}
	return nil
}

func locUint(tokens []string, idx *int, what string) (uint64, error) {
	if *idx >= len(tokens) {
		return 0, fmt.Errorf("missing %s", what)
	}
	v, err := strconv.ParseUint(tokens[*idx], 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q", what, tokens[*idx])
	}
	*idx++
	return v, nil
}

// matchLocDirection consumes the token at *idx if it is the single-letter pos
// or neg direction (case insensitive); otherwise it leaves *idx unchanged.
func matchLocDirection(tokens []string, idx *int, pos, neg byte) (byte, bool) {
	if *idx >= len(tokens) {
		return 0, false
	}
	t := tokens[*idx]
	if len(t) != 1 {
		return 0, false
	}
	c := t[0]
	if c >= 'a' && c <= 'z' {
		c -= 'a' - 'A'
	}
	if c == pos || c == neg {
		*idx++
		return c, true
	}
	return 0, false
}

// parseLocSeconds parses "SS[.sss]" into milliarcseconds (RFC 1876, up to three
// fractional digits), with the integer part limited to 59.
func parseLocSeconds(str string) (uint64, error) {
	j := 0
	for j < len(str) && str[j] >= '0' && str[j] <= '9' {
		j++
	}
	if j < len(str) && str[j] != '.' {
		return 0, fmt.Errorf("%q is not a valid seconds value", str)
	}
	var value uint64
	ok := j > 0
	if j > 0 {
		v, err := strconv.ParseUint(str[:j], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%q is not a valid seconds value", str)
		}
		value = v
	}
	if value > 59 {
		return 0, fmt.Errorf("seconds %q exceeds 59", str)
	}
	k := j
	if k < len(str) && str[k] == '.' {
		k++
		digits := 0
		for digits < 3 {
			if k >= len(str) {
				break
			}
			if str[k] < '0' || str[k] > '9' {
				return 0, fmt.Errorf("%q has a non-digit fraction", str)
			}
			value = value*10 + uint64(str[k]-'0')
			k++
			digits++
			ok = true
		}
		for ; digits < 3; digits++ {
			value *= 10
		}
	} else {
		value *= 1000
	}
	if !ok || k != len(str) {
		return 0, fmt.Errorf("%q is not a valid seconds value", str)
	}
	return value, nil
}
