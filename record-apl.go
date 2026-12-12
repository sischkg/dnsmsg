package dnsmsg

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// APL address family numbers (RFC 3123 / IANA).
const (
	APLFamilyIPv4 uint16 = 1
	APLFamilyIPv6 uint16 = 2
)

// APLItem is one address-prefix element of an APL record (RFC 3123): an
// address family, a prefix length, a negation flag and the AFD part (the
// address with trailing zero octets removed).
type APLItem struct {
	AddressFamily uint16
	Prefix        uint8
	Negation      bool
	AFDPart       []byte
}

// RecordAPL is the RDATA of an APL record (RFC 3123): a list of address
// prefixes.
type RecordAPL struct {
	Items []APLItem
}

func NewRecordAPL(items ...APLItem) RecordAPL {
	return RecordAPL{Items: items}
}

func (r RecordAPL) Type() ResourceType {
	return TYPE_APL
}

func aplFamilyWidth(family uint16) (int, bool) {
	switch family {
	case APLFamilyIPv4:
		return 4, true
	case APLFamilyIPv6:
		return 16, true
	default:
		return 0, false
	}
}

func (it APLItem) String() string {
	neg := ""
	if it.Negation {
		neg = "!"
	}
	width, ok := aplFamilyWidth(it.AddressFamily)
	if !ok {
		// Unknown family: show the AFD part as hex, best effort.
		return fmt.Sprintf("%s%d:%x/%d", neg, it.AddressFamily, it.AFDPart, it.Prefix)
	}
	addr := make([]byte, width)
	copy(addr, it.AFDPart)
	return fmt.Sprintf("%s%d:%s/%d", neg, it.AddressFamily, net.IP(addr).String(), it.Prefix)
}

func (r RecordAPL) String() string {
	parts := make([]string, 0, len(r.Items))
	for _, it := range r.Items {
		parts = append(parts, it.String())
	}
	return strings.Join(parts, " ")
}

func (r RecordAPL) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordAPL) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordAPL) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	for _, it := range r.Items {
		size += w.AppendUInt16(it.AddressFamily)
		size += w.AppendUInt8(it.Prefix)
		n := uint8(len(it.AFDPart)) & 0x7f
		if it.Negation {
			n |= 0x80
		}
		size += w.AppendUInt8(n)
		size += w.AppendBytes(it.AFDPart)
	}
	return size
}

func (r RecordAPL) MarshalJSON() ([]byte, error) {
	items := make([]string, 0, len(r.Items))
	for _, it := range r.Items {
		items = append(items, it.String())
	}
	return json.Marshal(map[string]any{"Items": items})
}

func (r *RecordAPL) UnmarshalJSON(data []byte) error {
	var fields struct {
		Items []string `json:"Items"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse APL record: %w", err)
	}
	r.Items = nil
	for _, s := range fields.Items {
		it, err := parseAPLItem(s)
		if err != nil {
			return fmt.Errorf("invalid APL item %q: %w", s, err)
		}
		r.Items = append(r.Items, it)
	}
	return nil
}

// NewRecordAPLFromString parses zero or more "[!]afi:address/prefix" items
// separated by white space (RFC 3123 Section 3).
func NewRecordAPLFromString(s string) (RecordAPL, error) {
	var r RecordAPL
	for _, f := range strings.Fields(s) {
		it, err := parseAPLItem(f)
		if err != nil {
			return RecordAPL{}, err
		}
		r.Items = append(r.Items, it)
	}
	return r, nil
}

func parseAPLItem(s string) (APLItem, error) {
	var it APLItem
	rest := s
	if strings.HasPrefix(rest, "!") {
		it.Negation = true
		rest = rest[1:]
	}
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return APLItem{}, fmt.Errorf("APL item %q has no address family", s)
	}
	afi, err := strconv.ParseUint(rest[:colon], 10, 16)
	if err != nil {
		return APLItem{}, fmt.Errorf("invalid APL address family %q", rest[:colon])
	}
	addrPrefix := rest[colon+1:]
	slash := strings.LastIndexByte(addrPrefix, '/')
	if slash <= 0 {
		return APLItem{}, fmt.Errorf("APL item %q has no prefix", s)
	}
	prefix, err := strconv.ParseUint(addrPrefix[slash+1:], 10, 8)
	if err != nil {
		return APLItem{}, fmt.Errorf("invalid APL prefix %q", addrPrefix[slash+1:])
	}
	addrStr := addrPrefix[:slash]

	width, known := aplFamilyWidth(uint16(afi))
	if !known {
		return APLItem{}, fmt.Errorf("unsupported APL address family %d", afi)
	}
	ip := net.ParseIP(addrStr)
	if ip == nil {
		return APLItem{}, fmt.Errorf("invalid APL address %q", addrStr)
	}
	var addr []byte
	switch uint16(afi) {
	case APLFamilyIPv4:
		v4 := ip.To4()
		if v4 == nil || prefix > 32 {
			return APLItem{}, fmt.Errorf("invalid IPv4 APL item %q", s)
		}
		addr = append([]byte{}, v4...)
	case APLFamilyIPv6:
		if ip.To4() != nil || ip.To16() == nil || prefix > 128 {
			return APLItem{}, fmt.Errorf("invalid IPv6 APL item %q", s)
		}
		addr = append([]byte{}, ip.To16()...)
	}
	_ = width

	// Trim trailing zero octets (RFC 3123 Section 4).
	n := len(addr)
	for n > 0 && addr[n-1] == 0 {
		n--
	}
	it.AddressFamily = uint16(afi)
	it.Prefix = uint8(prefix)
	it.AFDPart = addr[:n]
	return it, nil
}

// ParseRecordAPL parses an APL record from the RDATA in [begin, end).
func ParseRecordAPL(w WireFormat, begin uint32, end uint32) (r RecordAPL, pos uint32, err error) {
	if end > w.Size() {
		err = fmt.Errorf("invalid APL record RDATA size")
		return
	}
	p := begin
	for p < end {
		if p+4 > end {
			return RecordAPL{}, begin, fmt.Errorf("APL item header truncated")
		}
		family, _ := w.GetUInt16(p)
		prefix, _ := w.GetUInt8(p + 2)
		n, _ := w.GetUInt8(p + 3)
		p += 4
		afdLen := uint32(n & 0x7f)
		if p+afdLen > end {
			return RecordAPL{}, begin, fmt.Errorf("APL AFD part truncated")
		}
		it := APLItem{
			AddressFamily: family,
			Prefix:        prefix,
			Negation:      n&0x80 != 0,
			AFDPart:       append([]byte{}, w[p:p+afdLen]...),
		}
		r.Items = append(r.Items, it)
		p += afdLen
	}
	pos = end
	return
}
