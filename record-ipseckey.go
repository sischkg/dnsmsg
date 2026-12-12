package dnsmsg

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IPSECKEY gateway types (RFC 4025 Section 2.5).
const (
	IPSECKEYGatewayNone uint8 = 0
	IPSECKEYGatewayIPv4 uint8 = 1
	IPSECKEYGatewayIPv6 uint8 = 2
	IPSECKEYGatewayName uint8 = 3
)

// RecordIPSECKEY is the RDATA of an IPSECKEY record (RFC 4025): a precedence, a
// gateway and a public key.  The gateway is one of: none (type 0), an IPv4
// address (type 1, in GatewayAddr), an IPv6 address (type 2, in GatewayAddr) or
// a domain name (type 3, in GatewayName, written uncompressed).
type RecordIPSECKEY struct {
	Precedence  uint8
	GatewayType uint8
	Algorithm   uint8
	GatewayAddr []byte
	GatewayName DomainName
	PublicKey   []byte
}

func (r RecordIPSECKEY) Type() ResourceType {
	return TYPE_IPSECKEY
}

func (r RecordIPSECKEY) gatewayString() string {
	switch r.GatewayType {
	case IPSECKEYGatewayNone:
		return "."
	case IPSECKEYGatewayIPv4, IPSECKEYGatewayIPv6:
		return net.IP(r.GatewayAddr).String()
	case IPSECKEYGatewayName:
		return r.GatewayName.String()
	default:
		return "."
	}
}

func (r RecordIPSECKEY) String() string {
	return fmt.Sprintf("%d %d %d %s %s",
		r.Precedence, r.GatewayType, r.Algorithm, r.gatewayString(), encodeBase64(r.PublicKey))
}

func (r RecordIPSECKEY) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordIPSECKEY) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.AppendCanonicalWireFormat(w)
}

func (r RecordIPSECKEY) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	var size uint32
	size += w.AppendUInt8(r.Precedence)
	size += w.AppendUInt8(r.GatewayType)
	size += w.AppendUInt8(r.Algorithm)
	switch r.GatewayType {
	case IPSECKEYGatewayIPv4, IPSECKEYGatewayIPv6:
		size += w.AppendBytes(r.GatewayAddr)
	case IPSECKEYGatewayName:
		size += w.AppendCanonicalDomainName(r.GatewayName)
	}
	size += w.AppendBytes(r.PublicKey)
	return size
}

func (r RecordIPSECKEY) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Precedence":  r.Precedence,
		"GatewayType": r.GatewayType,
		"Algorithm":   r.Algorithm,
		"Gateway":     r.gatewayString(),
		"PublicKey":   encodeBase64(r.PublicKey),
	})
}

func (r *RecordIPSECKEY) UnmarshalJSON(data []byte) error {
	var fields struct {
		Precedence  uint8  `json:"Precedence"`
		GatewayType uint8  `json:"GatewayType"`
		Algorithm   uint8  `json:"Algorithm"`
		Gateway     string `json:"Gateway"`
		PublicKey   string `json:"PublicKey"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse IPSECKEY record: %w", err)
	}
	key, err := decodeBase64(fields.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid IPSECKEY public key: %w", err)
	}
	r.Precedence = fields.Precedence
	r.GatewayType = fields.GatewayType
	r.Algorithm = fields.Algorithm
	r.PublicKey = key
	return r.setGateway(fields.Gateway)
}

// setGateway fills GatewayAddr/GatewayName from the presentation gateway token
// according to GatewayType.
func (r *RecordIPSECKEY) setGateway(gw string) error {
	r.GatewayAddr = nil
	r.GatewayName = DomainName{}
	switch r.GatewayType {
	case IPSECKEYGatewayNone:
		if gw != "." {
			return fmt.Errorf(`IPSECKEY gateway must be "." for type 0, got %q`, gw)
		}
	case IPSECKEYGatewayIPv4:
		ip := net.ParseIP(gw)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("IPSECKEY gateway %q is not an IPv4 address", gw)
		}
		r.GatewayAddr = append([]byte{}, ip.To4()...)
	case IPSECKEYGatewayIPv6:
		ip := net.ParseIP(gw)
		if ip == nil || ip.To4() != nil || ip.To16() == nil {
			return fmt.Errorf("IPSECKEY gateway %q is not an IPv6 address", gw)
		}
		r.GatewayAddr = append([]byte{}, ip.To16()...)
	case IPSECKEYGatewayName:
		name, err := NewDomainNameFromString(gw)
		if err != nil {
			return fmt.Errorf("invalid IPSECKEY gateway name %q: %w", gw, err)
		}
		r.GatewayName = name
	default:
		return fmt.Errorf("unsupported IPSECKEY gateway type %d", r.GatewayType)
	}
	return nil
}

// NewRecordIPSECKEYFromString parses
// "<precedence> <gateway-type> <algorithm> <gateway> <base64-public-key>".
func NewRecordIPSECKEYFromString(s string) (RecordIPSECKEY, error) {
	fields := strings.Fields(s)
	if len(fields) < 5 {
		return RecordIPSECKEY{}, fmt.Errorf(`invalid IPSECKEY record format "%s"`, s)
	}
	precedence, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return RecordIPSECKEY{}, fmt.Errorf(`invalid IPSECKEY precedence "%s"`, fields[0])
	}
	gatewayType, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil || gatewayType > 3 {
		return RecordIPSECKEY{}, fmt.Errorf(`invalid IPSECKEY gateway type "%s"`, fields[1])
	}
	algorithm, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return RecordIPSECKEY{}, fmt.Errorf(`invalid IPSECKEY algorithm "%s"`, fields[2])
	}
	key, err := decodeBase64(strings.Join(fields[4:], ""))
	if err != nil {
		return RecordIPSECKEY{}, fmt.Errorf("invalid IPSECKEY public key: %w", err)
	}
	r := RecordIPSECKEY{
		Precedence:  uint8(precedence),
		GatewayType: uint8(gatewayType),
		Algorithm:   uint8(algorithm),
		PublicKey:   key,
	}
	if err := r.setGateway(fields[3]); err != nil {
		return RecordIPSECKEY{}, err
	}
	return r, nil
}

// ParseRecordIPSECKEY parses an IPSECKEY record from the RDATA in [begin, end).
func ParseRecordIPSECKEY(w WireFormat, begin uint32, end uint32) (r RecordIPSECKEY, pos uint32, err error) {
	if end > w.Size() || end < begin+3 {
		err = fmt.Errorf("invalid IPSECKEY record RDATA size")
		return
	}
	r.Precedence, _ = w.GetUInt8(begin)
	r.GatewayType, _ = w.GetUInt8(begin + 1)
	r.Algorithm, _ = w.GetUInt8(begin + 2)
	p := begin + 3
	switch r.GatewayType {
	case IPSECKEYGatewayNone:
	case IPSECKEYGatewayIPv4:
		if p+4 > end {
			return RecordIPSECKEY{}, begin, fmt.Errorf("IPSECKEY IPv4 gateway truncated")
		}
		r.GatewayAddr = append([]byte{}, w[p:p+4]...)
		p += 4
	case IPSECKEYGatewayIPv6:
		if p+16 > end {
			return RecordIPSECKEY{}, begin, fmt.Errorf("IPSECKEY IPv6 gateway truncated")
		}
		r.GatewayAddr = append([]byte{}, w[p:p+16]...)
		p += 16
	case IPSECKEYGatewayName:
		name, next, e := NewDomainNameFromCompressedWireFormat(&w, p)
		if e != nil {
			return RecordIPSECKEY{}, begin, fmt.Errorf("cannot parse IPSECKEY gateway name: %w", e)
		}
		r.GatewayName = name
		p = next
	default:
		return RecordIPSECKEY{}, begin, fmt.Errorf("unsupported IPSECKEY gateway type %d", r.GatewayType)
	}
	if p > end {
		return RecordIPSECKEY{}, begin, fmt.Errorf("IPSECKEY gateway exceeds RDATA")
	}
	r.PublicKey = append([]byte{}, w[p:end]...)
	pos = end
	return
}
