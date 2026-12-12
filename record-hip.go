package dnsmsg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RecordHIP is the RDATA of a HIP record (RFC 8005): a Host Identity Tag, the
// public key it was derived from, and zero or more rendezvous server names.
// On the wire the HIT and public-key lengths and the PK algorithm precede the
// HIT and key; the rendezvous servers (uncompressed names) fill the rest.
type RecordHIP struct {
	PKAlgorithm       uint8
	HIT               []byte
	PublicKey         []byte
	RendezvousServers []DomainName
}

func NewRecordHIP(pkAlgorithm uint8, hit, publicKey []byte, rendezvous []DomainName) RecordHIP {
	return RecordHIP{PKAlgorithm: pkAlgorithm, HIT: hit, PublicKey: publicKey, RendezvousServers: rendezvous}
}

func (r RecordHIP) Type() ResourceType {
	return TYPE_HIP
}

func (r RecordHIP) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s %s", r.PKAlgorithm, hex.EncodeToString(r.HIT), encodeBase64(r.PublicKey))
	for _, rv := range r.RendezvousServers {
		b.WriteByte(' ')
		b.WriteString(rv.String())
	}
	return b.String()
}

func (r RecordHIP) CanonicalWireFormat() []byte {
	w := new(WireFormat)
	r.AppendCanonicalWireFormat(w)
	return *w
}

func (r RecordHIP) AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32 {
	return r.appendWireFormat(w, false)
}

func (r RecordHIP) AppendCanonicalWireFormat(w *WireFormat) uint32 {
	return r.appendWireFormat(w, true)
}

func (r RecordHIP) appendWireFormat(w *WireFormat, canonical bool) uint32 {
	var size uint32
	size += w.AppendUInt8(uint8(len(r.HIT)))
	size += w.AppendUInt8(r.PKAlgorithm)
	size += w.AppendUInt16(uint16(len(r.PublicKey)))
	size += w.AppendBytes(r.HIT)
	size += w.AppendBytes(r.PublicKey)
	for _, rv := range r.RendezvousServers {
		if canonical {
			size += w.AppendCanonicalDomainName(rv)
		} else {
			size += w.AppendDomainName(rv, nil)
		}
	}
	return size
}

func (r RecordHIP) MarshalJSON() ([]byte, error) {
	servers := make([]string, 0, len(r.RendezvousServers))
	for _, rv := range r.RendezvousServers {
		servers = append(servers, rv.String())
	}
	return json.Marshal(map[string]any{
		"PKAlgorithm":       r.PKAlgorithm,
		"HIT":               hex.EncodeToString(r.HIT),
		"PublicKey":         encodeBase64(r.PublicKey),
		"RendezvousServers": servers,
	})
}

func (r *RecordHIP) UnmarshalJSON(data []byte) error {
	var fields struct {
		PKAlgorithm       uint8    `json:"PKAlgorithm"`
		HIT               string   `json:"HIT"`
		PublicKey         string   `json:"PublicKey"`
		RendezvousServers []string `json:"RendezvousServers"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse HIP record: %w", err)
	}
	hit, err := hex.DecodeString(fields.HIT)
	if err != nil {
		return fmt.Errorf("invalid HIP HIT: %w", err)
	}
	key, err := decodeBase64(fields.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid HIP public key: %w", err)
	}
	var servers []DomainName
	for _, s := range fields.RendezvousServers {
		name, err := NewDomainNameFromString(s)
		if err != nil {
			return fmt.Errorf("invalid HIP rendezvous server %q: %w", s, err)
		}
		servers = append(servers, name)
	}
	r.PKAlgorithm = fields.PKAlgorithm
	r.HIT = hit
	r.PublicKey = key
	r.RendezvousServers = servers
	return nil
}

// NewRecordHIPFromString parses
// "<pk-algorithm> <hex-HIT> <base64-public-key> [rendezvous ...]".
func NewRecordHIPFromString(s string) (RecordHIP, error) {
	fields := strings.Fields(s)
	if len(fields) < 3 {
		return RecordHIP{}, fmt.Errorf(`invalid HIP record format "%s"`, s)
	}
	algorithm, err := strconv.ParseUint(fields[0], 10, 8)
	if err != nil {
		return RecordHIP{}, fmt.Errorf(`invalid HIP PK algorithm "%s"`, fields[0])
	}
	hit, err := hex.DecodeString(fields[1])
	if err != nil {
		return RecordHIP{}, fmt.Errorf("invalid HIP HIT: %w", err)
	}
	if len(hit) > 0xff {
		return RecordHIP{}, fmt.Errorf("HIP HIT exceeds 255 octets")
	}
	key, err := decodeBase64(fields[2])
	if err != nil {
		return RecordHIP{}, fmt.Errorf("invalid HIP public key: %w", err)
	}
	var servers []DomainName
	for _, f := range fields[3:] {
		name, err := NewDomainNameFromString(f)
		if err != nil {
			return RecordHIP{}, fmt.Errorf("invalid HIP rendezvous server %q: %w", f, err)
		}
		servers = append(servers, name)
	}
	return NewRecordHIP(uint8(algorithm), hit, key, servers), nil
}

// ParseRecordHIP parses a HIP record from the RDATA in [begin, end).
func ParseRecordHIP(w WireFormat, begin uint32, end uint32) (r RecordHIP, pos uint32, err error) {
	if end > w.Size() || end < begin+4 {
		err = fmt.Errorf("invalid HIP record RDATA size")
		return
	}
	hitLen, _ := w.GetUInt8(begin)
	r.PKAlgorithm, _ = w.GetUInt8(begin + 1)
	pkLen, _ := w.GetUInt16(begin + 2)
	p := begin + 4
	if p+uint32(hitLen)+uint32(pkLen) > end {
		err = fmt.Errorf("HIP HIT/public key exceed RDATA")
		return
	}
	r.HIT = append([]byte{}, w[p:p+uint32(hitLen)]...)
	p += uint32(hitLen)
	r.PublicKey = append([]byte{}, w[p:p+uint32(pkLen)]...)
	p += uint32(pkLen)
	for p < end {
		name, next, e := NewDomainNameFromCompressedWireFormat(&w, p)
		if e != nil {
			return RecordHIP{}, begin, fmt.Errorf("cannot parse HIP rendezvous server: %w", e)
		}
		r.RendezvousServers = append(r.RendezvousServers, name)
		p = next
	}
	pos = end
	return
}
