package dnsmsg

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const UDP_BUFFER_SIZE = 1 << 12
const TCP_BUFFER_SIZE = 1 << 15

// EDNS0DefaultPayloadSize is the default recommended EDNS(0) UDP payload
// size advertised in the OPT record's TTL field (RFC 6891 Section 6.1.1,
// the recommended value of 1232 bytes).
const EDNS0DefaultPayloadSize uint32 = 1232

const DOMAINNAME_MAX_LENGTH uint32 = 255

const (
	QRQuery uint8 = iota
	QRResponse
)

const (
	OpcodeQuery uint8 = iota
	OpcodeIQuery
	OpcodeStatus
)

// OPCODEs that fall outside the original three-value block above.  Values 3
// and 6-15 are unassigned or reserved, so these carry explicit numbers
// rather than continuing the iota block.
const (
	OpcodeNotify uint8 = 4 // NOTIFY (RFC 1996)
	OpcodeUpdate uint8 = 5 // UPDATE (RFC 2136)
)

const (
	RCodeNoError uint8 = iota
	RCodeFormatError
	RCodeServerFailure
	RCodeNameError
	RCodeNotImplemented
	RCodeRefused
	RCodeYXDomain // a name exists when it should not (RFC 2136)
	RCodeYXRRSet  // an RRset exists when it should not (RFC 2136)
	RCodeNXRRSet  // an RRset that should exist does not (RFC 2136)
	RCodeNotAuth  // server not authoritative / not authorized (RFC 2136, RFC 8945)
	RCodeNotZone  // a name is not in the zone (RFC 2136)
)

// RCodeBadVers is the EDNS(0) BADVERS response code (RFC 6891 Section 9).
// It is a twelve-bit extended RCODE: its low four bits go in the message
// header's RCODE field and its upper eight bits in an OPT record's extended
// RCODE byte, so it is set through Message.SetExtendedRCODE rather than by
// assigning Message.RCODE.
const RCodeBadVers uint16 = 16

const (
	DNSoverUDP = "udp"
	DNSoverTCP = "tcp"
)

type ResourceType uint16

const (
	TYPE_A          ResourceType = 1
	TYPE_NS         ResourceType = 2
	TYPE_CNAME      ResourceType = 5
	TYPE_SOA        ResourceType = 6
	TYPE_PTR        ResourceType = 12
	TYPE_NULL       ResourceType = 10
	TYPE_HINFO      ResourceType = 13
	TYPE_MX         ResourceType = 15
	TYPE_RP         ResourceType = 17
	TYPE_AFSDB      ResourceType = 18
	TYPE_TXT        ResourceType = 16
	TYPE_LOC        ResourceType = 29
	TYPE_SRV        ResourceType = 33
	TYPE_KX         ResourceType = 36
	TYPE_CERT       ResourceType = 37
	TYPE_NAPTR      ResourceType = 35
	TYPE_APL        ResourceType = 42
	TYPE_IPSECKEY   ResourceType = 45
	TYPE_SSHFP      ResourceType = 44
	TYPE_DHCID      ResourceType = 49
	TYPE_SMIMEA     ResourceType = 53
	TYPE_HIP        ResourceType = 55
	TYPE_CDS        ResourceType = 59
	TYPE_CDNSKEY    ResourceType = 60
	TYPE_OPENPGPKEY ResourceType = 61
	TYPE_CSYNC      ResourceType = 62
	TYPE_ZONEMD     ResourceType = 63
	TYPE_NID        ResourceType = 104
	TYPE_L32        ResourceType = 105
	TYPE_L64        ResourceType = 106
	TYPE_LP         ResourceType = 107
	TYPE_EUI48      ResourceType = 108
	TYPE_EUI64      ResourceType = 109
	TYPE_URI        ResourceType = 256
	TYPE_CAA        ResourceType = 257
	TYPE_AAAA       ResourceType = 28
	TYPE_DNAME      ResourceType = 39
	TYPE_DS         ResourceType = 43
	TYPE_OPT        ResourceType = 41
	TYPE_RRSIG      ResourceType = 46
	TYPE_DNSKEY     ResourceType = 48
	TYPE_TLSA       ResourceType = 52
	TYPE_SVCB       ResourceType = 64
	TYPE_HTTPS      ResourceType = 65
	TYPE_TKEY       ResourceType = 249
	TYPE_TSIG       ResourceType = 250
	TYPE_NSEC       ResourceType = 47
	TYPE_NSEC3      ResourceType = 50
	TYPE_NSEC3PARAM ResourceType = 51
)

func (t ResourceType) String() string {
	switch t {
	case TYPE_A:
		return "A"
	case TYPE_NS:
		return "NS"
	case TYPE_CNAME:
		return "CNAME"
	case TYPE_SOA:
		return "SOA"
	case TYPE_PTR:
		return "PTR"
	case TYPE_NULL:
		return "NULL"
	case TYPE_HINFO:
		return "HINFO"
	case TYPE_MX:
		return "MX"
	case TYPE_LOC:
		return "LOC"
	case TYPE_SRV:
		return "SRV"
	case TYPE_NAPTR:
		return "NAPTR"
	case TYPE_SSHFP:
		return "SSHFP"
	case TYPE_CSYNC:
		return "CSYNC"
	case TYPE_RP:
		return "RP"
	case TYPE_AFSDB:
		return "AFSDB"
	case TYPE_KX:
		return "KX"
	case TYPE_CERT:
		return "CERT"
	case TYPE_APL:
		return "APL"
	case TYPE_IPSECKEY:
		return "IPSECKEY"
	case TYPE_DHCID:
		return "DHCID"
	case TYPE_SMIMEA:
		return "SMIMEA"
	case TYPE_HIP:
		return "HIP"
	case TYPE_CDS:
		return "CDS"
	case TYPE_CDNSKEY:
		return "CDNSKEY"
	case TYPE_OPENPGPKEY:
		return "OPENPGPKEY"
	case TYPE_ZONEMD:
		return "ZONEMD"
	case TYPE_NID:
		return "NID"
	case TYPE_L32:
		return "L32"
	case TYPE_L64:
		return "L64"
	case TYPE_LP:
		return "LP"
	case TYPE_EUI48:
		return "EUI48"
	case TYPE_EUI64:
		return "EUI64"
	case TYPE_URI:
		return "URI"
	case TYPE_CAA:
		return "CAA"
	case TYPE_TXT:
		return "TXT"
	case TYPE_AAAA:
		return "AAAA"
	case TYPE_DNAME:
		return "DNAME"
	case TYPE_DS:
		return "DS"
	case TYPE_OPT:
		return "OPT"
	case TYPE_RRSIG:
		return "RRSIG"
	case TYPE_DNSKEY:
		return "DNSKEY"
	case TYPE_TLSA:
		return "TLSA"
	case TYPE_SVCB:
		return "SVCB"
	case TYPE_HTTPS:
		return "HTTPS"
	case TYPE_TKEY:
		return "TKEY"
	case TYPE_TSIG:
		return "TSIG"
	case TYPE_NSEC:
		return "NSEC"
	case TYPE_NSEC3:
		return "NSEC3"
	case TYPE_NSEC3PARAM:
		return "NSEC3PARAM"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func NewType(s string) (ResourceType, error) {
	name := strings.ToUpper(s)
	pattern := regexp.MustCompile(`TYPE(\d+)`)
	matched := pattern.FindStringSubmatch(name)
	if len(matched) > 0 {
		t, _ := strconv.ParseUint(matched[1], 10, 16)
		return ResourceType(t), nil
	}
	switch name {
	case "A":
		return TYPE_A, nil
	case "NS":
		return TYPE_NS, nil
	case "CNAME":
		return TYPE_CNAME, nil
	case "SOA":
		return TYPE_SOA, nil
	case "PTR":
		return TYPE_PTR, nil
	case "NULL":
		return TYPE_NULL, nil
	case "HINFO":
		return TYPE_HINFO, nil
	case "MX":
		return TYPE_MX, nil
	case "LOC":
		return TYPE_LOC, nil
	case "SRV":
		return TYPE_SRV, nil
	case "NAPTR":
		return TYPE_NAPTR, nil
	case "SSHFP":
		return TYPE_SSHFP, nil
	case "CSYNC":
		return TYPE_CSYNC, nil
	case "RP":
		return TYPE_RP, nil
	case "AFSDB":
		return TYPE_AFSDB, nil
	case "KX":
		return TYPE_KX, nil
	case "CERT":
		return TYPE_CERT, nil
	case "APL":
		return TYPE_APL, nil
	case "IPSECKEY":
		return TYPE_IPSECKEY, nil
	case "DHCID":
		return TYPE_DHCID, nil
	case "SMIMEA":
		return TYPE_SMIMEA, nil
	case "HIP":
		return TYPE_HIP, nil
	case "CDS":
		return TYPE_CDS, nil
	case "CDNSKEY":
		return TYPE_CDNSKEY, nil
	case "OPENPGPKEY":
		return TYPE_OPENPGPKEY, nil
	case "ZONEMD":
		return TYPE_ZONEMD, nil
	case "NID":
		return TYPE_NID, nil
	case "L32":
		return TYPE_L32, nil
	case "L64":
		return TYPE_L64, nil
	case "LP":
		return TYPE_LP, nil
	case "EUI48":
		return TYPE_EUI48, nil
	case "EUI64":
		return TYPE_EUI64, nil
	case "URI":
		return TYPE_URI, nil
	case "CAA":
		return TYPE_CAA, nil
	case "TXT":
		return TYPE_TXT, nil
	case "AAAA":
		return TYPE_AAAA, nil
	case "DNAME":
		return TYPE_DNAME, nil
	case "DS":
		return TYPE_DS, nil
	case "OPT":
		return TYPE_OPT, nil
	case "RRSIG":
		return TYPE_RRSIG, nil
	case "DNSKEY":
		return TYPE_DNSKEY, nil
	case "TLSA":
		return TYPE_TLSA, nil
	case "SVCB":
		return TYPE_SVCB, nil
	case "HTTPS":
		return TYPE_HTTPS, nil
	case "TKEY":
		return TYPE_TKEY, nil
	case "TSIG":
		return TYPE_TSIG, nil
	case "NSEC":
		return TYPE_NSEC, nil
	case "NSEC3":
		return TYPE_NSEC3, nil
	case "NSEC3PARAM":
		return TYPE_NSEC3PARAM, nil
	default:
		return 0, fmt.Errorf(`unknown resource type "%s"`, s)
	}
}

type ResourceClass uint16

const (
	CLASS_IN     ResourceClass = 1
	CLASS_CHAOS  ResourceClass = 3
	CLASS_HESIOD ResourceClass = 4
	CLASS_ANY    ResourceClass = 255
)

func (c ResourceClass) String() string {
	switch c {
	case CLASS_IN:
		return "IN"
	case CLASS_CHAOS:
		return "CH"
	case CLASS_HESIOD:
		return "HS"
	case CLASS_ANY:
		return "ANY"
	default:
		return fmt.Sprintf("CLASS%d", c)
	}
}

func NewClass(s string) (ResourceClass, error) {
	pattern := regexp.MustCompile(`CLASS(\d+)`)
	matched := pattern.FindStringSubmatch(s)
	if len(matched) > 0 {
		t, _ := strconv.ParseUint(matched[1], 10, 16)
		return ResourceClass(t), nil
	}
	switch s {
	case "IN":
		return CLASS_IN, nil
	case "CH":
		return CLASS_CHAOS, nil
	case "HS":
		return CLASS_HESIOD, nil
	case "ANY":
		return CLASS_ANY, nil
	default:
		return 0, fmt.Errorf(`unknown resource class "%s"`, s)
	}
}

type QuestionSectionEntry struct {
	QName DomainName
	Class ResourceClass
	Type  ResourceType
}

func (q QuestionSectionEntry) String() string {
	return fmt.Sprintf("%s %s %s", q.QName.String(), q.Class.String(), q.Type.String())
}

// MarshalJSON encodes the question section entry as a JSON object.  Domain
// names, resource classes, and resource types are encoded as their
// presentation-format strings.
func (q QuestionSectionEntry) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"QName": q.QName,
		"Class": q.Class.String(),
		"Type":  q.Type.String(),
	})
}

// UnmarshalJSON decodes a question section entry from the JSON object
// MarshalJSON produces.  The class and type also accept their numeric codes.
func (q *QuestionSectionEntry) UnmarshalJSON(data []byte) error {
	var fields struct {
		QName DomainName      `json:"QName"`
		Class json.RawMessage `json:"Class"`
		Type  json.RawMessage `json:"Type"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse question section entry: %w", err)
	}
	class, err := decodeResourceClass(fields.Class)
	if err != nil {
		return err
	}
	rtyp, err := decodeResourceType(fields.Type)
	if err != nil {
		return err
	}
	q.QName = fields.QName
	q.Class = class
	q.Type = rtyp
	return nil
}

// decodeResourceClass decodes a resource class from its name string ("IN",
// "CLASS42") or its numeric code.
func decodeResourceClass(data json.RawMessage) (ResourceClass, error) {
	if len(data) == 0 {
		return 0, fmt.Errorf("missing resource class")
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		return NewClass(s)
	}
	var n uint16
	if err := json.Unmarshal(data, &n); err != nil {
		return 0, fmt.Errorf("invalid resource class %s", data)
	}
	return ResourceClass(n), nil
}

// decodeResourceType decodes a resource type from its name string ("A",
// "TYPE100") or its numeric code.
func decodeResourceType(data json.RawMessage) (ResourceType, error) {
	if len(data) == 0 {
		return 0, fmt.Errorf("missing resource type")
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		return NewType(s)
	}
	var n uint16
	if err := json.Unmarshal(data, &n); err != nil {
		return 0, fmt.Errorf("invalid resource type %s", data)
	}
	return ResourceType(n), nil
}

func AppendQuestionSectionEntry(w *WireFormat, q QuestionSectionEntry, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	size += w.AppendDomainName(q.QName, db)
	size += w.AppendUInt16(uint16(q.Type))
	size += w.AppendUInt16(uint16(q.Class))
	return size
}

func ParseQuestionSectionEntry(w WireFormat, begin uint32) (q QuestionSectionEntry, end uint32, err error) {
	var p uint32
	q.QName, p, err = NewDomainNameFromCompressedWireFormat(&w, begin)
	if err != nil {
		err = fmt.Errorf("cannot parse QNAME(%s)", err)
		return
	}

	t, err := w.GetUInt16(p)
	q.Type = ResourceType(t)
	if err != nil {
		err = fmt.Errorf("cannot parse QTYPE(%s)", err)
		return
	}
	p += 2

	c, err := w.GetUInt16(p)
	q.Class = ResourceClass(c)
	if err != nil {
		err = fmt.Errorf("cannot parse QCLASS(%s)", err)
		return
	}
	p += 2

	end = p
	return
}

type RDATA interface {
	Type() ResourceType
	String() string
	CanonicalWireFormat() []byte
	AppendWireFormat(*WireFormat, *NameCompressionDB) uint32
	AppendCanonicalWireFormat(*WireFormat) uint32
}

type ResourceRecord struct {
	Name  DomainName
	Class ResourceClass
	Type  ResourceType
	TTL   uint32
	RData RDATA
}

// String formats the record in RFC 1035 Section 5.1 master-file field order:
// owner name, TTL, class, type, RDATA, with the class and type as their names
// (IN, A, …) rather than numbers. (Earlier versions wrote the fields as
// name class type TTL with the class and type as decimal numbers, which no
// master-file parser accepts.)
func (rr ResourceRecord) String() string {
	return fmt.Sprintf("%s %d %s %s %s",
		rr.Name.String(), rr.TTL, rr.Class.String(), rr.Type.String(), rr.RData.String())
}

// MarshalJSON encodes the resource record as a JSON object.  The record
// name is encoded as its presentation-format string, the resource class
// and type as their names, and the RDATA via the concrete record type's
// own MarshalJSON.
func (rr ResourceRecord) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"Name":  rr.Name,
		"Class": rr.Class.String(),
		"Type":  rr.Type.String(),
		"TTL":   rr.TTL,
		"RData": rr.RData,
	})
}

// UnmarshalJSON decodes a resource record from the JSON object MarshalJSON
// produces.  The RDATA is decoded into the concrete record type selected by
// the record type; types the library does not interpret are decoded as
// RecordRaw.  The class and type also accept their numeric codes.
func (rr *ResourceRecord) UnmarshalJSON(data []byte) error {
	var fields struct {
		Name  DomainName      `json:"Name"`
		Class json.RawMessage `json:"Class"`
		Type  json.RawMessage `json:"Type"`
		TTL   uint32          `json:"TTL"`
		RData json.RawMessage `json:"RData"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse resource record: %w", err)
	}
	class, err := decodeResourceClass(fields.Class)
	if err != nil {
		return err
	}
	rtyp, err := decodeResourceType(fields.Type)
	if err != nil {
		return err
	}
	rr.Name = fields.Name
	rr.Class = class
	rr.Type = rtyp
	rr.TTL = fields.TTL
	return rr.unmarshalRData(fields.RData)
}

// unmarshalRData decodes the RDATA of a record whose Type is already set,
// mirroring the dispatch of ParseResourceRecord.  A null or absent RDATA
// leaves RData nil.
func (rr *ResourceRecord) unmarshalRData(data json.RawMessage) error {
	if len(data) == 0 || string(data) == "null" {
		rr.RData = nil
		return nil
	}

	var rdata RDATA
	switch rr.Type {
	case TYPE_A:
		rdata = new(RecordA)
	case TYPE_NS:
		rdata = new(RecordNS)
	case TYPE_CNAME:
		rdata = new(RecordCNAME)
	case TYPE_MX:
		rdata = new(RecordMX)
	case TYPE_PTR:
		rdata = new(RecordPTR)
	case TYPE_NULL:
		rdata = new(RecordNULL)
	case TYPE_HINFO:
		rdata = new(RecordHINFO)
	case TYPE_TXT:
		rdata = new(RecordTXT)
	case TYPE_LOC:
		rdata = new(RecordLOC)
	case TYPE_SRV:
		rdata = new(RecordSRV)
	case TYPE_NAPTR:
		rdata = new(RecordNAPTR)
	case TYPE_SSHFP:
		rdata = new(RecordSSHFP)
	case TYPE_CSYNC:
		rdata = new(RecordCSYNC)
	case TYPE_URI:
		rdata = new(RecordURI)
	case TYPE_CAA:
		rdata = new(RecordCAA)
	case TYPE_RP:
		rdata = new(RecordRP)
	case TYPE_AFSDB:
		rdata = new(RecordAFSDB)
	case TYPE_KX:
		rdata = new(RecordKX)
	case TYPE_CERT:
		rdata = new(RecordCERT)
	case TYPE_APL:
		rdata = new(RecordAPL)
	case TYPE_IPSECKEY:
		rdata = new(RecordIPSECKEY)
	case TYPE_DHCID:
		rdata = new(RecordDHCID)
	case TYPE_SMIMEA:
		rdata = new(RecordSMIMEA)
	case TYPE_HIP:
		rdata = new(RecordHIP)
	case TYPE_CDS:
		rdata = new(RecordCDS)
	case TYPE_CDNSKEY:
		rdata = new(RecordCDNSKEY)
	case TYPE_OPENPGPKEY:
		rdata = new(RecordOPENPGPKEY)
	case TYPE_ZONEMD:
		rdata = new(RecordZONEMD)
	case TYPE_NID:
		rdata = new(RecordNID)
	case TYPE_L32:
		rdata = new(RecordL32)
	case TYPE_L64:
		rdata = new(RecordL64)
	case TYPE_LP:
		rdata = new(RecordLP)
	case TYPE_EUI48:
		rdata = new(RecordEUI48)
	case TYPE_EUI64:
		rdata = new(RecordEUI64)
	case TYPE_SOA:
		rdata = new(RecordSOA)
	case TYPE_AAAA:
		rdata = new(RecordAAAA)
	case TYPE_DNAME:
		rdata = new(RecordDNAME)
	case TYPE_DS:
		rdata = new(RecordDS)
	case TYPE_OPT:
		rdata = new(RecordOPT)
	case TYPE_RRSIG:
		rdata = new(RecordRRSIG)
	case TYPE_DNSKEY:
		rdata = new(RecordDNSKEY)
	case TYPE_TLSA:
		rdata = new(RecordTLSA)
	case TYPE_SVCB:
		rdata = new(RecordSVCB)
	case TYPE_HTTPS:
		rdata = new(RecordHTTPS)
	case TYPE_TKEY:
		rdata = new(RecordTKEY)
	case TYPE_NSEC:
		rdata = new(RecordNSEC)
	case TYPE_NSEC3:
		rdata = new(RecordNSEC3)
	case TYPE_NSEC3PARAM:
		rdata = new(RecordNSEC3PARAM)
	default:
		raw := new(RecordRaw)
		if err := json.Unmarshal(data, raw); err != nil {
			return fmt.Errorf("cannot parse %s RDATA: %w", rr.Type.String(), err)
		}
		// The record's own type is authoritative over the copy embedded in
		// the raw RDATA.
		raw.rtype = rr.Type
		rr.RData = raw
		return nil
	}

	if err := json.Unmarshal(data, rdata); err != nil {
		return fmt.Errorf("cannot parse %s RDATA: %w", rr.Type.String(), err)
	}
	rr.RData = rdata
	return nil
}

// rrClassField returns the value to write in a record's CLASS field.  An OPT
// record writes the requestor's UDP payload size, which this package keeps in
// the record's TTL, instead of a class (RFC 6891 Section 6.1.1).  A payload
// size larger than the field can hold is truncated to its low sixteen bits.
func rrClassField(rr ResourceRecord) uint16 {
	switch rr.RData.(type) {
	case RecordOPT, *RecordOPT:
		return uint16(rr.TTL)
	}
	return uint16(rr.Class)
}

// rrTTLField returns the value to write in a record's TTL field.  An OPT
// record writes the packed extended RCODE, version and flags instead of a
// time to live (RFC 6891 Section 6.1.3).
func rrTTLField(rr ResourceRecord) uint32 {
	switch opt := rr.RData.(type) {
	case RecordOPT:
		return opt.packedTTL()
	case *RecordOPT:
		return opt.packedTTL()
	}
	return rr.TTL
}

// unpackOPTFields undoes the packing of an OPT record's wire fields that
// AppendResourceRecord applies: the CLASS field carries the requestor's UDP
// payload size and the TTL field the extended RCODE, the version and the
// flags (RFC 6891 Section 6.1.1 and 6.1.3).  The record is stored with Class
// CLASS_IN and TTL set to the payload size, which is the form this package
// uses for OPT records in memory.  The extended RCODE (the TTL field's most
// significant byte) is kept in RecordOPT.ExtendedRCODE, the upper eight bits
// of the twelve-bit response code whose lower four bits are Message.RCODE.
func unpackOPTFields(rr *ResourceRecord, opt *RecordOPT) {
	opt.ExtendedRCODE = uint8(rr.TTL >> 24)
	opt.Version = uint8(rr.TTL >> 16)
	opt.Flags = uint16(rr.TTL)
	rr.TTL = uint32(rr.Class)
	rr.Class = CLASS_IN
}

func AppendResourceRecord(w *WireFormat, rr ResourceRecord, db *NameCompressionDB) uint32 {
	var size uint32 = 0
	size += w.AppendDomainName(rr.Name, db)
	size += w.AppendUInt16(uint16(rr.Type))
	size += w.AppendUInt16(rrClassField(rr))
	size += w.AppendUInt32(rrTTLField(rr))
	posRDLen := w.Size()
	size += w.AppendUInt16(0) // dummy data
	rdlen := rr.RData.AppendWireFormat(w, db)
	w.PutUint16(posRDLen, uint16(rdlen))
	size += rdlen
	return size
}

func ParseResourceRecord(w WireFormat, begin uint32) (rr ResourceRecord, end uint32, err error) {
	var p uint32
	rr.Name, p, err = NewDomainNameFromCompressedWireFormat(&w, begin)
	if err != nil {
		err = fmt.Errorf("cannot parse domainname(%s)", err)
		return
	}
	if p+10 > w.Size() {
		err = fmt.Errorf("not enough size for resource record")
		return
	}

	rtype, _ := w.GetUInt16(p)
	rr.Type = ResourceType(rtype)
	p += 2
	class, _ := w.GetUInt16(p)
	rr.Class = ResourceClass(class)
	p += 2
	rr.TTL, _ = w.GetUInt32(p)
	p += 4
	size, _ := w.GetUInt16(p)
	p += 2
	end = p + uint32(size)

	switch rr.Type {
	case TYPE_A:
		rr.RData, _, err = ParseRecordA(w, p)
	case TYPE_NS:
		rr.RData, _, err = ParseRecordNS(w, p)
	case TYPE_CNAME:
		rr.RData, _, err = ParseRecordCNAME(w, p)
	case TYPE_MX:
		rr.RData, _, err = ParseRecordMX(w, p)
	case TYPE_PTR:
		rr.RData, _, err = ParseRecordPTR(w, p)
	case TYPE_NULL:
		rr.RData, _, err = ParseRecordNULL(w, p, end)
	case TYPE_HINFO:
		rr.RData, _, err = ParseRecordHINFO(w, p, end)
	case TYPE_TXT:
		rr.RData, _, err = ParseRecordTXT(w, p, end)
	case TYPE_LOC:
		rr.RData, _, err = ParseRecordLOC(w, p, end)
	case TYPE_SRV:
		rr.RData, _, err = ParseRecordSRV(w, p)
	case TYPE_NAPTR:
		rr.RData, _, err = ParseRecordNAPTR(w, p, end)
	case TYPE_SSHFP:
		rr.RData, _, err = ParseRecordSSHFP(w, p, end)
	case TYPE_CSYNC:
		rr.RData, _, err = ParseRecordCSYNC(w, p, end)
	case TYPE_URI:
		rr.RData, _, err = ParseRecordURI(w, p, end)
	case TYPE_CAA:
		rr.RData, _, err = ParseRecordCAA(w, p, end)
	case TYPE_RP:
		rr.RData, _, err = ParseRecordRP(w, p)
	case TYPE_AFSDB:
		rr.RData, _, err = ParseRecordAFSDB(w, p)
	case TYPE_KX:
		rr.RData, _, err = ParseRecordKX(w, p)
	case TYPE_CERT:
		rr.RData, _, err = ParseRecordCERT(w, p, end)
	case TYPE_APL:
		rr.RData, _, err = ParseRecordAPL(w, p, end)
	case TYPE_IPSECKEY:
		rr.RData, _, err = ParseRecordIPSECKEY(w, p, end)
	case TYPE_DHCID:
		rr.RData, _, err = ParseRecordDHCID(w, p, end)
	case TYPE_SMIMEA:
		rr.RData, _, err = ParseRecordSMIMEA(w, p, end)
	case TYPE_HIP:
		rr.RData, _, err = ParseRecordHIP(w, p, end)
	case TYPE_CDS:
		rr.RData, _, err = ParseRecordCDS(w, p, end)
	case TYPE_CDNSKEY:
		rr.RData, _, err = ParseRecordCDNSKEY(w, p, end)
	case TYPE_OPENPGPKEY:
		rr.RData, _, err = ParseRecordOPENPGPKEY(w, p, end)
	case TYPE_ZONEMD:
		rr.RData, _, err = ParseRecordZONEMD(w, p, end)
	case TYPE_NID:
		rr.RData, _, err = ParseRecordNID(w, p)
	case TYPE_L32:
		rr.RData, _, err = ParseRecordL32(w, p)
	case TYPE_L64:
		rr.RData, _, err = ParseRecordL64(w, p)
	case TYPE_LP:
		rr.RData, _, err = ParseRecordLP(w, p)
	case TYPE_EUI48:
		rr.RData, _, err = ParseRecordEUI48(w, p, end)
	case TYPE_EUI64:
		rr.RData, _, err = ParseRecordEUI64(w, p, end)
	case TYPE_SOA:
		rr.RData, _, err = ParseRecordSOA(w, p)
	case TYPE_AAAA:
		rr.RData, _, err = ParseRecordAAAA(w, p)
	case TYPE_DNAME:
		rr.RData, _, err = ParseRecordDNAME(w, p)
	case TYPE_DS:
		rr.RData, _, err = ParseRecordDS(w, p, end)
	case TYPE_OPT:
		var opt RecordOPT
		opt, _, err = ParseRecordOPT(w, p, end)
		if err == nil {
			unpackOPTFields(&rr, &opt)
			rr.RData = opt
		}
	case TYPE_RRSIG:
		rr.RData, _, err = ParseRecordRRSIG(w, p, end)
	case TYPE_DNSKEY:
		rr.RData, _, err = ParseRecordDNSKEY(w, p, end)
	case TYPE_TLSA:
		rr.RData, _, err = ParseRecordTLSA(w, p, end)
	case TYPE_SVCB:
		rr.RData, _, err = ParseRecordSVCB(w, p, end)
	case TYPE_HTTPS:
		rr.RData, _, err = ParseRecordHTTPS(w, p, end)
	case TYPE_TKEY:
		rr.RData, _, err = ParseRecordTKEY(w, p, end)
	case TYPE_TSIG:
		rr.RData, _, err = ParseRecordTSIG(w, p, end)
	case TYPE_NSEC:
		rr.RData, _, err = ParseRecordNSEC(w, p, end)
	case TYPE_NSEC3:
		rr.RData, _, err = ParseRecordNSEC3(w, p, end)
	case TYPE_NSEC3PARAM:
		rr.RData, _, err = ParseRecordNSEC3PARAM(w, p, end)
	default:
		rr.RData, _, err = ParseRecordRaw(w, p, end, rr.Type)
	}

	return
}

type Message struct {
	ID     uint16
	QR     uint8
	OPCODE uint8
	AA     uint8
	TC     uint8
	RD     uint8
	RA     uint8
	Z      uint8
	AD     uint8
	CD     uint8
	RCODE  uint8

	QDCOUNT uint16
	ANCOUNT uint16
	NSCOUNT uint16
	ARCOUNT uint16

	QuestionSection   []QuestionSectionEntry
	AnswerSection     []ResourceRecord
	AuthoritySection  []ResourceRecord
	AdditionalSection []ResourceRecord
}

func (msg Message) String() string {
	var str string
	str += fmt.Sprintf("Header: ID: %d, QR: %d, OPCODE: %d, AA: %d, TC: %d, RD: %d, RA: %d, AD: %d, CD: %d, RCODE: %d\n", msg.ID, msg.QR, msg.OPCODE, msg.AA, msg.TC, msg.RD, msg.RA, msg.AD, msg.CD, msg.RCODE)
	str += fmt.Sprintf("QDCOUNT: %d\n", msg.QDCOUNT)
	str += fmt.Sprintf("ANCOUNT: %d\n", msg.ANCOUNT)
	str += fmt.Sprintf("NSCOUNT: %d\n", msg.NSCOUNT)
	str += fmt.Sprintf("ARCOUNT: %d\n", msg.ARCOUNT)

	for _, q := range msg.QuestionSection {
		str += fmt.Sprintf("%s\n", q.String())
	}
	for _, a := range msg.AnswerSection {
		str += fmt.Sprintf("%s\n", a.String())
	}
	for _, n := range msg.AuthoritySection {
		str += fmt.Sprintf("%s\n", n.String())
	}
	for _, a := range msg.AdditionalSection {
		str += fmt.Sprintf("%s\n", a.String())
	}
	return str
}

// MarshalJSON encodes the message as a JSON object: the header fields and
// all four sections.  The count fields are exported as stored, not derived
// from the section lengths.  A section that is not present (a nil slice) is
// exported as null.
func (msg Message) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"ID":     msg.ID,
		"QR":     msg.QR,
		"OPCODE": msg.OPCODE,
		"AA":     msg.AA,
		"TC":     msg.TC,
		"RD":     msg.RD,
		"RA":     msg.RA,
		"Z":      msg.Z,
		"AD":     msg.AD,
		"CD":     msg.CD,
		"RCODE":  msg.RCODE,

		"QDCOUNT": msg.QDCOUNT,
		"ANCOUNT": msg.ANCOUNT,
		"NSCOUNT": msg.NSCOUNT,
		"ARCOUNT": msg.ARCOUNT,

		"QuestionSection":   msg.QuestionSection,
		"AnswerSection":     msg.AnswerSection,
		"AuthoritySection":  msg.AuthoritySection,
		"AdditionalSection": msg.AdditionalSection,
	})
}

// UnmarshalJSON decodes a message from the JSON object MarshalJSON produces:
// the header fields and all four sections.  The count fields are taken from
// the JSON as given, and a section that is null in the JSON is decoded as a
// nil slice.
func (msg *Message) UnmarshalJSON(data []byte) error {
	var fields struct {
		ID     uint16 `json:"ID"`
		QR     uint8  `json:"QR"`
		OPCODE uint8  `json:"OPCODE"`
		AA     uint8  `json:"AA"`
		TC     uint8  `json:"TC"`
		RD     uint8  `json:"RD"`
		RA     uint8  `json:"RA"`
		Z      uint8  `json:"Z"`
		AD     uint8  `json:"AD"`
		CD     uint8  `json:"CD"`
		RCODE  uint8  `json:"RCODE"`

		QDCOUNT uint16 `json:"QDCOUNT"`
		ANCOUNT uint16 `json:"ANCOUNT"`
		NSCOUNT uint16 `json:"NSCOUNT"`
		ARCOUNT uint16 `json:"ARCOUNT"`

		QuestionSection   []QuestionSectionEntry `json:"QuestionSection"`
		AnswerSection     []ResourceRecord       `json:"AnswerSection"`
		AuthoritySection  []ResourceRecord       `json:"AuthoritySection"`
		AdditionalSection []ResourceRecord       `json:"AdditionalSection"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("cannot parse message: %w", err)
	}
	*msg = Message{
		ID:     fields.ID,
		QR:     fields.QR,
		OPCODE: fields.OPCODE,
		AA:     fields.AA,
		TC:     fields.TC,
		RD:     fields.RD,
		RA:     fields.RA,
		Z:      fields.Z,
		AD:     fields.AD,
		CD:     fields.CD,
		RCODE:  fields.RCODE,

		QDCOUNT: fields.QDCOUNT,
		ANCOUNT: fields.ANCOUNT,
		NSCOUNT: fields.NSCOUNT,
		ARCOUNT: fields.ARCOUNT,

		QuestionSection:   fields.QuestionSection,
		AnswerSection:     fields.AnswerSection,
		AuthoritySection:  fields.AuthoritySection,
		AdditionalSection: fields.AdditionalSection,
	}
	return nil
}

func (msg *Message) SetQuery(qname string, qclass ResourceClass, qtype ResourceType) error {
	var q QuestionSectionEntry
	d, err := NewDomainNameFromString(qname)
	if err != nil {
		return fmt.Errorf("invalid QNAME %s: %v", qname, err)
	}
	q.QName = d
	q.Class = qclass
	q.Type = qtype

	msg.QuestionSection = []QuestionSectionEntry{q}
	msg.QDCOUNT = 1
	return nil
}

// SetEDNS0 arms an EDNS(0) OPT pseudo-record (RFC 6891) in the additional
// section of msg.  The record's TTL advertises the UDP payload size that
// msg can receive, FLAGS carries the EDNS(0) flags (such as EDNS0FlagDO)
// and options are the requested EDNS(0) options (for example an NSID
// option from NewEDNSOptionNSID).  Any OPT record already present in the
// additional section is replaced, so calling SetEDNS0 repeatedly is
// idempotent with respect to the ARCOUNT.
func (msg *Message) SetEDNS0(payloadSize uint32, flags uint16, options ...EDNSOption) {
	opt := ResourceRecord{
		Name:  NewRootDomainName(),
		Class: CLASS_IN,
		Type:  TYPE_OPT,
		TTL:   payloadSize,
		RData: NewRecordOPT(EDNS0Version, flags, options...),
	}

	hadOPT := false
	kept := make([]ResourceRecord, 0, len(msg.AdditionalSection))
	for _, rr := range msg.AdditionalSection {
		if rr.Type == TYPE_OPT {
			hadOPT = true
			continue
		}
		kept = append(kept, rr)
	}
	msg.AdditionalSection = append(kept, opt)
	if !hadOPT {
		msg.ARCOUNT++
	}
}

// ExtendedRCODE returns the full twelve-bit response code of msg (RFC 6891
// Section 6.1.3): the low four bits are the header RCODE and the upper eight
// bits are the extended RCODE byte of the OPT record in the additional
// section.  When msg has no OPT record the upper bits are zero, so the
// result is the header RCODE and ExtendedRCODE agrees with RCODE for every
// response code of 15 or less.
func (msg *Message) ExtendedRCODE() uint16 {
	ext := uint16(msg.RCODE & 0x0f)
	if opt, _, ok := msg.optRecord(); ok {
		ext |= uint16(opt.ExtendedRCODE) << 4
	}
	return ext
}

// SetExtendedRCODE sets the full twelve-bit response code of msg (RFC 6891
// Section 6.1.3), splitting it between the header RCODE (the low four bits)
// and the OPT record's extended RCODE byte (the upper eight bits).  A code
// such as RCodeBadVers (16) is set this way rather than by assigning
// Message.RCODE, which holds only four bits.
//
// A code above 0xFFF does not fit in twelve bits and is an error.  A code of
// 15 or less needs no extended RCODE byte and is written to the header
// alone, whether or not an OPT record is present.  A larger code needs the
// upper bits stored in an OPT record, so when msg has none SetExtendedRCODE
// returns an error rather than inventing one; call SetEDNS0 first to add the
// OPT record, then set the code.
func (msg *Message) SetExtendedRCODE(code uint16) error {
	if code > 0x0fff {
		return fmt.Errorf("extended RCODE %d does not fit in twelve bits", code)
	}
	msg.RCODE = uint8(code & 0x0f)
	upper := uint8(code >> 4)
	opt, i, ok := msg.optRecord()
	if !ok {
		if upper != 0 {
			return fmt.Errorf("message has no OPT record to carry extended RCODE %d; call SetEDNS0 first", code)
		}
		return nil
	}
	opt.ExtendedRCODE = upper
	msg.AdditionalSection[i].RData = opt
	return nil
}

// optRecord returns the OPT record of the additional section, its index, and
// whether one is present.  The returned RecordOPT is a copy; a caller that
// mutates it must store it back into AdditionalSection[i].RData.
func (msg *Message) optRecord() (RecordOPT, int, bool) {
	for i, rr := range msg.AdditionalSection {
		if rr.Type == TYPE_OPT {
			if opt, ok := rr.RData.(RecordOPT); ok {
				return opt, i, true
			}
		}
	}
	return RecordOPT{}, 0, false
}

func (w *WireFormat) WriteWireFormat(msg Message) uint32 {
	var size uint32 = 0
	db := NewNameCompressionDB()
	size += w.AppendUInt16(msg.ID)

	var flags1 uint8 = 0
	flags1 |= (0x01 & msg.QR) << 7
	flags1 |= (0x0f & msg.OPCODE) << 3
	flags1 |= (0x01 & msg.AA) << 2
	flags1 |= (0x01 & msg.TC) << 1
	flags1 |= (0x01 & msg.RD)

	var flags2 uint8 = 0
	flags2 |= (0x01 & msg.RA) << 7
	flags2 |= (0x01 & msg.Z) << 6
	flags2 |= (0x01 & msg.AD) << 5
	flags2 |= (0x01 & msg.CD) << 4
	flags2 |= (0x0f & msg.RCODE)

	size += w.AppendUInt8(flags1)
	size += w.AppendUInt8(flags2)

	size += w.AppendUInt16(msg.QDCOUNT)
	size += w.AppendUInt16(msg.ANCOUNT)
	size += w.AppendUInt16(msg.NSCOUNT)
	size += w.AppendUInt16(msg.ARCOUNT)

	for _, e := range msg.QuestionSection {
		size += AppendQuestionSectionEntry(w, e, db)
	}
	for _, a := range msg.AnswerSection {
		size += AppendResourceRecord(w, a, db)
	}
	for _, a := range msg.AuthoritySection {
		size += AppendResourceRecord(w, a, db)
	}
	for _, a := range msg.AdditionalSection {
		size += AppendResourceRecord(w, a, db)
	}

	return size
}

const DNS_HEADER_SIZE uint32 = 12

func ParseHeader(w WireFormat, msg *Message) (uint32, error) {
	if w.Size() <= DNS_HEADER_SIZE {
		return w.Size(), fmt.Errorf("too few message size %d( <= DNS Header Size %d )", w.Size(), DNS_HEADER_SIZE)
	}

	var p uint32 = 0
	msg.ID, _ = w.GetUInt16(p)
	p += 2
	flags1, _ := w.GetUInt8(p)
	p += 1
	flags2, _ := w.GetUInt8(p)
	p += 1

	msg.QR = 0x01 & (flags1 >> 7)
	msg.OPCODE = 0x0f & (flags1 >> 3)
	msg.AA = 0x01 & (flags1 >> 2)
	msg.TC = 0x01 & (flags1 >> 1)
	msg.RD = 0x01 & (flags1 >> 0)

	msg.RA = 0x01 & (flags2 >> 7)
	msg.Z = 0x01 & (flags2 >> 6)
	msg.AD = 0x01 & (flags2 >> 5)
	msg.CD = 0x01 & (flags2 >> 4)
	msg.RCODE = 0x0f & (flags2 >> 0)

	msg.QDCOUNT, _ = w.GetUInt16(p)
	p += 2
	msg.ANCOUNT, _ = w.GetUInt16(p)
	p += 2
	msg.NSCOUNT, _ = w.GetUInt16(p)
	p += 2
	msg.ARCOUNT, _ = w.GetUInt16(p)
	p += 2

	return p, nil
}

func ParseWireFormat(w WireFormat) (msg Message, err error) {
	p, err := ParseHeader(w, &msg)
	if err != nil {
		return
	}

	for i := uint32(0); i < uint32(msg.QDCOUNT); i++ {
		var q QuestionSectionEntry
		q, p, err = ParseQuestionSectionEntry(w, p)
		if err != nil {
			return
		}
		msg.QuestionSection = append(msg.QuestionSection, q)
	}

	for i := uint32(0); i < uint32(msg.ANCOUNT); i++ {
		var rr ResourceRecord
		rr, p, err = ParseResourceRecord(w, p)
		if err != nil {
			return
		}
		msg.AnswerSection = append(msg.AnswerSection, rr)
	}

	for i := uint32(0); i < uint32(msg.NSCOUNT); i++ {
		var rr ResourceRecord
		rr, p, err = ParseResourceRecord(w, p)
		if err != nil {
			return
		}
		msg.AuthoritySection = append(msg.AuthoritySection, rr)
	}

	for i := uint32(0); i < uint32(msg.ARCOUNT); i++ {
		var rr ResourceRecord
		rr, p, err = ParseResourceRecord(w, p)
		if err != nil {
			return
		}
		msg.AdditionalSection = append(msg.AdditionalSection, rr)
	}

	return
}

// DefaultQueryTimeout is the connect, write and read timeout that SendQuery
// applies to a query.  Without a timeout a UDP query to a server that never
// answers blocks forever.
const DefaultQueryTimeout = 5 * time.Second

// SendQuery sends query to target:port over transport (DNSoverUDP or
// DNSoverTCP) and parses the reply it receives.  It is SendQueryWithTimeout
// with the DefaultQueryTimeout timeout.
func SendQuery(query Message, target string, port uint16, transport string) (Message, error) {
	return SendQueryWithTimeout(query, target, port, transport, DefaultQueryTimeout)
}

// SendQueryWithTimeout sends query to target:port over transport (DNSoverUDP
// or DNSoverTCP) and parses the reply it receives.  timeout limits the
// connect, write and read steps; a timeout of zero or less means no timeout.
//
// Over TCP both messages are framed with the two-octet big-endian length
// prefix of RFC 1035 section 4.2.  The reply is read with io.ReadFull, so a
// reply that arrives split over several segments is read completely.
func SendQueryWithTimeout(query Message, target string, port uint16, transport string, timeout time.Duration) (reply Message, err error) {
	ex, err := Exchange(query, target, port, transport, timeout)
	reply = ex.Reply
	return
}

// QueryExchange is what one exchange of a query and a response put on the wire:
// the messages, the exact octets that were written and read, and the times at
// which they were sent and received.
//
// QueryWire and ReplyWire are the DNS messages themselves, without the
// two-octet length prefix that RFC 1035 section 4.2 adds over TCP.  SentAt is
// the zero time when nothing was written, and Reply and ReplyWire are the empty
// message and nil when no response was read.  The query side is reported even
// when Exchange reports an error, so that a failed exchange can still be shown.
type QueryExchange struct {
	Transport  string
	Query      Message
	QueryWire  WireFormat
	SentAt     time.Time
	Reply      Message
	ReplyWire  WireFormat
	ReceivedAt time.Time
}

// Exchange sends query to target:port over transport (DNSoverUDP or
// DNSoverTCP), reads the reply, and reports the whole exchange as a
// QueryExchange.  It exists on its own for the programs that need the wire
// format of the messages or the times they were sent and received, such as an
// output format that prints the messages as they went on the wire.
//
// timeout limits the connect, write and read steps; a timeout of zero or less
// means no timeout.  ExchangeWithConnectTimeout is this call with the two
// steps' deadlines given separately.
func Exchange(query Message, target string, port uint16, transport string, timeout time.Duration) (ex QueryExchange, err error) {
	return ExchangeWithConnectTimeout(query, target, port, transport, timeout, timeout)
}

// ExchangeWithConnectTimeout is Exchange with a deadline of its own for
// establishing the connection: connectTimeout limits net.DialTimeout, and
// queryTimeout limits writing the query and reading the reply once the
// connection exists.  queryTimeout is not reduced by the time the connection
// took to establish.  A timeout of zero or less means the step it limits has
// no timeout.
//
// Over UDP there is no connection to establish, so connectTimeout has no
// visible effect there; the exchange over UDP is what Exchange gives.
func ExchangeWithConnectTimeout(query Message, target string, port uint16, transport string, connectTimeout, queryTimeout time.Duration) (ex QueryExchange, err error) {
	ex.Transport = transport
	if transport != DNSoverUDP && transport != DNSoverTCP {
		err = fmt.Errorf("unknown transport %s", transport)
		return
	}

	ex.Query = query
	ex.QueryWire.WriteWireFormat(query)

	endpoint := net.JoinHostPort(target, strconv.Itoa(int(port)))
	conn, e := net.DialTimeout(transport, endpoint, connectTimeout)
	if e != nil {
		err = fmt.Errorf("cannot send message to %s:%d(%s)", target, port, e)
		return
	}
	defer conn.Close()

	if queryTimeout > 0 {
		if e = conn.SetDeadline(time.Now().Add(queryTimeout)); e != nil {
			err = fmt.Errorf("cannot set timeout for %s:%d(%s)", target, port, e)
			return
		}
	}

	q := ex.QueryWire
	ex.SentAt = time.Now()
	if transport == DNSoverUDP {
		if _, e = conn.Write([]byte(q)); e != nil {
			err = fmt.Errorf("cannot send message to %s:%d(%s)", target, port, e)
			return
		}
		buf := make([]byte, UDP_BUFFER_SIZE)
		n, e := conn.Read(buf)
		if e != nil {
			err = fmt.Errorf("cannot receive message from %s:%d(%s)", target, port, e)
			return
		}
		ex.ReplyWire = WireFormat(buf[:n])
	} else {
		sendSize := binary.BigEndian.AppendUint16(nil, uint16(q.Size()))
		if _, e = conn.Write(sendSize); e != nil {
			err = fmt.Errorf("cannot send payload size to %s:%d(%s)", target, port, e)
			return
		}
		if _, e = conn.Write([]byte(q)); e != nil {
			err = fmt.Errorf("cannot send message to %s:%d(%s)", target, port, e)
			return
		}

		recvSizeBuf := make([]byte, 2)
		if _, e = io.ReadFull(conn, recvSizeBuf); e != nil {
			err = fmt.Errorf("cannot receive payload size from %s:%d(%s)", target, port, e)
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(recvSizeBuf))
		if _, e = io.ReadFull(conn, buf); e != nil {
			err = fmt.Errorf("cannot receive message from %s:%d(%s)", target, port, e)
			return
		}
		ex.ReplyWire = WireFormat(buf)
	}

	ex.ReceivedAt = time.Now()
	ex.Reply, err = ParseWireFormat(ex.ReplyWire)
	return
}
