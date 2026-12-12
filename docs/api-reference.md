# API リファレンス

`github.com/sischkg/dnsmsg` の公開 API を領域別にまとめます。シグネチャは実装に準拠します。
型ごとの詳細な解説は個別ドキュメント（[zone.md](zone.md) / [rrset.md](rrset.md) /
[dnssec.md](dnssec.md) / [edns.md](edns.md) / [tsig.md](tsig.md) / `record-*.md`）を参照してください。

- [命名規則](#命名規則)
- [主要な定数](#主要な定数)
- [コア型](#コア型)
- [ドメイン名](#ドメイン名)
- [wire format](#wire-format)
- [レコードタイプ](#レコードタイプ)
- [EDNS(0) / OPT](#edns0--opt)
- [クエリ送信](#クエリ送信)
- [RRSet と DNSSEC 署名・検証](#rrset-と-dnssec-署名検証)
- [DNSSEC 鍵](#dnssec-鍵)
- [NSEC / NSEC3 不在証明](#nsec--nsec3-不在証明)
- [ゾーンとゾーンファイル](#ゾーンとゾーンファイル)
- [TSIG](#tsig)
- [メッセージ変異](#メッセージ変異)

## 命名規則

| 接頭辞 | 意味 |
|--------|------|
| `Parse*` | `WireFormat` から読む。`(値, 終端オフセット, error)` を返す |
| `Append*` | `*WireFormat` へ書く。書き込んだバイト数（`uint32`）を返す |
| `New*` | 構造値から構築 |
| `New*FromString` | プレゼンテーション形式文字列から構築 |
| `Read*` | ローカルファイル／`io.Reader` から読む |

## 主要な定数

| 定数 | 内容 |
|------|------|
| `QRQuery` / `QRResponse` | QR ビット（0 / 1） |
| `OpcodeQuery`(0) / `OpcodeNotify`(4) / `OpcodeUpdate`(5) | OPCODE |
| `RCodeNoError` … `RCodeRefused` | 基本 RCODE（0–5） |
| `RCodeYXDomain` … `RCodeNotZone` | 拡張 RCODE（RFC 2136, 6–10） |
| `RCodeBadVers`(16) | EDNS 拡張域 RCODE（`uint16`） |
| `CLASS_IN` / `CLASS_CHAOS` / `CLASS_HESIOD` / `CLASS_ANY` | クラス |
| `TYPE_A` … `TYPE_TSIG` | レコードタイプ（[レコードタイプ](#レコードタイプ)） |
| `DNSoverUDP` / `DNSoverTCP` | トランスポート |
| `DefaultQueryTimeout` | 5 秒 |
| `DNS_HEADER_SIZE`(12) / `DOMAINNAME_MAX_LENGTH`(255) | サイズ上限 |
| `UDP_BUFFER_SIZE` / `TCP_BUFFER_SIZE` | 受信バッファ |
| `EDNS0DefaultPayloadSize`(1232) / `EDNS0Version`(0) / `EDNS0FlagDO`(0x8000) | EDNS(0) |
| `HashAlgorithmSHA1`(1) / `FlagOptOut`(0x01) | NSEC3 |
| `DigestTypeSHA1` ほか | DS ダイジェストタイプ |
| `EDECodeOther` … | 拡張 DNS エラーコード（[edns.md](edns.md)） |
| `TLSACertUsage*` / `TLSASelector*` / `TLSAMatching*` | TLSA フィールド |
| `TKEYMode*` / `TKEYError*` / `TSIGError*` | TKEY / TSIG コード |
| `TSIGDefaultFudge`(300) | TSIG fudge 既定値 |

列挙型: `ResourceType`(`uint16`), `ResourceClass`(`uint16`), `DNSSECAlgorithm`(`uint8`,
`DNSSECAlgorithmRSAMD5` …), `SvcParamKey`(`uint16`, `KeyMandatory` …),
`TSIGAlgorithm`(`string`, `TSIGAlgHMACMD5` …)。

文字列→値の変換: `NewType`, `NewClass`, `NewSvcParamKey`, `NewTSIGAlgorithm`,
`NewTKEYMode`, `NewTKEYError`, `NewTSIGError`。逆変換の文字列化: `TKEYModeString`,
`TKEYErrorString`, `TSIGErrorString`。

## コア型

### Message

ヘッダフラグと 4 セクション（`QuestionSection` / `AnswerSection` / `AuthoritySection` /
`AdditionalSection`）および各カウント（`QDCOUNT` …）を持つ構造体。

```go
func ParseWireFormat(w WireFormat) (Message, error)

func (msg *Message) SetQuery(qname string, qclass ResourceClass, qtype ResourceType) error
func (msg *Message) SetEDNS0(payloadSize uint32, flags uint16, options ...EDNSOption)
func (msg *Message) SetExtendedRCODE(code uint16) error
func (msg *Message) ExtendedRCODE() uint16
func (msg Message)  SignTSIG(key TSIGKey, opts *TSIGOptions) (ResourceRecord, error)
func (msg Message)  VerifyTSIG(key TSIGKey, opts *TSIGVerifyOptions) error
func (msg *Message) Records() []*ResourceRecord
func (msg *Message) FlippableRecords() []*ResourceRecord
func (msg Message)  String() string
func (msg Message)  MarshalJSON() ([]byte, error)
func (msg *Message) UnmarshalJSON(data []byte) error
```

### QuestionSectionEntry

```go
type QuestionSectionEntry struct {
	QName DomainName
	Class ResourceClass
	Type  ResourceType
}
func ParseQuestionSectionEntry(w WireFormat, begin uint32) (QuestionSectionEntry, uint32, error)
func AppendQuestionSectionEntry(w *WireFormat, q QuestionSectionEntry, db *NameCompressionDB) uint32
```

### ResourceRecord

```go
type ResourceRecord struct {
	Name  DomainName
	Class ResourceClass
	Type  ResourceType
	TTL   uint32
	RData RDATA
}
func ParseResourceRecord(w WireFormat, begin uint32) (ResourceRecord, uint32, error)
func AppendResourceRecord(w *WireFormat, rr ResourceRecord, db *NameCompressionDB) uint32
func (rr ResourceRecord) String() string   // owner ttl class type rdata（RFC 1035 §5.1 順）
```

### RDATA インターフェース

すべての `Record*` が実装します。

```go
type RDATA interface {
	Type() ResourceType
	String() string
	CanonicalWireFormat() []byte
	AppendWireFormat(w *WireFormat, db *NameCompressionDB) uint32
	AppendCanonicalWireFormat(w *WireFormat) uint32
}
```

### ParseHeader

```go
func ParseHeader(w WireFormat, msg *Message) (uint32, error)
```

## ドメイン名

```go
type DomainName struct { /* labels */ }
type Label struct { /* data */ }

func NewDomainNameFromString(name string) (DomainName, error)
func NewDomainNameFromLabel(ls []Label) (DomainName, error)
func NewDomainNameFromWireFormat(w *WireFormat, index uint32) (DomainName, error)
func NewDomainNameFromCompressedWireFormat(w *WireFormat, index uint32) (DomainName, uint32, error)
func NewRootDomainName() DomainName
func NewLabel(s []byte) (Label, error)
func NewLabelFromString(s string) (Label, error)
func NewRootLabel() Label

func (d DomainName)  String() string
func (d DomainName)  CanonicalWireFormat() []byte
func (d *DomainName) CanonicalDomainName() DomainName
func (lhs DomainName) Equal(rhs DomainName) bool
func (lhs DomainName) CompareCanonicalOrder(rhs DomainName) int
func (d DomainName)  ParentDomainNames() []DomainName
func (d DomainName)  IsSubdomainOf(ancestor DomainName) bool
func (d DomainName)  WildcardName() (DomainName, error)
func (d DomainName)  IsRoot() bool
func (d DomainName)  Size() uint32
func (d *DomainName) AppendLabel(l Label)
func (d DomainName)  DBKey() [DOMAINNAME_MAX_LENGTH]byte
```

## wire format

```go
type WireFormat []byte

func (w *WireFormat) WriteWireFormat(msg Message) uint32
func (w *WireFormat) AppendDomainName(name DomainName, db *NameCompressionDB) uint32
func (w *WireFormat) AppendCanonicalDomainName(name DomainName) uint32
func (w *WireFormat) AppendBytes(v []byte) uint32
func (w *WireFormat) AppendUInt8/16/32/48(v …) uint32
func (w WireFormat)  GetUInt8/16/32/48(i uint32) (…, error)
func (w WireFormat)  GetBytes(i, size uint32) ([]byte, error)
func (w *WireFormat) PutUint8/16/32(index uint32, v …) (uint32, error)
func (w WireFormat)  Size() uint32
func (w WireFormat)  String() string

type NameCompressionDB struct{ … }
func NewNameCompressionDB() *NameCompressionDB
```

## レコードタイプ

各タイプに `Record*`（RDATA 実装）、`ParseRecord*`、`NewRecord*` / `NewRecord*FromString`
があります。`ParseResourceRecord` が `Type` で振り分け、未対応は `RecordRaw`。

| 定数 | 構造体 | コンストラクタ（抜粋） |
|------|--------|------------------------|
| `TYPE_A`(1) | `RecordA` | `NewRecordA([4]byte)`, `NewRecordAFromString` |
| `TYPE_NS`(2) | `RecordNS` | `NewRecordNS`, `NewRecordNSFromString` |
| `TYPE_CNAME`(5) | `RecordCNAME` | `NewRecordCNAME`, `…FromString` |
| `TYPE_SOA`(6) | `RecordSOA` | `NewRecordSOA(mname,rname,serial,refresh,retry,expire,minimum)` |
| `TYPE_NULL`(10) | `RecordNULL` | `NewRecordNULL(data)`, `NewRecordNULLFromString`（RFC 3597 `\# len hex` のみ） |
| `TYPE_HINFO`(13) | `RecordHINFO` | `NewRecordHINFO(cpu, os)`, `…FromString`（RFC 1035） |
| `TYPE_PTR`(12) | `RecordPTR` | `NewRecordPTR`, `…FromString` |
| `TYPE_MX`(15) | `RecordMX` | `NewRecordMX(pref, exchange)` |
| `TYPE_TXT`(16) | `RecordTXT` | `NewRecordTXT(strs ...[]byte)`, `…FromString` |
| `TYPE_AAAA`(28) | `RecordAAAA` | `NewRecordAAAA([16]byte)` |
| `TYPE_LOC`(29) | `RecordLOC` | `NewRecordLOC(size, hp, vp, lat, lon, alt)`, `…FromString`（RFC 1876） |
| `TYPE_SRV`(33) | `RecordSRV` | `NewRecordSRV(priority, weight, port, target)`, `…FromString`（RFC 2782） |
| `TYPE_NAPTR`(35) | `RecordNAPTR` | `NewRecordNAPTR(order, pref, flags, services, regexp, replacement)`, `…FromString`（RFC 3403） |
| `TYPE_DNAME`(39) | `RecordDNAME` | `NewRecordDNAME`, `…FromString` |
| `TYPE_OPT`(41) | `RecordOPT` | `NewRecordOPT(version, flags, options...)`（[EDNS](#edns0--opt)） |
| `TYPE_DS`(43) | `RecordDS` | `NewRecordDS(keyTag, alg, digestType, digest)` |
| `TYPE_SSHFP`(44) | `RecordSSHFP` | `NewRecordSSHFP(alg, fpType, fingerprint)`, `…FromString`（RFC 4255） |
| `TYPE_NSEC`(47) | `RecordNSEC` | `NewRecordNSEC(next, types)` |
| `TYPE_RRSIG`(46) | `RecordRRSIG` | `NewRecordRRSIG(…)` |
| `TYPE_DNSKEY`(48) | `RecordDNSKEY` | `NewRecordDNSKEY(flags, proto, alg, pubkey)` |
| `TYPE_NSEC3`(50) | `RecordNSEC3` | `NewRecordNSEC3(…)` |
| `TYPE_NSEC3PARAM`(51) | `RecordNSEC3PARAM` | `NewRecordNSEC3PARAM(alg, flags, iter, salt)` |
| `TYPE_TLSA`(52) | `RecordTLSA` | `NewRecordTLSA`, `NewRecordTLSAFromHex`, `…FromString` |
| `TYPE_CSYNC`(62) | `RecordCSYNC` | `NewRecordCSYNC(serial, flags, types)`, `…FromString`（RFC 7477） |
| `TYPE_SVCB`(64) | `RecordSVCB` | `NewRecordSVCB`, `NewRecordSVCBFromParams`, `…FromString` |
| `TYPE_HTTPS`(65) | `RecordHTTPS` | `NewRecordHTTPS`, `NewRecordHTTPSFromParams`, `…FromString` |
| `TYPE_TKEY`(249) | `RecordTKEY` | `NewRecordTKEY(…)` |
| `TYPE_TSIG`(250) | `RecordTSIG` | `NewRecordTSIG(…)` |
| `TYPE_URI`(256) | `RecordURI` | `NewRecordURI(priority, weight, target)`, `…FromString`（RFC 7553） |
| `TYPE_CAA`(257) | `RecordCAA` | `NewRecordCAA(flags, tag, value)`, `…FromString`（RFC 8659） |
| `TYPE_RP`(17) | `RecordRP` | `NewRecordRP(mbox, txt)`, `…FromString`（RFC 1183） |
| `TYPE_AFSDB`(18) | `RecordAFSDB` | `NewRecordAFSDB(subtype, hostname)`, `…FromString`（RFC 1183） |
| `TYPE_KX`(36) | `RecordKX` | `NewRecordKX(preference, exchanger)`, `…FromString`（RFC 2230） |
| `TYPE_CERT`(37) | `RecordCERT` | `NewRecordCERT(type, keyTag, alg, cert)`, `…FromString`（RFC 4398） |
| `TYPE_APL`(42) | `RecordAPL` | `NewRecordAPL(items...)`, `…FromString`（RFC 3123、`APLItem`） |
| `TYPE_IPSECKEY`(45) | `RecordIPSECKEY` | `NewRecordIPSECKEYFromString`（RFC 4025、gateway 型分岐） |
| `TYPE_DHCID`(49) | `RecordDHCID` | `NewRecordDHCID(data)`, `…FromString`（RFC 4701、base64） |
| `TYPE_SMIMEA`(53) | `RecordSMIMEA` | `NewRecordSMIMEA(usage, selector, matchingType, data)`, `…FromString`（RFC 8162、TLSA 同形式） |
| `TYPE_HIP`(55) | `RecordHIP` | `NewRecordHIP(alg, hit, publicKey, rendezvous)`, `…FromString`（RFC 8005） |
| `TYPE_CDS`(59) | `RecordCDS` | `NewRecordCDS(keyTag, alg, digestType, digest)`, `…FromString`（RFC 7344、DS 同形式） |
| `TYPE_CDNSKEY`(60) | `RecordCDNSKEY` | `NewRecordCDNSKEY(flags, proto, alg, pubkey)`, `…FromString`（RFC 7344、DNSKEY 同形式） |
| `TYPE_OPENPGPKEY`(61) | `RecordOPENPGPKEY` | `NewRecordOPENPGPKEY(publicKey)`, `…FromString`（RFC 7929、base64） |
| `TYPE_ZONEMD`(63) | `RecordZONEMD` | `NewRecordZONEMD(serial, scheme, hashAlgo, digest)`, `…FromString`（RFC 8976） |
| `TYPE_NID`(104) | `RecordNID` | `NewRecordNID(pref, nodeID)`, `…FromString`（RFC 6742） |
| `TYPE_L32`(105) | `RecordL32` | `NewRecordL32(pref, locator)`, `…FromString`（RFC 6742） |
| `TYPE_L64`(106) | `RecordL64` | `NewRecordL64(pref, locator)`, `…FromString`（RFC 6742） |
| `TYPE_LP`(107) | `RecordLP` | `NewRecordLP(pref, fqdn)`, `…FromString`（RFC 6742） |
| `TYPE_EUI48`(108) | `RecordEUI48` | `NewRecordEUI48([6]byte)`, `…FromString`（RFC 7043） |
| `TYPE_EUI64`(109) | `RecordEUI64` | `NewRecordEUI64([8]byte)`, `…FromString`（RFC 7043） |
| （未対応） | `RecordRaw` | `NewRecordRaw(rtype, data)` |

SVCB パラメータ: `type SvcParam`, `NewSvcParam(key, value)`, `type SvcParamKey`,
`NewSvcParamKey(name)`（[record-svcb.md](record-svcb.md)）。

## EDNS(0) / OPT

```go
type RecordOPT struct { /* Version, Flags, ExtendedRCODE, Options, … */ }
func NewRecordOPT(version uint8, flags uint16, options ...EDNSOption) RecordOPT

type EDNSOption interface { OptionCode() uint16; Len() uint16; String() string; WireFormat() []byte }
type EDNSOptionDNSSEC struct{}
type EDNSOptionNSID struct{ … };  func NewEDNSOptionNSID(nsid string) (EDNSOptionNSID, error)
type EDNSOptionEDE struct{ … };   func NewEDNSOptionEDE(errorCode uint16, extraText string) EDNSOptionEDE
type EDNSOptionRaw struct{ … }

func RegisterEDNSOptionParser(code uint16, p func(data []byte) EDNSOption)
```

メッセージへの付与は `Message.SetEDNS0`。詳細は [edns.md](edns.md)。

## クエリ送信

```go
func SendQuery(query Message, target string, port uint16, transport string) (Message, error)
func SendQueryWithTimeout(query Message, target string, port uint16, transport string, timeout time.Duration) (Message, error)
func Exchange(query Message, target string, port uint16, transport string, timeout time.Duration) (QueryExchange, error)
func ExchangeWithConnectTimeout(query Message, target string, port uint16, transport string, connectTimeout, queryTimeout time.Duration) (QueryExchange, error)

type QueryExchange struct {
	Query      Message
	QueryWire  WireFormat
	SentAt     time.Time
	Reply      Message
	ReplyWire  WireFormat
	ReceivedAt time.Time
}
```

## RRSet と DNSSEC 署名・検証

```go
type RRSet struct {
	Name  DomainName
	Class ResourceClass
	Type  ResourceType
	TTL   uint32
	RData []RDATA
}
func NewRRSet(name DomainName, class ResourceClass, typ ResourceType, ttl uint32, rdata ...RDATA) RRSet
func (rs *RRSet) Add(rdata RDATA)
func (rs RRSet)  CanonicalWireFormat() []byte
func (rs RRSet)  AppendCanonicalWireFormat(w *WireFormat) uint32
func (lhs RRSet) Equal(rhs RRSet) bool
func (rs RRSet)  Len() int
func (rs RRSet)  String() string

func SignRRSet(rs *RRSet, signer crypto.Signer, algorithm uint8, keyTag uint16, signerName DomainName, inception, expiration uint32) (*RecordRRSIG, error)
func VerifyRRSet(rs *RRSet, rrsig *RecordRRSIG, pubkey crypto.PublicKey, now time.Time) error
func VerifyRRSetWithDNSKEY(rs *RRSet, rrsig *RecordRRSIG, dnskey *RecordDNSKEY, now time.Time) error
func SupportedDNSSECAlgorithms() []uint8
```

詳細は [rrset.md](rrset.md)。

## DNSSEC 鍵

```go
type DNSSECKey struct { Name DomainName; Flags uint16; Protocol, Algorithm uint8; PublicKey []byte; PrivateKey []byte; PrivateParams map[string][]byte }

func ReadDNSSECKeyPair(baseName string) (*DNSSECKey, error)
func ReadDNSSECKeyFiles(keyFile, privateFile string) (*DNSSECKey, error)
func ReadKeyFile(filename string) (*DNSSECKey, error)
func ReadPrivateKeyFile(filename string) (*DNSSECKey, error)
func MergeDNSSECKey(public, private *DNSSECKey) (*DNSSECKey, error)
func ParseDNSSECKey(data []byte) (*DNSSECKey, error)         // 他に …WithSource / Line / Private* / ReadDNSSECKey(r io.Reader)
func (k *DNSSECKey) ToDNSKEY() RecordDNSKEY
func (k *DNSSECKey) KeyTag() (uint16, error)

func NewDNSSECSigner(key *DNSSECKey) (crypto.Signer, error)
func NewDNSSECPublicKey(algorithm uint8, material []byte) (crypto.PublicKey, error)
func DNSSECKeyTag(rdata []byte) uint16
func (r RecordDNSKEY) KeyTag() uint16

type DNSSECKeyFileName struct { Name DomainName; Algorithm uint8; KeyTag uint16 }
func NewDNSSECKeyFileNameFromString(path string) (DNSSECKeyFileName, error)
func NewDNSSECKeyBaseName(name DomainName, algorithm uint8, keyTag uint16) string
func InferDNSSECKeyNameFromFileName(path string) (DomainName, error)
```

詳細は [dnssec.md](dnssec.md)。

## NSEC / NSEC3 不在証明

```go
func NSEC3Hash(name DomainName, hashAlgorithm uint8, iterations uint16, salt []byte) ([]byte, error)
func NSEC3OwnerName(hash []byte, origin DomainName) (DomainName, error)
func NSEC3HashFromOwnerName(owner DomainName) ([]byte, error)

func (r RecordNSEC)  Covers(owner, name DomainName) bool
func (r RecordNSEC)  HasType(t ResourceType) bool
func (r RecordNSEC3) Covers(owner, name DomainName) (bool, error)
func (r RecordNSEC3) Matches(owner, name DomainName) (bool, error)
func (r RecordNSEC3) CoversHash(ownerHash, qnameHash []byte) bool
func (r RecordNSEC3) MatchesHash(ownerHash, qnameHash []byte) bool
func (r RecordNSEC3) HasType(t ResourceType) bool
```

ゾーンチェーン探索は [Zone.NSEC3Cover / NSEC3Match](#ゾーンとゾーンファイル)。
詳細は [record-nsec.md](record-nsec.md) / [record-nsec3.md](record-nsec3.md)。

## ゾーンとゾーンファイル

```go
type Zone struct {
	Origin     DomainName
	DefaultTTL uint32
	RRsets     []RRSet
}
func NewZone(origin DomainName, defaultTTL uint32) Zone
func ResourceRecordsToZone(origin DomainName, defaultTTL uint32, records []ResourceRecord) Zone
func ParseZone(r io.Reader, origin DomainName, defaultTTL uint32) (Zone, error)
func ReadZoneFile(path string, origin DomainName, defaultTTL uint32) (Zone, error)

func (z *Zone) AddRRSet(rs RRSet)
func (z Zone)  FindRRSet(name DomainName, typ ResourceType) (RRSet, bool)
func (z *Zone) RemoveRRSet(name DomainName, typ ResourceType)
func (lhs Zone) Equal(rhs Zone) bool
func (z Zone)  Len() int
func (z Zone)  String() string
func (z Zone)  CanonicalWireFormat() []byte
func (z Zone)  AppendCanonicalWireFormat(w *WireFormat) uint32
func (z Zone)  Sign(signer crypto.Signer, algorithm uint8, keyTag uint16, signerName DomainName, inception, expiration uint32) ([]ResourceRecord, error)
func (z Zone)  SignNSEC3(signer crypto.Signer, algorithm uint8, keyTag uint16, signerName DomainName, inception, expiration uint32, hashAlgorithm, flags uint8, iterations uint16, salt []byte) ([]ResourceRecord, error)
func (z Zone)  NSEC3Cover(qnameHash []byte, iterations uint16, salt []byte) (owner DomainName, nextHash []byte, ok bool)
func (z Zone)  NSEC3Match(qnameHash []byte, iterations uint16, salt []byte) (owner DomainName, ok bool)
```

詳細は [zone.md](zone.md)。

## TSIG

```go
type TSIGAlgorithm string       // TSIGAlgHMACMD5 / …SHA1 / …SHA224 / …SHA256 / …SHA384 / …SHA512
func NewTSIGAlgorithm(s string) (TSIGAlgorithm, error)
func SupportedTSIGAlgorithms() []TSIGAlgorithm

type TSIGKey struct{ … }
func NewTSIGKey(name DomainName, algorithm TSIGAlgorithm, secret []byte) (TSIGKey, error)
func NewTSIGKeyFromString(name, algorithm, secret string) (TSIGKey, error)

type TSIGOptions struct{ … }
type TSIGVerifyOptions struct{ … }
type TSIGVerifyError struct{ … }

func (msg Message) SignTSIG(key TSIGKey, opts *TSIGOptions) (ResourceRecord, error)
func (msg Message) VerifyTSIG(key TSIGKey, opts *TSIGVerifyOptions) error
func VerifyTSIG(w WireFormat, key TSIGKey, opts *TSIGVerifyOptions) error
func NewUnsignedTSIGResponse(keyName DomainName, algorithm TSIGAlgorithm, originalID uint16, …) (ResourceRecord, error)
```

詳細は [tsig.md](tsig.md)。

## メッセージ変異

```go
var MessageMutations []Mutation
var RecordMutations []RecordMutation
type Mutation struct{ … }
type RecordMutation struct{ … }
```

名前付き・パラメータ化された in-place 変更のカタログ（ファジング補助）。乱数を持たず、
どの変異・対象・値を使うかは呼び出し側が決めます。詳細は AGENTS.md の
"Message and Record Mutation" を参照。
