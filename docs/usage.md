# 詳細な使い方

タスク別に `dnsmsg` の使い方をまとめます。各トピックには、より詳しい個別ドキュメントへの
リンクがあります。最初の一歩は [getting-started.md](getting-started.md)、公開 API の網羅的な
一覧は [api-reference.md](api-reference.md) を参照してください。

- [メッセージの構築とフラグ](#メッセージの構築とフラグ)
- [wire format とパース・名前圧縮・正規形](#wire-format-とパース名前圧縮正規形)
- [レコードと RDATA](#レコードと-rdata)
- [EDNS(0) / OPT と拡張 RCODE](#edns0--opt-と拡張-rcode)
- [クエリの送信](#クエリの送信)
- [TSIG によるメッセージ認証](#tsig-によるメッセージ認証)
- [ゾーンとゾーンファイル](#ゾーンとゾーンファイル)
- [RRSet と DNSSEC 署名・検証](#rrset-と-dnssec-署名検証)
- [DNSSEC 鍵ファイル](#dnssec-鍵ファイル)
- [NSEC / NSEC3 と不在証明](#nsec--nsec3-と不在証明)
- [JSON 変換](#json-変換)
- [メッセージの変異（ファジング補助）](#メッセージの変異ファジング補助)

---

## メッセージの構築とフラグ

`Message` はヘッダのフラグと 4 つのセクションを持つ構造体です。

```go
var m dnsmsg.Message
m.ID = 0x1234
m.QR = dnsmsg.QRResponse   // 0=QRQuery, 1=QRResponse
m.OPCODE = dnsmsg.OpcodeQuery
m.AA, m.RD, m.RA = 1, 1, 1
m.RCODE = dnsmsg.RCodeNoError
```

- OPCODE 定数: `OpcodeQuery`(0), `OpcodeNotify`(4), `OpcodeUpdate`(5)。
- RCODE 定数: `RCodeNoError` … `RCodeRefused`、拡張部の `RCodeYXDomain` … `RCodeNotZone`、
  `RCodeBadVers`(16, EDNS 拡張域)。
- Question の設定は `SetQuery` が簡便です（`QDCOUNT` も更新）:

```go
m.SetQuery("example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA)
```

- 複数エントリを自分で設定する場合は `QuestionSection` / `AnswerSection` などへ直接追加し、
  対応する `QDCOUNT` / `ANCOUNT` / `NSCOUNT` / `ARCOUNT` を合わせます。

## wire format とパース・名前圧縮・正規形

`WireFormat` は `[]byte` の別名で、読み書きのヘルパーを持ちます。

```go
w := new(dnsmsg.WireFormat)
w.WriteWireFormat(m)          // Message -> wire（名前圧縮あり）
got, err := dnsmsg.ParseWireFormat(*w)
```

- **名前圧縮**: `WriteWireFormat` は内部で `NameCompressionDB` を使い RFC 1035 の圧縮ポインタを
  張ります。低レベルに名前を書くときは `AppendDomainName(name, db)` に `db` を渡すと圧縮され、
  `nil` を渡すと圧縮されません。
- **正規形（canonical）**: RFC 4034 Section 6.2 の形式（圧縮なし・小文字）は
  `AppendCanonicalDomainName` / `(DomainName).CanonicalWireFormat()` で得られます。DNSSEC の
  署名対象やダイジェスト計算に使います。
- ドメイン名は `NewDomainNameFromString("www.example.com.")` で構築、`String()` で表示形式へ。
  `\DDD` / `\.` などのエスケープに対応します。

## レコードと RDATA

各タイプに `Record*` 構造体、`ParseRecord*`、`NewRecord*` / `NewRecord*FromString` があります。
対応タイプ一覧は [index.md](index.md#サポートするレコードタイプ)。

```go
// 構造値から
a := dnsmsg.NewRecordA([4]byte{192, 0, 2, 1})
ns := dnsmsg.NewRecordNS(mustName("ns1.example.com."))

// プレゼンテーション形式から
soa, _ := dnsmsg.NewRecordSOAFromString("ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600")
txt, _ := dnsmsg.NewRecordTXTFromString(`"hello" "world"`)
```

- RDATA は `RDATA` インターフェース（`Type()`, `String()`, `CanonicalWireFormat()`,
  `AppendWireFormat()`, `AppendCanonicalWireFormat()`）を実装します。
- `ParseResourceRecord` が `Type` に応じて適切な `Record*` を返します。未対応タイプは
  `RecordRaw`。
- 個別ドキュメント: [record-svcb.md](record-svcb.md) / [record-https.md](record-https.md) /
  [record-tlsa.md](record-tlsa.md) / [record-tkey.md](record-tkey.md) /
  [record-nsec.md](record-nsec.md) / [record-nsec3.md](record-nsec3.md) ほか。

## EDNS(0) / OPT と拡張 RCODE

OPT 擬似レコードは `Message.SetEDNS0` で付与します。

```go
m.SetEDNS0(dnsmsg.EDNS0DefaultPayloadSize, dnsmsg.EDNS0FlagDO) // DO ビットを立てる
m.SetEDNS0(1232, 0, dnsmsg.NewEDNSOptionEDE(dnsmsg.EDECodeStaleAnswer, "stale"))
```

- `EDNS0FlagDO`（`0x8000`）が DNSSEC OK ビット。
- EDNS オプション: `EDNSOptionDNSSEC` / `EDNSOptionNSID` / `EDNSOptionEDE` / `EDNSOptionRaw`。
  独自コードは `RegisterEDNSOptionParser` で登録できます。
- 12 ビットの拡張 RCODE は `Message.SetExtendedRCODE` / `ExtendedRCODE()` で扱います
  （上位 8 ビットは OPT 側に格納）。
- 詳細: [edns.md](edns.md)。

## クエリの送信

| 関数 | 用途 |
|------|------|
| `SendQuery(q, target, port, transport)` | 各ステップ既定 5 秒（`DefaultQueryTimeout`）で送受信し、応答 `Message` を返す |
| `SendQueryWithTimeout(q, target, port, transport, timeout)` | 接続・送信・受信に `timeout` を適用 |
| `Exchange(q, target, port, transport, timeout)` | 上記に加え、送受信したバイト列と時刻を `QueryExchange` で返す |
| `ExchangeWithConnectTimeout(q, …, connectTimeout, queryTimeout)` | 接続と送受信で別の締切を使う |

```go
resp, err := dnsmsg.SendQueryWithTimeout(q, "8.8.8.8", 53, dnsmsg.DNSoverUDP, 2*time.Second)

ex, err := dnsmsg.Exchange(q, "8.8.8.8", 53, dnsmsg.DNSoverTCP, 2*time.Second)
// ex.Query / ex.Reply（パース済み）、ex.QueryWire / ex.ReplyWire（バイト列）、
// ex.SentAt / ex.ReceivedAt（時刻）
```

- `transport` は `DNSoverUDP` / `DNSoverTCP`。
- TC ビットが立った応答を別トランスポートで再問い合わせする処理は含みません（呼び出し側の責務）。
- `QueryExchange` の各フィールドの意味は [getting-started.md](getting-started.md) と
  [index.md](index.md) の例を参照。

## TSIG によるメッセージ認証

共有鍵でメッセージに署名・検証します（RFC 8945）。

```go
key, _ := dnsmsg.NewTSIGKeyFromString("key.example.", "hmac-sha256", "base64-secret==")

tsigRR, _ := m.SignTSIG(key, nil)               // TSIG RR を生成
m.AdditionalSection = append(m.AdditionalSection, tsigRR)
m.ARCOUNT = uint16(len(m.AdditionalSection))

err := m.VerifyTSIG(key, nil)                   // 受信側で検証
```

- 対応アルゴリズム: HMAC-MD5 / SHA1 / SHA224 / SHA256 / SHA384 / SHA512（短縮名も可）。
  `SupportedTSIGAlgorithms()` で一覧。
- `TSIGOptions` / `TSIGVerifyOptions` で fudge や時刻検証を調整。
- 詳細: [tsig.md](tsig.md)。

## ゾーンとゾーンファイル

`Zone` はオリジン・デフォルト TTL・RRSet の集合を持ちます。

```go
origin, _ := dnsmsg.NewDomainNameFromString("example.com.")
z := dnsmsg.NewZone(origin, 3600)
z.AddRRSet(dnsmsg.NewRRSet(origin, dnsmsg.CLASS_IN, dnsmsg.TYPE_NS, 86400,
	dnsmsg.NewRecordNS(mustName("ns1.example.com."))))

rs, ok := z.FindRRSet(origin, dnsmsg.TYPE_NS)
fmt.Print(z.String()) // マスターファイル形式で出力
```

ゾーンファイル（RFC 1035 マスターファイル）の読み込み:

```go
z, err := dnsmsg.ReadZoneFile("example.com.zone", origin, 3600)
// あるいは io.Reader から
z, err = dnsmsg.ParseZone(reader, origin, 3600)
```

- `$ORIGIN` / `$TTL`、`@`、相対名補完、オーナー継承、`( )` 複数行、`"..."`・`\DDD`、
  単一単位 TTL（`1h`/`2d`/`1w`）、RFC 3597 一般形式 `\#` に対応。
- v1 制限: `$INCLUDE`・`$GENERATE` 非対応、複合 TTL 非対応、RDATA 中の名前は絶対名扱い。
- `Zone.String()` の出力は RFC 1035 標準順（`owner ttl class type rdata`）で、`ParseZone` と
  往復します。
- 詳細: [zone.md](zone.md)。

## RRSet と DNSSEC 署名・検証

同一 (Name, Class, Type) のレコード集合が `RRSet` です。これに RRSIG を生成します。

```go
rs := dnsmsg.NewRRSet(name, dnsmsg.CLASS_IN, dnsmsg.TYPE_A, 3600,
	dnsmsg.NewRecordA([4]byte{192, 0, 2, 1}))

rrsig, err := dnsmsg.SignRRSet(&rs, signer, algorithm, keyTag, signerName, inception, expiration)
err = dnsmsg.VerifyRRSet(&rs, rrsig, pubKey, time.Now())
// DNSKEY レコードを持っているなら
err = dnsmsg.VerifyRRSetWithDNSKEY(&rs, rrsig, &dnskey, time.Now())
```

- 署名対象データは RFC 4034 §3.1.8.1 準拠（RRSIG RDATA + 正規 RRSet、Original TTL 使用）で、
  delv / BIND など他の検証器と相互運用します。
- 対応アルゴリズムは `SupportedDNSSECAlgorithms()`。
- ゾーン全体の署名は `Zone.Sign`（NSEC）/ `Zone.SignNSEC3`（NSEC3）。
- 詳細: [rrset.md](rrset.md)。

## DNSSEC 鍵ファイル

BIND `dnssec-keygen` が生成する `.key` / `.private` を読み込み、署名鍵を組み立てます。

```go
key, err := dnsmsg.ReadDNSSECKeyPair("Kexample.com.+008+12345") // .key と .private を統合
signer, err := dnsmsg.NewDNSSECSigner(key)                      // crypto.Signer
tag, err := key.KeyTag()                                        // DNSKEY キータグ
dnskey := key.ToDNSKEY()

rrsig, err := dnsmsg.SignRRSet(&rs, signer, key.Algorithm, tag, key.Name, inception, expiration)
```

- 個別に読むなら `ReadKeyFile`（`.key`）/ `ReadPrivateKeyFile`（`.private`）。
- 公開鍵マテリアルから `crypto.PublicKey` を作るのは `NewDNSSECPublicKey`。
- 鍵ファイル名からオーナー名等を取り出すのは `NewDNSSECKeyFileNameFromString` /
  `InferDNSSECKeyNameFromFileName`。
- 詳細: [dnssec.md](dnssec.md)。

## NSEC / NSEC3 と不在証明

不在証明に必要なハッシュ・名前変換・match/cover 判定を提供します。

```go
// NSEC3 名前ハッシュ（RFC 5155 §5）とオーナー名の相互変換
h, _ := dnsmsg.NSEC3Hash(qname, dnsmsg.HashAlgorithmSHA1, iterations, salt)
owner, _ := dnsmsg.NSEC3OwnerName(h, origin)
back, _ := dnsmsg.NSEC3HashFromOwnerName(owner)

// 署名済みゾーンのチェーンから探す
owner, ok := z.NSEC3Match(h, iterations, salt)          // closest encloser
owner, nextHash, ok := z.NSEC3Cover(h, iterations, salt) // 不在を網羅する区間

// 単一 RR の判定
covered := nsec.Covers(ownerName, qname)                 // RecordNSEC
has := nsec.HasType(dnsmsg.TYPE_A)
covered2, _ := nsec3.Covers(ownerName, qname)            // RecordNSEC3（名前レベル）
covered3 := nsec3.CoversHash(ownerHash, qnameHash)       // 生ハッシュ比較
```

- 名前補助: `DomainName.IsSubdomainOf(ancestor)`、`DomainName.WildcardName()`（`*.d`）。
- 詳細: [record-nsec.md](record-nsec.md) / [record-nsec3.md](record-nsec3.md) /
  [zone.md](zone.md)。

## JSON 変換

`Message` / `ResourceRecord` / `DomainName` などは JSON に (Un)Marshal できます。

```go
b, _ := json.Marshal(resp)
var m2 dnsmsg.Message
_ = json.Unmarshal(b, &m2)
```

`dq` コマンドはこの JSON 表現を出力に使います（[dq.md](dq.md)）。

## メッセージの変異（ファジング補助）

`MessageMutations` / `RecordMutations` は、名前付き・パラメータ化された in-place 変更の
カタログです。乱数は持たず、どの変異・対象・値を使うかは呼び出し側が決めます。フラグ反転・
OPCODE/RCODE 変更・TTL 変更・RDATA ビット反転などが含まれます（詳細は AGENTS.md の
"Message and Record Mutation" を参照）。
