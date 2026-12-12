# Getting Started

`dnsmsg` は DNS メッセージの wire format（RFC 1035）を解析・生成する Go ライブラリです。
外部依存はなく、標準ライブラリのみで動作します。メッセージの構築・送受信、各種レコードの
解析、EDNS(0)・TSIG・DNSSEC 署名・ゾーン／ゾーンファイルの取り扱いまでをカバーします。

- 概要と目次: [index.md](index.md)
- 詳細な使い方: [usage.md](usage.md)
- API リファレンス: [api-reference.md](api-reference.md)

## 前提

- Go 1.23.2 以上
- モジュールパス: `github.com/sischkg/dnsmsg`

## インストール

```sh
go get github.com/sischkg/dnsmsg
```

```go
import "github.com/sischkg/dnsmsg"
```

## 1. クエリを送って応答を受け取る

`www.example.com.` の A レコードを再帰問い合わせし、応答のレコードを表示します。

```go
package main

import (
	"fmt"
	"log"

	"github.com/sischkg/dnsmsg"
)

func main() {
	var query dnsmsg.Message
	query.ID = 0x1234
	query.QR = dnsmsg.QRQuery        // 0: クエリ
	query.OPCODE = dnsmsg.OpcodeQuery // standard query
	query.RD = 1                      // Recursion Desired

	if err := query.SetQuery("www.example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_A); err != nil {
		log.Fatal(err)
	}

	// UDP / ポート 53 で送信（既定 5 秒タイムアウト）
	resp, err := dnsmsg.SendQuery(query, "8.8.8.8", 53, dnsmsg.DNSoverUDP)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("ID=%#x RCODE=%d\n", resp.ID, resp.RCODE)
	for _, rr := range resp.AnswerSection {
		fmt.Println(rr) // 例: "www.example.com. 300 IN A 93.184.216.34"
	}
}
```

- `SetQuery` は Question を 1 つ設定し、`QDCOUNT` も合わせます。
- 送信関数には他に、タイムアウトを指定する `SendQueryWithTimeout`、送受信したバイト列と
  時刻まで返す `Exchange` / `ExchangeWithConnectTimeout` があります（[usage.md](usage.md#クエリの送信) 参照）。
- TCP で送るには最後の引数を `dnsmsg.DNSoverTCP` にします。

## 2. 応答からレコードデータを取り出す

`ResourceRecord.RData` は `RDATA` インターフェースです。`Type` を見て具体的な型へ
type assertion します。

```go
for _, rr := range resp.AnswerSection {
	switch rr.Type {
	case dnsmsg.TYPE_A:
		a := rr.RData.(dnsmsg.RecordA)
		fmt.Println("A:", a.String())
	case dnsmsg.TYPE_AAAA:
		aaaa := rr.RData.(dnsmsg.RecordAAAA)
		fmt.Println("AAAA:", aaaa.String())
	case dnsmsg.TYPE_CNAME:
		cname := rr.RData.(dnsmsg.RecordCNAME)
		fmt.Println("CNAME:", cname.String())
	}
}
```

対応していないタイプは `RecordRaw`（生バイト列）として格納されます。対応タイプの一覧は
[index.md](index.md#サポートするレコードタイプ) を参照してください。

## 3. wire format への変換とパース（往復）

```go
// Message -> wire format
wire := new(dnsmsg.WireFormat)
wire.WriteWireFormat(query)
fmt.Printf("%d bytes\n", wire.Size())

// wire format -> Message
msg, err := dnsmsg.ParseWireFormat(*wire)
if err != nil {
	log.Fatal(err)
}
fmt.Println(msg)
```

受信済みのバイト列（`[]byte`）をパースする場合は `dnsmsg.ParseWireFormat(dnsmsg.WireFormat(buf))`
を使います。

## 4. レコードを手で組み立てる

```go
name, _ := dnsmsg.NewDomainNameFromString("www.example.com.")
rr := dnsmsg.ResourceRecord{
	Name:  name,
	Class: dnsmsg.CLASS_IN,
	Type:  dnsmsg.TYPE_A,
	TTL:   300,
	RData: dnsmsg.NewRecordA([4]byte{192, 0, 2, 1}),
}

var answer dnsmsg.Message
answer.AnswerSection = append(answer.AnswerSection, rr)
answer.ANCOUNT = uint16(len(answer.AnswerSection))
```

プレゼンテーション形式（ゾーンファイルの表記）からも作れます:

```go
a, _ := dnsmsg.NewRecordAFromString("192.0.2.1")
mx, _ := dnsmsg.NewRecordMXFromString("10 mail.example.com.")
```

## 次のステップ

- タスク別の詳しい使い方 → [usage.md](usage.md)
- 公開 API の一覧 → [api-reference.md](api-reference.md)
- EDNS(0) / OPT → [edns.md](edns.md)
- TSIG 認証 → [tsig.md](tsig.md)
- ゾーンとゾーンファイル → [zone.md](zone.md)
- RRSet と DNSSEC 署名 → [rrset.md](rrset.md)
- DNSSEC 鍵ファイル → [dnssec.md](dnssec.md)
- `dq` コマンド → [dq.md](dq.md)
