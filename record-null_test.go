package dnsmsg

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestParseRecordNULL(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		begin   uint32
		end     uint32
		want    RecordNULL
		wantPos uint32
		wantErr bool
	}{
		{
			name:    "opaque data",
			input:   []byte{0x01, 0x02, 0x03, 0xff},
			begin:   0,
			end:     4,
			want:    NewRecordNULL([]byte{0x01, 0x02, 0x03, 0xff}),
			wantPos: 4,
		},
		{
			name:    "empty RDATA",
			input:   []byte{0xaa, 0xbb},
			begin:   2,
			end:     2,
			want:    NewRecordNULL([]byte{}),
			wantPos: 2,
		},
		{
			name:    "sub-slice of the message",
			input:   []byte{0xaa, 0x10, 0x20, 0x30, 0xbb},
			begin:   1,
			end:     4,
			want:    NewRecordNULL([]byte{0x10, 0x20, 0x30}),
			wantPos: 4,
		},
		{
			name:    "end past message",
			input:   []byte{0x01, 0x02},
			begin:   0,
			end:     5,
			want:    RecordNULL{},
			wantPos: 0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, pos, err := ParseRecordNULL(WireFormat(tt.input), tt.begin, tt.end)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseRecordNULL error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if pos != tt.wantPos {
				t.Errorf("pos = %d, want %d", pos, tt.wantPos)
			}
			if !bytes.Equal(got.Data, tt.want.Data) {
				t.Errorf("Data = %v, want %v", got.Data, tt.want.Data)
			}
			if got.Type() != TYPE_NULL {
				t.Errorf("Type() = %v, want TYPE_NULL", got.Type())
			}
		})
	}
}

func TestParseRecordNULLCopiesData(t *testing.T) {
	msg := WireFormat{0x01, 0x02, 0x03}
	got, _, err := ParseRecordNULL(msg, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	msg[0] = 0xff // mutate the original message
	if got.Data[0] != 0x01 {
		t.Errorf("RDATA aliased the message buffer: Data[0] = %#x, want 0x01", got.Data[0])
	}
}

func TestRecordNULLString(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", []byte{}, `\# 0`},
		{"bytes", []byte{0xaa, 0xbb, 0xcc}, `\# 3 aabbcc`},
		{"single zero", []byte{0x00}, `\# 1 00`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewRecordNULL(tt.data).String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNewRecordNULLFromString(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []byte
		wantErr bool
	}{
		{"empty rdata", `\# 0`, []byte{}, false},
		{"bytes", `\# 3 aabbcc`, []byte{0xaa, 0xbb, 0xcc}, false},
		{"hex split across tokens", `\# 3 aa bb cc`, []byte{0xaa, 0xbb, 0xcc}, false},
		{"uppercase hex", `\# 2 DEAD`, []byte{0xde, 0xad}, false},
		{"plain text rejected", "some text", nil, true},
		{"missing marker", "3 aabbcc", nil, true},
		{"missing length", `\#`, nil, true},
		{"length mismatch", `\# 4 aabbcc`, nil, true},
		{"bad hex", `\# 2 zzzz`, nil, true},
		{"negative length", `\# -1 aa`, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewRecordNULLFromString(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !bytes.Equal(got.Data, tt.want) {
				t.Errorf("Data = %v, want %v", got.Data, tt.want)
			}
		})
	}
}

func TestRecordNULLStringRoundTrip(t *testing.T) {
	for _, data := range [][]byte{{}, {0x00}, {0xaa, 0xbb, 0xcc, 0xdd}} {
		r := NewRecordNULL(data)
		back, err := NewRecordNULLFromString(r.String())
		if err != nil {
			t.Fatalf("round trip of %v: %v", data, err)
		}
		if !bytes.Equal(back.Data, data) {
			t.Errorf("round trip of %v = %v", data, back.Data)
		}
	}
}

func TestRecordNULLJSONRoundTrip(t *testing.T) {
	r := NewRecordNULL([]byte{0x00, 0x01, 0xfe, 0xff})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var got RecordNULL
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Data, r.Data) {
		t.Errorf("Data = %v, want %v", got.Data, r.Data)
	}
}

func TestRecordNULLWireRoundTripViaMessage(t *testing.T) {
	rr := ResourceRecord{
		Name:  testDomainName(t, "null.example.com"),
		Class: CLASS_IN,
		Type:  TYPE_NULL,
		TTL:   3600,
		RData: NewRecordNULL([]byte{0xde, 0xad, 0xbe, 0xef}),
	}
	var msg Message
	msg.AnswerSection = append(msg.AnswerSection, rr)
	msg.ANCOUNT = 1

	wire := new(WireFormat)
	wire.WriteWireFormat(msg)

	got, err := ParseWireFormat(*wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.AnswerSection) != 1 {
		t.Fatalf("answer count = %d, want 1", len(got.AnswerSection))
	}
	ans := got.AnswerSection[0]
	if ans.Type != TYPE_NULL {
		t.Fatalf("type = %v, want TYPE_NULL", ans.Type)
	}
	null, ok := ans.RData.(RecordNULL)
	if !ok {
		t.Fatalf("RData is %T, want RecordNULL", ans.RData)
	}
	if !reflect.DeepEqual(null.Data, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("Data = %v, want deadbeef", null.Data)
	}
}

func TestNewTypeNULL(t *testing.T) {
	got, err := NewType("NULL")
	if err != nil {
		t.Fatal(err)
	}
	if got != TYPE_NULL {
		t.Errorf("NewType(NULL) = %v, want TYPE_NULL", got)
	}
	if TYPE_NULL.String() != "NULL" {
		t.Errorf("TYPE_NULL.String() = %q, want NULL", TYPE_NULL.String())
	}
}
