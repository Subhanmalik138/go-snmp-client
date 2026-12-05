package snmp

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncodeIntegerKnownVectors(t *testing.T) {
	cases := []struct {
		v    int64
		want []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{127, []byte{0x7F}},
		{128, []byte{0x00, 0x80}},
		{255, []byte{0x00, 0xFF}},
		{256, []byte{0x01, 0x00}},
		{-1, []byte{0xFF}},
		{-128, []byte{0x80}},
		{-129, []byte{0xFF, 0x7F}},
		{1<<31 - 1, []byte{0x7F, 0xFF, 0xFF, 0xFF}},
		{-1 << 31, []byte{0x80, 0x00, 0x00, 0x00}},
	}
	for _, tc := range cases {
		if got := encodeInteger(tc.v); !bytes.Equal(got, tc.want) {
			t.Errorf("encodeInteger(%d) = %x, want %x", tc.v, got, tc.want)
		}
	}
}

func TestIntegerRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, -1, 127, 128, -128, -129, 300, -300, 65535, 1 << 40, -(1 << 40), 1<<62 - 1, -(1 << 62)} {
		enc := encodeInteger(v)
		got, err := decodeInteger(enc)
		if err != nil {
			t.Fatalf("decodeInteger(encodeInteger(%d)): %v", v, err)
		}
		if got != v {
			t.Errorf("round trip %d: got %d", v, got)
		}
	}
}

func TestEncodeLength(t *testing.T) {
	cases := []struct {
		n    int
		want []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7F}},
		{128, []byte{0x81, 0x80}},
		{256, []byte{0x82, 0x01, 0x00}},
		{65535, []byte{0x82, 0xFF, 0xFF}},
	}
	for _, tc := range cases {
		if got := encodeLength(tc.n); !bytes.Equal(got, tc.want) {
			t.Errorf("encodeLength(%d) = %x, want %x", tc.n, got, tc.want)
		}
	}
}

func TestEncodeOIDKnownVector(t *testing.T) {
	// 1.3.6.1.2.1.1.1.0 is the canonical textbook example.
	oid, err := ParseOID("1.3.6.1.2.1.1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	got, err := oid.encode()
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	if !bytes.Equal(got, want) {
		t.Errorf("OID encode = %x, want %x", got, want)
	}
}

func TestOIDRoundTrip(t *testing.T) {
	for _, s := range []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.4.1.99999.1.2.3",
		"2.999.128.16384",
		"0.0",
		"1.3.6.1.2.1.2.2.1.10.1",
	} {
		oid, err := ParseOID(s)
		if err != nil {
			t.Fatalf("ParseOID(%q): %v", s, err)
		}
		enc, err := oid.encode()
		if err != nil {
			t.Fatalf("encode %q: %v", s, err)
		}
		dec, err := decodeOID(enc)
		if err != nil {
			t.Fatalf("decodeOID %q: %v", s, err)
		}
		if !dec.Equal(oid) {
			t.Errorf("round trip %q: got %s", s, dec)
		}
	}
}

func TestDecodeOIDErrors(t *testing.T) {
	for _, bad := range [][]byte{
		{},
		{0x2B, 0x86},       // unterminated base-128 arc
		{0x2B, 0x80, 0x80}, // unterminated base-128 arc
	} {
		if _, err := decodeOID(bad); err == nil {
			t.Errorf("decodeOID(%x): expected error", bad)
		}
	}
}

func TestDecoderRejectsTruncatedAndIndefinite(t *testing.T) {
	// Truncated TLV: claims 5 content bytes, has 2.
	d := &decoder{b: []byte{tagOctetString, 0x05, 'a', 'b'}}
	if _, _, err := d.readTLV(); !errors.Is(err, errTruncated) {
		t.Errorf("truncated TLV: got %v, want errTruncated", err)
	}
	// Indefinite length.
	d = &decoder{b: []byte{tagSequence, 0x80, 0x00, 0x00}}
	if _, _, err := d.readTLV(); !errors.Is(err, errIndefinite) {
		t.Errorf("indefinite length: got %v, want errIndefinite", err)
	}
	// Wrong tag on expect.
	d = &decoder{b: []byte{tagOctetString, 0x01, 'x'}}
	if _, err := d.expect(tagInteger); !errors.Is(err, errBadTag) {
		t.Errorf("wrong tag: got %v, want errBadTag", err)
	}
}

func TestMessageRoundTrip(t *testing.T) {
	oid, _ := ParseOID("1.3.6.1.2.1.1.1.0")
	msg := Message{
		Version:   Version2c,
		Community: "public",
		PDU: PDU{
			Type:        pduGetRequest,
			RequestID:   4242,
			ErrorStatus: 0,
			ErrorIndex:  0,
			VarBinds:    []VarBind{{OID: oid, Value: NullValue()}},
		},
	}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Version != Version2c || dec.Community != "public" {
		t.Errorf("header mismatch: %+v", dec)
	}
	if dec.PDU.Type != pduGetRequest || dec.PDU.RequestID != 4242 {
		t.Errorf("PDU mismatch: %+v", dec.PDU)
	}
	if len(dec.PDU.VarBinds) != 1 || !dec.PDU.VarBinds[0].OID.Equal(oid) {
		t.Errorf("varbinds mismatch: %+v", dec.PDU.VarBinds)
	}
	if dec.PDU.VarBinds[0].Value.Type != TypeNull {
		t.Errorf("value type = %v, want Null", dec.PDU.VarBinds[0].Value.Type)
	}
}

func TestDecodeMessageRejectsTrailingBytes(t *testing.T) {
	oid, _ := ParseOID("1.3.6.1.2.1.1.1.0")
	msg := Message{Version: Version2c, Community: "public", PDU: PDU{Type: pduGetRequest, RequestID: 1, VarBinds: []VarBind{{OID: oid, Value: NullValue()}}}}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	wire = append(wire, 0x00)
	if _, err := DecodeMessage(wire); !errors.Is(err, errTrailingBytes) {
		t.Errorf("trailing bytes: got %v, want errTrailingBytes", err)
	}
}

func TestValueRoundTrips(t *testing.T) {
	oid, _ := ParseOID("1.3.6.1.4.1.999.1")
	values := []Value{
		IntegerValue(-123456),
		StringValue("hello snmp"),
		BytesValue([]byte{0x00, 0xFF, 0x10}),
		OIDValue(oid),
		IPValue(mustIP("192.168.0.1")),
		Counter32Value(4294967295),
		Gauge32Value(42),
		TimeTicksValue(6000),
		Counter64Value(1 << 62),
		NullValue(),
		EndOfMibViewValue(),
	}
	for _, want := range values {
		enc, err := want.encode()
		if err != nil {
			t.Fatalf("encode %v: %v", want.Type, err)
		}
		d := &decoder{b: enc}
		got, err := decodeValue(d)
		if err != nil {
			t.Fatalf("decode %v: %v", want.Type, err)
		}
		if got.Type != want.Type {
			t.Errorf("type: got %v, want %v", got.Type, want.Type)
		}
		switch want.Type {
		case TypeInteger:
			if got.Int != want.Int {
				t.Errorf("int: got %d, want %d", got.Int, want.Int)
			}
		case TypeOctetString:
			// StringValue round-trips through Str; BytesValue through Bytes.
			if len(want.Bytes) > 0 {
				if !bytes.Equal(got.Bytes, want.Bytes) {
					t.Errorf("octet string bytes: got %x, want %x", got.Bytes, want.Bytes)
				}
			} else if got.Str != want.Str {
				t.Errorf("octet string: got %q, want %q", got.Str, want.Str)
			}
		case TypeOID:
			if !got.OID.Equal(want.OID) {
				t.Errorf("oid: got %s, want %s", got.OID, want.OID)
			}
		case TypeIPAddress:
			if !got.IP.Equal(want.IP) {
				t.Errorf("ip: got %v, want %v", got.IP, want.IP)
			}
		case TypeCounter32, TypeGauge32, TypeTimeTicks, TypeCounter64:
			if got.Uint != want.Uint {
				t.Errorf("uint: got %d, want %d", got.Uint, want.Uint)
			}
		}
	}
}
