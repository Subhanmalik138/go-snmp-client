package snmp

import (
	"net"
	"testing"
)

func mustIP(s string) net.IP { return net.ParseIP(s) }

func TestParseOID(t *testing.T) {
	valid := []string{"1.3.6.1.2.1.1.1.0", ".1.3.6.1", "2.999.1", "0.0"}
	for _, s := range valid {
		if _, err := ParseOID(s); err != nil {
			t.Errorf("ParseOID(%q): unexpected error %v", s, err)
		}
	}
	invalid := []string{"", "1", "1.3.6.x", "1..3", "3.1.2", "1.40.2", "1.3.6.1.2.1.1.1.", "-1.2.3"}
	for _, s := range invalid {
		if _, err := ParseOID(s); err == nil {
			t.Errorf("ParseOID(%q): expected error", s)
		}
	}
}

func TestOIDCompareAndPrefix(t *testing.T) {
	a, _ := ParseOID("1.3.6.1.2.1.1.1.0")
	b, _ := ParseOID("1.3.6.1.2.1.1.2.0")
	c, _ := ParseOID("1.3.6.1.2.1.1")
	if a.Compare(b) >= 0 {
		t.Errorf("expected %s < %s", a, b)
	}
	if b.Compare(a) <= 0 {
		t.Errorf("expected %s > %s", b, a)
	}
	if a.Compare(a) != 0 {
		t.Errorf("expected %s == %s", a, a)
	}
	if !a.HasPrefix(c) {
		t.Errorf("expected %s to have prefix %s", a, c)
	}
	if b.HasPrefix(a) {
		t.Errorf("expected %s not to have prefix %s", b, a)
	}
}

func TestResolveOIDNames(t *testing.T) {
	cases := map[string]string{
		"sysDescr":          "1.3.6.1.2.1.1.1.0",
		"SysDescr":          "1.3.6.1.2.1.1.1.0",
		"SYSDESCR":          "1.3.6.1.2.1.1.1.0",
		"ifDescr.3":         "1.3.6.1.2.1.2.2.1.2.3",
		"system":            "1.3.6.1.2.1.1",
		"interfaces":        "1.3.6.1.2.1.2",
		"1.3.6.1.2.1.1.5.0": "1.3.6.1.2.1.1.5.0",
	}
	for in, want := range cases {
		got, err := ResolveOID(in)
		if err != nil {
			t.Errorf("ResolveOID(%q): %v", in, err)
			continue
		}
		if got.String() != want {
			t.Errorf("ResolveOID(%q) = %s, want %s", in, got, want)
		}
	}
	if _, err := ResolveOID("notAnOid"); err == nil {
		t.Errorf("ResolveOID(notAnOid): expected error")
	}
}

func TestOIDName(t *testing.T) {
	oid, _ := ParseOID("1.3.6.1.2.1.1.1.0")
	if oid.Name() != "sysdescr" {
		t.Errorf("Name() = %q, want sysdescr", oid.Name())
	}
	unknown, _ := ParseOID("1.3.6.1.4.1.999.1")
	if unknown.Name() != "1.3.6.1.4.1.999.1" {
		t.Errorf("Name() of unknown OID = %q", unknown.Name())
	}
}

func TestValueString(t *testing.T) {
	cases := []struct {
		v    Value
		want string
	}{
		{IntegerValue(-42), "-42"},
		{StringValue("hello"), `"hello"`},
		{BytesValue([]byte{0x00, 0xFF}), "Hex-STRING: 00 FF"},
		{Counter32Value(99), "99"},
		{TimeTicksValue(6000), "6000 (1m0s)"},
		{IPValue(mustIP("10.0.0.1")), "10.0.0.1"},
		{NullValue(), ""},
		{EndOfMibViewValue(), ""},
	}
	for _, tc := range cases {
		if got := tc.v.String(); got != tc.want {
			t.Errorf("Value.String() = %q, want %q", got, tc.want)
		}
	}
	if IntegerValue(1).TypeName() != "INTEGER" {
		t.Errorf("TypeName INTEGER mismatch")
	}
	if EndOfMibViewValue().TypeName() != "End of MIB" {
		t.Errorf("TypeName EndOfMibView mismatch")
	}
	if !EndOfMibViewValue().IsException() || IntegerValue(1).IsException() {
		t.Errorf("IsException mismatch")
	}
}
