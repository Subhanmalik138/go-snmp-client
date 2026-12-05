package main

import (
	"testing"

	"github.com/Subhanmalik138/go-snmp-client/snmp"
)

func TestParseSetSpec(t *testing.T) {
	cases := []struct {
		spec string
		oid  string
		typ  snmp.ValueType
		str  string
		num  uint64
	}{
		{"1.3.6.1.2.1.1.4.0=s:hello", "1.3.6.1.2.1.1.4.0", snmp.TypeOctetString, "hello", 0},
		{"sysContact=hello", "1.3.6.1.2.1.1.4.0", snmp.TypeOctetString, "hello", 0},
		{"1.3.6.1.2.1.1.7.0=i:72", "1.3.6.1.2.1.1.7.0", snmp.TypeInteger, "", 0},
		{"1.2.3.4=u:4294967295", "1.2.3.4", snmp.TypeCounter32, "", 4294967295},
		{"1.2.3.4=x:deadbeef", "1.2.3.4", snmp.TypeOctetString, "", 0},
		{"1.2.3.4=o:1.3.6.1", "1.2.3.4", snmp.TypeOID, "", 0},
		{"1.2.3.4=a:10.0.0.1", "1.2.3.4", snmp.TypeIPAddress, "", 0},
		{"1.2.3.4=t:6000", "1.2.3.4", snmp.TypeTimeTicks, "", 6000},
		{"1.2.3.4=g:7", "1.2.3.4", snmp.TypeGauge32, "", 7},
		{"1.2.3.4=c:18446744073709551615", "1.2.3.4", snmp.TypeCounter64, "", 18446744073709551615},
		{"1.2.3.4=n:", "1.2.3.4", snmp.TypeNull, "", 0},
	}
	for _, tc := range cases {
		vb, err := parseSetSpec(tc.spec)
		if err != nil {
			t.Errorf("parseSetSpec(%q): %v", tc.spec, err)
			continue
		}
		if vb.OID.String() != tc.oid {
			t.Errorf("parseSetSpec(%q) OID = %s, want %s", tc.spec, vb.OID, tc.oid)
		}
		if vb.Value.Type != tc.typ {
			t.Errorf("parseSetSpec(%q) type = %v, want %v", tc.spec, vb.Value.Type, tc.typ)
		}
		if tc.str != "" && vb.Value.Str != tc.str {
			t.Errorf("parseSetSpec(%q) value = %q, want %q", tc.spec, vb.Value.Str, tc.str)
		}
		if tc.num != 0 && vb.Value.Uint != tc.num {
			t.Errorf("parseSetSpec(%q) value = %d, want %d", tc.spec, vb.Value.Uint, tc.num)
		}
	}
}

func TestParseSetSpecErrors(t *testing.T) {
	for _, bad := range []string{
		"no-equals-sign",
		"=s:x",
		"1.2.3.4=z:1",
		"1.2.3.4=i:notanumber",
		"1.2.3.4=x:abc",
		"1.2.3.4=a:999.1.1.1",
		"notAnOid=s:x",
	} {
		if _, err := parseSetSpec(bad); err == nil {
			t.Errorf("parseSetSpec(%q): expected error", bad)
		}
	}
}

func TestTargetWithPort(t *testing.T) {
	if got := targetWithPort("192.168.1.1", 161); got != "192.168.1.1:161" {
		t.Errorf("targetWithPort = %q", got)
	}
	if got := targetWithPort("192.168.1.1:10161", 161); got != "192.168.1.1:10161" {
		t.Errorf("targetWithPort kept port: %q", got)
	}
	if got := targetWithPort("localhost", 161); got != "localhost:161" {
		t.Errorf("targetWithPort = %q", got)
	}
}
