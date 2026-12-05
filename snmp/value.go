package snmp

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ValueType identifies the SNMP type of a varbind value.
type ValueType int

const (
	TypeInteger ValueType = iota
	TypeOctetString
	TypeOID
	TypeIPAddress
	TypeCounter32
	TypeGauge32
	TypeTimeTicks
	TypeOpaque
	TypeCounter64
	TypeNull
	TypeNoSuchObject
	TypeNoSuchInstance
	TypeEndOfMibView
)

// Value holds one decoded varbind value. Only the field matching Type is
// meaningful: Int for Integer, Str for OctetString, OID for OID, IP for
// IPAddress, Uint for Counter32/Gauge32/TimeTicks/Counter64, Bytes for
// Opaque. Null and the three exception types carry no payload.
type Value struct {
	Type  ValueType
	Int   int64
	Uint  uint64
	Str   string
	OID   OID
	IP    net.IP
	Bytes []byte
}

// Constructors for the common value types.

func IntegerValue(v int64) Value { return Value{Type: TypeInteger, Int: v} }
func StringValue(s string) Value { return Value{Type: TypeOctetString, Str: s} }
func BytesValue(b []byte) Value {
	return Value{Type: TypeOctetString, Bytes: append([]byte(nil), b...)}
}
func OIDValue(o OID) Value          { return Value{Type: TypeOID, OID: o} }
func IPValue(ip net.IP) Value       { return Value{Type: TypeIPAddress, IP: ip} }
func Counter32Value(v uint32) Value { return Value{Type: TypeCounter32, Uint: uint64(v)} }
func Gauge32Value(v uint32) Value   { return Value{Type: TypeGauge32, Uint: uint64(v)} }
func TimeTicksValue(v uint32) Value { return Value{Type: TypeTimeTicks, Uint: uint64(v)} }
func Counter64Value(v uint64) Value { return Value{Type: TypeCounter64, Uint: v} }
func NullValue() Value              { return Value{Type: TypeNull} }
func EndOfMibViewValue() Value      { return Value{Type: TypeEndOfMibView} }

// TypeName returns the SMI name for a value type, as snmpget prints it.
func (v Value) TypeName() string {
	switch v.Type {
	case TypeInteger:
		return "INTEGER"
	case TypeOctetString:
		return "STRING"
	case TypeOID:
		return "OID"
	case TypeIPAddress:
		return "IpAddress"
	case TypeCounter32:
		return "Counter32"
	case TypeGauge32:
		return "Gauge32"
	case TypeTimeTicks:
		return "Timeticks"
	case TypeOpaque:
		return "Opaque"
	case TypeCounter64:
		return "Counter64"
	case TypeNull:
		return "NULL"
	case TypeNoSuchObject:
		return "No Such Object available on this agent at this OID"
	case TypeNoSuchInstance:
		return "No Such Instance currently exists at this OID"
	case TypeEndOfMibView:
		return "End of MIB"
	default:
		return "Unknown"
	}
}

// String renders the value the way classic snmpget does: integers decimal,
// strings quoted when they contain non-printable bytes, TimeTicks with a
// human duration, OIDs dotted.
func (v Value) String() string {
	switch v.Type {
	case TypeInteger:
		return strconv.FormatInt(v.Int, 10)
	case TypeOctetString:
		if len(v.Bytes) > 0 {
			return formatBytes(v.Bytes)
		}
		return formatBytes([]byte(v.Str))
	case TypeOID:
		return v.OID.String()
	case TypeIPAddress:
		return v.IP.String()
	case TypeCounter32, TypeGauge32, TypeCounter64:
		return strconv.FormatUint(v.Uint, 10)
	case TypeTimeTicks:
		d := time.Duration(v.Uint) * 10 * time.Millisecond
		return fmt.Sprintf("%d (%s)", v.Uint, d)
	case TypeOpaque:
		return formatBytes(v.Bytes)
	case TypeNull:
		return ""
	case TypeNoSuchObject, TypeNoSuchInstance, TypeEndOfMibView:
		return ""
	default:
		return ""
	}
}

// formatBytes renders bytes as a quoted string when printable, otherwise
// as space-separated hex (matching snmpget's "Hex-STRING" style loosely).
func formatBytes(b []byte) string {
	printable := len(b) > 0
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			printable = false
			break
		}
	}
	if printable {
		return `"` + string(b) + `"`
	}
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return "Hex-STRING: " + strings.Join(parts, " ")
}

// IsException reports whether the value is one of the three SNMPv2c
// exception values (noSuchObject / noSuchInstance / endOfMibView).
func (v Value) IsException() bool {
	return v.Type == TypeNoSuchObject || v.Type == TypeNoSuchInstance || v.Type == TypeEndOfMibView
}

// encode renders the value as a complete BER TLV.
func (v Value) encode() ([]byte, error) {
	switch v.Type {
	case TypeInteger:
		return encodeTLV(tagInteger, encodeInteger(v.Int)), nil
	case TypeOctetString:
		if len(v.Bytes) > 0 {
			return encodeTLV(tagOctetString, v.Bytes), nil
		}
		return encodeTLV(tagOctetString, []byte(v.Str)), nil
	case TypeOID:
		content, err := v.OID.encode()
		if err != nil {
			return nil, err
		}
		return encodeTLV(tagOID, content), nil
	case TypeIPAddress:
		ip := v.IP.To4()
		if ip == nil {
			return nil, fmt.Errorf("snmp: IPAddress value is not an IPv4 address: %v", v.IP)
		}
		return encodeTLV(tagIPAddress, []byte(ip)), nil
	case TypeCounter32:
		return encodeTLV(tagCounter32, encodeUnsigned(v.Uint)), nil
	case TypeGauge32:
		return encodeTLV(tagGauge32, encodeUnsigned(v.Uint)), nil
	case TypeTimeTicks:
		return encodeTLV(tagTimeTicks, encodeUnsigned(v.Uint)), nil
	case TypeOpaque:
		return encodeTLV(tagOpaque, v.Bytes), nil
	case TypeCounter64:
		return encodeTLV(tagCounter64, encodeUnsigned(v.Uint)), nil
	case TypeNull:
		return encodeTLV(tagNull, nil), nil
	case TypeNoSuchObject:
		return encodeTLV(tagNoSuchObject, nil), nil
	case TypeNoSuchInstance:
		return encodeTLV(tagNoSuchInstance, nil), nil
	case TypeEndOfMibView:
		return encodeTLV(tagEndOfMibView, nil), nil
	default:
		return nil, fmt.Errorf("snmp: unknown value type %d", v.Type)
	}
}

// decodeValue parses one BER TLV into a Value.
func decodeValue(d *decoder) (Value, error) {
	tag, content, err := d.readTLV()
	if err != nil {
		return Value{}, err
	}
	switch tag {
	case tagInteger:
		v, err := decodeInteger(content)
		if err != nil {
			return Value{}, err
		}
		return IntegerValue(v), nil
	case tagOctetString:
		return Value{Type: TypeOctetString, Str: string(content), Bytes: append([]byte(nil), content...)}, nil
	case tagOID:
		oid, err := decodeOID(content)
		if err != nil {
			return Value{}, err
		}
		return OIDValue(oid), nil
	case tagIPAddress:
		if len(content) != 4 {
			return Value{}, fmt.Errorf("snmp: IpAddress must be 4 bytes, got %d", len(content))
		}
		return IPValue(net.IPv4(content[0], content[1], content[2], content[3])), nil
	case tagCounter32:
		v, err := decodeUnsigned(content)
		if err != nil {
			return Value{}, err
		}
		return Counter32Value(uint32(v)), nil
	case tagGauge32:
		v, err := decodeUnsigned(content)
		if err != nil {
			return Value{}, err
		}
		return Gauge32Value(uint32(v)), nil
	case tagTimeTicks:
		v, err := decodeUnsigned(content)
		if err != nil {
			return Value{}, err
		}
		return TimeTicksValue(uint32(v)), nil
	case tagOpaque:
		return Value{Type: TypeOpaque, Bytes: append([]byte(nil), content...)}, nil
	case tagCounter64:
		v, err := decodeUnsigned(content)
		if err != nil {
			return Value{}, err
		}
		return Counter64Value(v), nil
	case tagNull:
		if len(content) != 0 {
			return Value{}, fmt.Errorf("snmp: NULL value must have zero length")
		}
		return NullValue(), nil
	case tagNoSuchObject:
		return Value{Type: TypeNoSuchObject}, nil
	case tagNoSuchInstance:
		return Value{Type: TypeNoSuchInstance}, nil
	case tagEndOfMibView:
		return Value{Type: TypeEndOfMibView}, nil
	default:
		return Value{}, fmt.Errorf("%w: value tag 0x%02x", errBadTag, tag)
	}
}

// VarBind pairs an OID with its value.
type VarBind struct {
	OID   OID
	Value Value
}

// encode renders the varbind as a BER SEQUENCE TLV.
func (vb VarBind) encode() ([]byte, error) {
	oidContent, err := vb.OID.encode()
	if err != nil {
		return nil, err
	}
	valTLV, err := vb.Value.encode()
	if err != nil {
		return nil, err
	}
	content := append(encodeTLV(tagOID, oidContent), valTLV...)
	return encodeTLV(tagSequence, content), nil
}

// decodeVarBind parses one varbind SEQUENCE.
func decodeVarBind(d *decoder) (VarBind, error) {
	content, err := d.expect(tagSequence)
	if err != nil {
		return VarBind{}, err
	}
	inner := &decoder{b: content}
	oidContent, err := inner.expect(tagOID)
	if err != nil {
		return VarBind{}, err
	}
	oid, err := decodeOID(oidContent)
	if err != nil {
		return VarBind{}, err
	}
	val, err := decodeValue(inner)
	if err != nil {
		return VarBind{}, err
	}
	if inner.remaining() != 0 {
		return VarBind{}, errTrailingBytes
	}
	return VarBind{OID: oid, Value: val}, nil
}
