package snmp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// BER tag bytes used by SNMP (X.690, definite form only).
const (
	tagInteger        = 0x02
	tagOctetString    = 0x04
	tagNull           = 0x05
	tagOID            = 0x06
	tagSequence       = 0x30
	tagIPAddress      = 0x40
	tagCounter32      = 0x41
	tagGauge32        = 0x42
	tagTimeTicks      = 0x43
	tagOpaque         = 0x44
	tagCounter64      = 0x46
	tagNoSuchObject   = 0x80
	tagNoSuchInstance = 0x81
	tagEndOfMibView   = 0x82
)

var (
	errTruncated     = errors.New("snmp: truncated BER data")
	errBadLength     = errors.New("snmp: invalid BER length")
	errBadTag        = errors.New("snmp: unexpected BER tag")
	errIndefinite    = errors.New("snmp: indefinite-length BER is not supported")
	errBadOID        = errors.New("snmp: invalid OID encoding")
	errBadInteger    = errors.New("snmp: invalid integer encoding")
	errTrailingBytes = errors.New("snmp: trailing bytes after message")
)

// encodeLength writes a definite-form BER length.
func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	// Long form: first byte 0x80 | count, then length bytes big-endian.
	var tmp [8]byte
	i := 8
	for n > 0 {
		i--
		tmp[i] = byte(n)
		n >>= 8
	}
	out := []byte{0x80 | byte(8-i)}
	return append(out, tmp[i:]...)
}

// encodeTLV wraps content in tag + length.
func encodeTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, encodeLength(len(content))...)
	return append(out, content...)
}

// encodeInteger returns the minimal two's-complement big-endian encoding.
func encodeInteger(v int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(v))
	i := 0
	for i < 7 {
		if b[i] == 0x00 && b[i+1]&0x80 == 0 {
			i++
		} else if b[i] == 0xFF && b[i+1]&0x80 != 0 {
			i++
		} else {
			break
		}
	}
	return b[i:]
}

// encodeUnsigned returns the minimal big-endian encoding of a non-negative
// value, with a leading zero byte when the top bit would otherwise be set
// (so it is never misread as negative).
func encodeUnsigned(v uint64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	i := 0
	for i < 7 && tmp[i] == 0 {
		i++
	}
	out := tmp[i:]
	if out[0]&0x80 != 0 {
		out = append([]byte{0x00}, out...)
	}
	return out
}

// encodeBase128 encodes one OID arc in base-128, high bit set on all but
// the last byte.
func encodeBase128(v uint32) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var tmp [5]byte
	n := 0
	for v > 0 {
		tmp[n] = byte(v & 0x7F)
		v >>= 7
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		b := tmp[n-1-i]
		if i < n-1 {
			b |= 0x80
		}
		out[i] = b
	}
	return out
}

// decoder is a bounds-checked reader over BER bytes.
type decoder struct {
	b   []byte
	pos int
}

func (d *decoder) remaining() int { return len(d.b) - d.pos }

func (d *decoder) readByte() (byte, error) {
	if d.remaining() < 1 {
		return 0, errTruncated
	}
	c := d.b[d.pos]
	d.pos++
	return c, nil
}

// readLength decodes a definite-form length. Indefinite form (0x80) is
// rejected: SNMP never uses it and accepting it would invite unbounded reads.
func (d *decoder) readLength() (int, error) {
	first, err := d.readByte()
	if err != nil {
		return 0, err
	}
	if first == 0x80 {
		return 0, errIndefinite
	}
	if first < 0x80 {
		return int(first), nil
	}
	count := int(first & 0x7F)
	if count == 0 || count > 4 || d.remaining() < count {
		return 0, errBadLength
	}
	n := 0
	for i := 0; i < count; i++ {
		n = (n << 8) | int(d.b[d.pos])
		d.pos++
	}
	if n < 0 || n > d.remaining() {
		return 0, errBadLength
	}
	return n, nil
}

// readTLV reads one tag-length-value triple and returns the tag and a slice
// of the value bytes.
func (d *decoder) readTLV() (byte, []byte, error) {
	tag, err := d.readByte()
	if err != nil {
		return 0, nil, err
	}
	length, err := d.readLength()
	if err != nil {
		return 0, nil, err
	}
	if d.remaining() < length {
		return 0, nil, errTruncated
	}
	content := d.b[d.pos : d.pos+length]
	d.pos += length
	return tag, content, nil
}

// expect reads a TLV and checks its tag.
func (d *decoder) expect(tag byte) ([]byte, error) {
	got, content, err := d.readTLV()
	if err != nil {
		return nil, err
	}
	if got != tag {
		return nil, fmt.Errorf("%w: want 0x%02x, got 0x%02x", errBadTag, tag, got)
	}
	return content, nil
}

// decodeInteger parses a two's-complement integer of any length up to 8
// bytes into an int64.
func decodeInteger(content []byte) (int64, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, errBadInteger
	}
	var v int64
	if content[0]&0x80 != 0 {
		v = -1 // sign-extend
	}
	for _, c := range content {
		v = (v << 8) | int64(c)
	}
	return v, nil
}

// decodeUnsigned parses a non-negative integer (counter/gauge/timeticks).
func decodeUnsigned(content []byte) (uint64, error) {
	if len(content) == 0 || len(content) > 9 {
		return 0, errBadInteger
	}
	var v uint64
	for _, c := range content {
		v = (v << 8) | uint64(c)
	}
	return v, nil
}

// decodeOID parses BER OID content (without tag/length) into arcs. The
// first subidentifier (40*arc0 + arc1) is a single base-128 value and may
// span several bytes when arc0 is 2 and arc1 is large.
func decodeOID(content []byte) (OID, error) {
	if len(content) == 0 {
		return nil, errBadOID
	}
	readBase128 := func(i *int) (uint32, error) {
		var v uint32
		for {
			if *i >= len(content) {
				return 0, errBadOID // unterminated base-128 value
			}
			c := content[*i]
			*i++
			if v > (1<<32-1)>>7 {
				return 0, errBadOID
			}
			v = (v << 7) | uint32(c&0x7F)
			if c&0x80 == 0 {
				return v, nil
			}
		}
	}
	i := 0
	first, err := readBase128(&i)
	if err != nil {
		return nil, err
	}
	var oid OID
	switch {
	case first < 40:
		oid = OID{0, first}
	case first < 80:
		oid = OID{1, first - 40}
	default:
		oid = OID{2, first - 80}
	}
	for i < len(content) {
		arc, err := readBase128(&i)
		if err != nil {
			return nil, err
		}
		oid = append(oid, arc)
	}
	return oid, nil
}
