package snmp

import (
	"fmt"
)

// PDU is one SNMP protocol data unit.
type PDU struct {
	// Type is one of pduGetRequest, pduGetNext, pduGetResponse,
	// pduSetRequest, pduGetBulk.
	Type byte
	// RequestID matches requests to responses.
	RequestID int32
	// ErrorStatus / ErrorIndex are meaningful on responses; for GetBulk
	// requests they carry NonRepeaters / MaxRepetitions instead.
	ErrorStatus int
	ErrorIndex  int
	VarBinds    []VarBind
}

// NonRepeaters returns the GetBulk non-repeaters field (stored in
// ErrorStatus's slot).
func (p *PDU) NonRepeaters() int { return p.ErrorStatus }

// MaxRepetitions returns the GetBulk max-repetitions field (stored in
// ErrorIndex's slot).
func (p *PDU) MaxRepetitions() int { return p.ErrorIndex }

// encode renders the PDU as a BER TLV with its context-specific tag.
func (p *PDU) encode() ([]byte, error) {
	var content []byte
	content = append(content, encodeTLV(tagInteger, encodeInteger(int64(p.RequestID)))...)
	content = append(content, encodeTLV(tagInteger, encodeInteger(int64(p.ErrorStatus)))...)
	content = append(content, encodeTLV(tagInteger, encodeInteger(int64(p.ErrorIndex)))...)
	var vbList []byte
	for _, vb := range p.VarBinds {
		tlv, err := vb.encode()
		if err != nil {
			return nil, err
		}
		vbList = append(vbList, tlv...)
	}
	content = append(content, encodeTLV(tagSequence, vbList)...)
	return encodeTLV(p.Type, content), nil
}

// decodePDU parses one PDU TLV.
func decodePDU(d *decoder) (PDU, error) {
	tag, content, err := d.readTLV()
	if err != nil {
		return PDU{}, err
	}
	switch tag {
	case pduGetRequest, pduGetNext, pduGetResponse, pduSetRequest, pduGetBulk:
	default:
		return PDU{}, fmt.Errorf("%w: PDU tag 0x%02x", errBadTag, tag)
	}
	inner := &decoder{b: content}
	reqID, err := readIntField(inner)
	if err != nil {
		return PDU{}, err
	}
	errStatus, err := readIntField(inner)
	if err != nil {
		return PDU{}, err
	}
	errIndex, err := readIntField(inner)
	if err != nil {
		return PDU{}, err
	}
	vbContent, err := inner.expect(tagSequence)
	if err != nil {
		return PDU{}, err
	}
	if inner.remaining() != 0 {
		return PDU{}, errTrailingBytes
	}
	vbDec := &decoder{b: vbContent}
	var vbs []VarBind
	for vbDec.remaining() > 0 {
		vb, err := decodeVarBind(vbDec)
		if err != nil {
			return PDU{}, err
		}
		vbs = append(vbs, vb)
	}
	return PDU{
		Type:        tag,
		RequestID:   int32(reqID),
		ErrorStatus: int(errStatus),
		ErrorIndex:  int(errIndex),
		VarBinds:    vbs,
	}, nil
}

func readIntField(d *decoder) (int64, error) {
	content, err := d.expect(tagInteger)
	if err != nil {
		return 0, err
	}
	return decodeInteger(content)
}

// Message is a complete SNMPv2c message: version + community + PDU.
type Message struct {
	Version   int
	Community string
	PDU       PDU
}

// Encode renders the full message as BER bytes.
func (m *Message) Encode() ([]byte, error) {
	pduTLV, err := m.PDU.encode()
	if err != nil {
		return nil, err
	}
	var content []byte
	content = append(content, encodeTLV(tagInteger, encodeInteger(int64(m.Version)))...)
	content = append(content, encodeTLV(tagOctetString, []byte(m.Community))...)
	content = append(content, pduTLV...)
	return encodeTLV(tagSequence, content), nil
}

// DecodeMessage parses BER bytes into a Message.
func DecodeMessage(b []byte) (Message, error) {
	d := &decoder{b: b}
	content, err := d.expect(tagSequence)
	if err != nil {
		return Message{}, err
	}
	if d.remaining() != 0 {
		return Message{}, errTrailingBytes
	}
	inner := &decoder{b: content}
	versionContent, err := inner.expect(tagInteger)
	if err != nil {
		return Message{}, err
	}
	version, err := decodeInteger(versionContent)
	if err != nil {
		return Message{}, err
	}
	communityContent, err := inner.expect(tagOctetString)
	if err != nil {
		return Message{}, err
	}
	pdu, err := decodePDU(inner)
	if err != nil {
		return Message{}, err
	}
	if inner.remaining() != 0 {
		return Message{}, errTrailingBytes
	}
	return Message{
		Version:   int(version),
		Community: string(communityContent),
		PDU:       pdu,
	}, nil
}
