package snmp

import (
	"fmt"
	"strconv"
	"strings"
)

// OID is an SNMP object identifier: a sequence of non-negative arcs.
type OID []uint32

// ParseOID parses a dotted-decimal OID such as "1.3.6.1.2.1.1.1.0".
func ParseOID(s string) (OID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("snmp: empty OID")
	}
	if strings.HasPrefix(s, ".") {
		s = s[1:]
	}
	parts := strings.Split(s, ".")
	oid := make(OID, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("snmp: invalid OID %q", s)
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("snmp: invalid OID %q: %w", s, err)
		}
		oid = append(oid, uint32(v))
	}
	if len(oid) < 2 {
		return nil, fmt.Errorf("snmp: OID %q needs at least two arcs", s)
	}
	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, fmt.Errorf("snmp: invalid OID %q: first arcs out of range", s)
	}
	return oid, nil
}

// String renders the OID in dotted-decimal form.
func (o OID) String() string {
	parts := make([]string, len(o))
	for i, arc := range o {
		parts[i] = strconv.FormatUint(uint64(arc), 10)
	}
	return strings.Join(parts, ".")
}

// Equal reports whether two OIDs are identical.
func (o OID) Equal(other OID) bool {
	if len(o) != len(other) {
		return false
	}
	for i := range o {
		if o[i] != other[i] {
			return false
		}
	}
	return true
}

// HasPrefix reports whether o starts with prefix (including equality).
func (o OID) HasPrefix(prefix OID) bool {
	if len(o) < len(prefix) {
		return false
	}
	for i := range prefix {
		if o[i] != prefix[i] {
			return false
		}
	}
	return true
}

// Compare orders OIDs lexicographically, arc by arc, as SNMP's GETNEXT
// ordering requires. Returns -1, 0 or 1.
func (o OID) Compare(other OID) int {
	for i := 0; i < len(o) && i < len(other); i++ {
		if o[i] < other[i] {
			return -1
		}
		if o[i] > other[i] {
			return 1
		}
	}
	switch {
	case len(o) < len(other):
		return -1
	case len(o) > len(other):
		return 1
	default:
		return 0
	}
}

// encode renders the OID's BER content bytes (without tag/length).
func (o OID) encode() ([]byte, error) {
	if len(o) < 2 {
		return nil, errBadOID
	}
	if o[0] > 2 || (o[0] < 2 && o[1] > 39) {
		return nil, errBadOID
	}
	if o[0] == 2 && o[1] > (1<<32-1)-80 {
		return nil, errBadOID // first subidentifier would overflow uint32
	}
	out := encodeBase128(40*o[0] + o[1])
	for _, arc := range o[2:] {
		out = append(out, encodeBase128(arc)...)
	}
	return out, nil
}

// wellKnownNames maps friendly MIB-II names to their full OIDs (scalars
// include the trailing .0 instance). Names are matched case-insensitively.
var wellKnownNames = map[string]string{
	"sysdescr":       "1.3.6.1.2.1.1.1.0",
	"sysobjectid":    "1.3.6.1.2.1.1.2.0",
	"sysuptime":      "1.3.6.1.2.1.1.3.0",
	"syscontact":     "1.3.6.1.2.1.1.4.0",
	"sysname":        "1.3.6.1.2.1.1.5.0",
	"syslocation":    "1.3.6.1.2.1.1.6.0",
	"sysservices":    "1.3.6.1.2.1.1.7.0",
	"ifnumber":       "1.3.6.1.2.1.2.1.0",
	"ifdescr":        "1.3.6.1.2.1.2.2.1.2",
	"iftype":         "1.3.6.1.2.1.2.2.1.3",
	"ifmtu":          "1.3.6.1.2.1.2.2.1.4",
	"ifspeed":        "1.3.6.1.2.1.2.2.1.5",
	"ifphysaddress":  "1.3.6.1.2.1.2.2.1.6",
	"ifadminstatus":  "1.3.6.1.2.1.2.2.1.7",
	"ifoperstatus":   "1.3.6.1.2.1.2.2.1.8",
	"ifinoctets":     "1.3.6.1.2.1.2.2.1.10",
	"ifoutoctets":    "1.3.6.1.2.1.2.2.1.16",
	"ipforwarding":   "1.3.6.1.2.1.4.1.0",
	"ipdefaultttl":   "1.3.6.1.2.1.4.2.0",
	"ipaddrtable":    "1.3.6.1.2.1.4.20",
	"tcpmaxconn":     "1.3.6.1.2.1.6.4.0",
	"tcpactiveopens": "1.3.6.1.2.1.6.5.0",
	"udpindatagrams": "1.3.6.1.2.1.7.1.0",
	"snmpinpkts":     "1.3.6.1.2.1.11.1.0",
	"snmpoutpkts":    "1.3.6.1.2.1.11.2.0",
	"system":         "1.3.6.1.2.1.1",
	"interfaces":     "1.3.6.1.2.1.2",
	"mib-2":          "1.3.6.1.2.1",
}

// wellKnownOIDs is the reverse lookup: dotted OID -> friendly name.
var wellKnownOIDs = func() map[string]string {
	m := make(map[string]string, len(wellKnownNames))
	for name, dotted := range wellKnownNames {
		m[dotted] = name
	}
	return m
}()

// ResolveOID turns user input into an OID. It accepts dotted-decimal
// ("1.3.6.1.2.1.1.1.0"), a well-known name ("sysDescr"), or a name with an
// instance suffix ("ifDescr.3").
func ResolveOID(s string) (OID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("snmp: empty OID")
	}
	lower := strings.ToLower(s)
	if dotted, ok := wellKnownNames[lower]; ok {
		return ParseOID(dotted)
	}
	// Name with an instance suffix, e.g. "ifDescr.3".
	if idx := strings.LastIndex(s, "."); idx > 0 {
		head, tail := s[:idx], s[idx+1:]
		if dotted, ok := wellKnownNames[strings.ToLower(head)]; ok {
			if _, err := strconv.ParseUint(tail, 10, 32); err == nil {
				return ParseOID(dotted + "." + tail)
			}
		}
	}
	return ParseOID(s)
}

// Name returns the friendly MIB-II name for an OID when one is known,
// otherwise the dotted-decimal form.
func (o OID) Name() string {
	if name, ok := wellKnownOIDs[o.String()]; ok {
		return name
	}
	return o.String()
}
