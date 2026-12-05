// Package snmp is a zero-dependency SNMPv2c client library.
//
// It implements the wire protocol from scratch: a BER (Basic Encoding Rules)
// codec, OID handling, SNMP message/PDU encoding, and a UDP client with
// retries, request-ID matching and subtree walking. Only SNMPv2c (community
// strings) is supported; SNMPv3's USM is deliberately out of scope.
package snmp

import (
	"errors"
	"fmt"
)

// SNMP version numbers as they appear on the wire.
const (
	Version1  = 0
	Version2c = 1
)

// PDU types (context-specific constructed tags).
const (
	pduGetRequest  = 0xA0
	pduGetNext     = 0xA1
	pduGetResponse = 0xA2
	pduSetRequest  = 0xA3
	pduGetBulk     = 0xA5
)

// ErrorStatus values defined by RFC 1905.
const (
	ErrNoError             = 0
	ErrTooBig              = 1
	ErrNoSuchName          = 2
	ErrBadValue            = 3
	ErrReadOnly            = 4
	ErrGenErr              = 5
	ErrNoAccess            = 6
	ErrWrongType           = 7
	ErrWrongLength         = 8
	ErrWrongEncoding       = 9
	ErrWrongValue          = 10
	ErrNoCreation          = 11
	ErrInconsistentValue   = 12
	ErrResourceUnavailable = 13
	ErrCommitFailed        = 14
	ErrUndoFailed          = 15
	ErrAuthorizationError  = 16
	ErrNotWritable         = 17
	ErrInconsistentName    = 18
)

var errStatusNames = map[int]string{
	ErrNoError:             "noError",
	ErrTooBig:              "tooBig",
	ErrNoSuchName:          "noSuchName",
	ErrBadValue:            "badValue",
	ErrReadOnly:            "readOnly",
	ErrGenErr:              "genErr",
	ErrNoAccess:            "noAccess",
	ErrWrongType:           "wrongType",
	ErrWrongLength:         "wrongLength",
	ErrWrongEncoding:       "wrongEncoding",
	ErrWrongValue:          "wrongValue",
	ErrNoCreation:          "noCreation",
	ErrInconsistentValue:   "inconsistentValue",
	ErrResourceUnavailable: "resourceUnavailable",
	ErrCommitFailed:        "commitFailed",
	ErrUndoFailed:          "undoFailed",
	ErrAuthorizationError:  "authorizationError",
	ErrNotWritable:         "notWritable",
	ErrInconsistentName:    "inconsistentName",
}

// ErrorStatusName returns the RFC name for an error-status code.
func ErrorStatusName(status int) string {
	if name, ok := errStatusNames[status]; ok {
		return name
	}
	return fmt.Sprintf("unknownError(%d)", status)
}

// SNMPError is returned when an agent answers with a non-zero error-status.
// Index is 1-based and points at the offending varbind; OID is that
// varbind's OID when the response carried one.
type SNMPError struct {
	Status int
	Index  int
	OID    OID
}

func (e *SNMPError) Error() string {
	if e.Index > 0 && len(e.OID) > 0 {
		return fmt.Sprintf("snmp: agent error %s (%d) at varbind %d (%s)",
			ErrorStatusName(e.Status), e.Status, e.Index, e.OID)
	}
	if e.Index > 0 {
		return fmt.Sprintf("snmp: agent error %s (%d) at varbind %d",
			ErrorStatusName(e.Status), e.Status, e.Index)
	}
	return fmt.Sprintf("snmp: agent error %s (%d)", ErrorStatusName(e.Status), e.Status)
}

// ErrTimeout is returned when no response arrives within Timeout after all
// retries. It wraps the underlying network timeout via errors.Is.
var ErrTimeout = errors.New("snmp: request timed out")
