package snmp

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"
)

// Default SNMP/UDP port.
const DefaultPort = 161

// Client is an SNMPv2c client speaking to one agent over UDP.
//
// A Client is safe for concurrent use: requests are serialized so that
// responses can be matched to request-IDs unambiguously, and the request-ID
// counter is guarded by the same lock.
type Client struct {
	// Target is "host" or "host:port"; the port defaults to 161.
	Target string
	// Community is the SNMPv2c community string ("public" by default).
	Community string
	// Timeout bounds a single attempt (not the whole retry sequence).
	Timeout time.Duration
	// Retries is the number of extra attempts after the first (default 1,
	// i.e. up to 2 sends). SNMP over UDP is lossy by design, so at least
	// one retry is the sane default.
	Retries int

	mu     sync.Mutex
	conn   *net.UDPConn
	nextID int32
	closed bool
}

// New creates a Client with sane defaults: community "public", 5s timeout,
// 1 retry.
func New(target string) *Client {
	return &Client{
		Target:    target,
		Community: "public",
		Timeout:   5 * time.Second,
		Retries:   1,
		nextID:    rand.Int31(),
	}
}

// Close releases the underlying UDP connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *Client) targetAddr() (string, error) {
	host, port, err := net.SplitHostPort(c.Target)
	if err != nil {
		// No port given: treat the whole target as a host on the default port.
		if addrErr, ok := err.(*net.AddrError); ok && addrErr.Err == "missing port in address" {
			return net.JoinHostPort(c.Target, fmt.Sprint(DefaultPort)), nil
		}
		return "", fmt.Errorf("snmp: invalid target %q: %w", c.Target, err)
	}
	if port == "" {
		return net.JoinHostPort(host, fmt.Sprint(DefaultPort)), nil
	}
	return c.Target, nil
}

func (c *Client) dial() error {
	if c.conn != nil {
		return nil
	}
	addr, err := c.targetAddr()
	if err != nil {
		return err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("snmp: cannot resolve %q: %w", addr, err)
	}
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return fmt.Errorf("snmp: cannot dial %q: %w", addr, err)
	}
	c.conn = conn
	return nil
}

// exchange sends one PDU and returns the response PDU, retrying on timeout
// or on a response whose request-ID does not match. A non-zero error-status
// in the response is returned as *SNMPError.
func (c *Client) exchange(ctx context.Context, req PDU) (PDU, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return PDU{}, fmt.Errorf("snmp: client is closed")
	}
	if err := c.dial(); err != nil {
		return PDU{}, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	retries := c.Retries
	if retries < 0 {
		retries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return PDU{}, err
		}
		c.nextID++
		req.RequestID = c.nextID
		msg := Message{Version: Version2c, Community: c.Community, PDU: req}
		wire, err := msg.Encode()
		if err != nil {
			return PDU{}, err
		}
		deadline := time.Now().Add(timeout)
		if err := c.conn.SetWriteDeadline(deadline); err != nil {
			return PDU{}, err
		}
		if _, err := c.conn.Write(wire); err != nil {
			lastErr = err
			continue
		}
		if err := c.conn.SetReadDeadline(deadline); err != nil {
			return PDU{}, err
		}
		buf := make([]byte, 65535)
		n, err := c.conn.Read(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				lastErr = fmt.Errorf("%w: no response from %s after %d attempt(s)", ErrTimeout, c.Target, attempt+1)
				continue
			}
			return PDU{}, fmt.Errorf("snmp: read error: %w", err)
		}
		resp, err := DecodeMessage(buf[:n])
		if err != nil {
			lastErr = fmt.Errorf("snmp: malformed response: %w", err)
			continue
		}
		if resp.Version != Version2c {
			lastErr = fmt.Errorf("snmp: unexpected response version %d", resp.Version)
			continue
		}
		if resp.PDU.RequestID != req.RequestID {
			// A stale or foreign response: ignore it and retry.
			lastErr = fmt.Errorf("snmp: request-ID mismatch (want %d, got %d)", req.RequestID, resp.PDU.RequestID)
			continue
		}
		if resp.PDU.ErrorStatus != 0 {
			snmpErr := &SNMPError{Status: resp.PDU.ErrorStatus, Index: resp.PDU.ErrorIndex}
			if idx := resp.PDU.ErrorIndex; idx >= 1 && idx <= len(resp.PDU.VarBinds) {
				snmpErr.OID = resp.PDU.VarBinds[idx-1].OID
			}
			return PDU{}, snmpErr
		}
		return resp.PDU, nil
	}
	if lastErr != nil {
		return PDU{}, lastErr
	}
	return PDU{}, ErrTimeout
}

// Get fetches the current value of each OID.
func (c *Client) Get(ctx context.Context, oids ...OID) ([]VarBind, error) {
	if len(oids) == 0 {
		return nil, fmt.Errorf("snmp: Get needs at least one OID")
	}
	vbs := make([]VarBind, len(oids))
	for i, oid := range oids {
		vbs[i] = VarBind{OID: oid, Value: NullValue()}
	}
	resp, err := c.exchange(ctx, PDU{Type: pduGetRequest, VarBinds: vbs})
	if err != nil {
		return nil, err
	}
	if len(resp.VarBinds) != len(oids) {
		return nil, fmt.Errorf("snmp: response has %d varbinds, want %d", len(resp.VarBinds), len(oids))
	}
	return resp.VarBinds, nil
}

// GetNext fetches the lexicographically next varbind for each OID.
func (c *Client) GetNext(ctx context.Context, oids ...OID) ([]VarBind, error) {
	if len(oids) == 0 {
		return nil, fmt.Errorf("snmp: GetNext needs at least one OID")
	}
	vbs := make([]VarBind, len(oids))
	for i, oid := range oids {
		vbs[i] = VarBind{OID: oid, Value: NullValue()}
	}
	resp, err := c.exchange(ctx, PDU{Type: pduGetNext, VarBinds: vbs})
	if err != nil {
		return nil, err
	}
	if len(resp.VarBinds) != len(oids) {
		return nil, fmt.Errorf("snmp: response has %d varbinds, want %d", len(resp.VarBinds), len(oids))
	}
	return resp.VarBinds, nil
}

// Set writes values to the agent. Each varbind carries the value to set.
func (c *Client) Set(ctx context.Context, vbs ...VarBind) ([]VarBind, error) {
	if len(vbs) == 0 {
		return nil, fmt.Errorf("snmp: Set needs at least one varbind")
	}
	resp, err := c.exchange(ctx, PDU{Type: pduSetRequest, VarBinds: vbs})
	if err != nil {
		return nil, err
	}
	if len(resp.VarBinds) != len(vbs) {
		return nil, fmt.Errorf("snmp: response has %d varbinds, want %d", len(resp.VarBinds), len(vbs))
	}
	return resp.VarBinds, nil
}

// GetBulk fetches many varbinds at once. The first nonRepeaters OIDs behave
// like GetNext (one successor each); the remaining OIDs are each iterated
// maxRepetitions times. The response is a flat list, grouped per OID.
func (c *Client) GetBulk(ctx context.Context, nonRepeaters, maxRepetitions int, oids ...OID) ([]VarBind, error) {
	if len(oids) == 0 {
		return nil, fmt.Errorf("snmp: GetBulk needs at least one OID")
	}
	if nonRepeaters < 0 || nonRepeaters > len(oids) {
		return nil, fmt.Errorf("snmp: nonRepeaters %d out of range for %d OIDs", nonRepeaters, len(oids))
	}
	if maxRepetitions < 0 {
		return nil, fmt.Errorf("snmp: maxRepetitions must be >= 0")
	}
	vbs := make([]VarBind, len(oids))
	for i, oid := range oids {
		vbs[i] = VarBind{OID: oid, Value: NullValue()}
	}
	resp, err := c.exchange(ctx, PDU{
		Type:        pduGetBulk,
		ErrorStatus: nonRepeaters,
		ErrorIndex:  maxRepetitions,
		VarBinds:    vbs,
	})
	if err != nil {
		return nil, err
	}
	return resp.VarBinds, nil
}

// WalkFn is called for each varbind found by Walk. Returning false stops
// the walk early.
type WalkFn func(vb VarBind) bool

// Walk iterates a subtree with repeated GetNext calls, starting at root
// (the root itself is not reported). It stops at the end of the subtree,
// on an endOfMibView exception, on an error, or when fn returns false.
// A runaway agent that returns the same OID forever is detected and
// reported as an error.
func (c *Client) Walk(ctx context.Context, root OID, fn WalkFn) error {
	if len(root) == 0 {
		return fmt.Errorf("snmp: Walk needs a root OID")
	}
	current := root
	seen := make(map[string]struct{})
	for i := 0; i < 100000; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		vbs, err := c.GetNext(ctx, current)
		if err != nil {
			return err
		}
		if len(vbs) == 0 {
			return fmt.Errorf("snmp: empty GetNext response while walking %s", root)
		}
		vb := vbs[0]
		if vb.Value.Type == TypeEndOfMibView || !vb.OID.HasPrefix(root) {
			return nil
		}
		if vb.OID.Compare(current) <= 0 {
			return fmt.Errorf("snmp: agent returned non-advancing OID %s while walking %s", vb.OID, root)
		}
		key := vb.OID.String()
		if _, dup := seen[key]; dup {
			return fmt.Errorf("snmp: agent repeated OID %s while walking %s", vb.OID, root)
		}
		seen[key] = struct{}{}
		if !fn(vb) {
			return nil
		}
		current = vb.OID
	}
	return fmt.Errorf("snmp: walk of %s exceeded 100000 varbinds", root)
}
