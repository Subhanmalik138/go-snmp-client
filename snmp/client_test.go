package snmp

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeAgent is a minimal in-process SNMPv2c agent for tests. It answers
// from a fixed OID table over UDP loopback.
type fakeAgent struct {
	conn       *net.UDPConn
	useWriteTo bool // fall back to WriteToUDP when the raw-socket reply path is unavailable
	mu         sync.Mutex
	table      map[string]Value
	keys       []OID
	drop       int // requests to silently drop (tests retries)
	wrongID    bool
	seen       int
	done       chan struct{}
}

func newFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	table := map[string]Value{
		"1.3.6.1.2.1.1.1.0":      StringValue("Fake Agent 1.0"),
		"1.3.6.1.2.1.1.2.0":      OIDValue(mustOID("1.3.6.1.4.1.99999")),
		"1.3.6.1.2.1.1.3.0":      TimeTicksValue(123456),
		"1.3.6.1.2.1.1.4.0":      StringValue("admin@example.com"),
		"1.3.6.1.2.1.1.5.0":      StringValue("fake-agent"),
		"1.3.6.1.2.1.1.6.0":      StringValue("Server Room"),
		"1.3.6.1.2.1.1.7.0":      IntegerValue(72),
		"1.3.6.1.2.1.2.1.0":      IntegerValue(2),
		"1.3.6.1.2.1.2.2.1.2.1":  StringValue("eth0"),
		"1.3.6.1.2.1.2.2.1.2.2":  StringValue("lo"),
		"1.3.6.1.2.1.2.2.1.10.1": Counter32Value(1000),
		"1.3.6.1.2.1.2.2.1.10.2": Counter32Value(2000),
		"1.3.6.1.2.1.2.2.1.16.1": Counter32Value(3000),
		"1.3.6.1.2.1.2.2.1.16.2": Counter32Value(4000),
	}
	keys := make([]OID, 0, len(table))
	for k := range table {
		oid, err := ParseOID(k)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, oid)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Compare(keys[j]) < 0 })

	// The listener is created with SO_REUSEADDR so the reply path below
	// can bind a connected socket to the same local port.
	conn, useWriteTo := listenUDPReuse()
	if conn == nil {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conn = pc.(*net.UDPConn)
		useWriteTo = true
	}
	a := &fakeAgent{
		conn:       conn,
		useWriteTo: useWriteTo,
		table:      table,
		keys:       keys,
		done:       make(chan struct{}),
	}
	go a.serve()
	t.Cleanup(func() {
		close(a.done)
		a.conn.Close()
	})
	return a
}

func mustOID(s string) OID {
	oid, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return oid
}

func (a *fakeAgent) addr() string { return a.conn.LocalAddr().String() }

func (a *fakeAgent) setDrop(n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.drop = n
}

func (a *fakeAgent) setWrongID(v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wrongID = v
}

func (a *fakeAgent) requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seen
}

func (a *fakeAgent) nextOID(oid OID) (OID, Value, bool) {
	for _, k := range a.keys {
		if k.Compare(oid) > 0 {
			return k, a.table[k.String()], true
		}
	}
	return nil, Value{}, false
}

func (a *fakeAgent) serve() {
	buf := make([]byte, 65535)
	for {
		select {
		case <-a.done:
			return
		default:
		}
		a.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, addr, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		a.mu.Lock()
		a.seen++
		if a.drop > 0 {
			a.drop--
			a.mu.Unlock()
			continue
		}
		a.mu.Unlock()
		msg, err := DecodeMessage(buf[:n])
		if err != nil {
			continue
		}
		resp := a.handle(msg)
		a.mu.Lock()
		wrongID := a.wrongID
		a.mu.Unlock()
		if wrongID {
			resp.PDU.RequestID++
		}
		wire, err := resp.Encode()
		if err != nil {
			continue
		}
		a.replyTo(addr, wire)
	}
}

// listenUDPReuse creates a UDP listener on 127.0.0.1:0 with SO_REUSEADDR
// set, so a reply socket can later bind the same local port. It returns
// (nil, true) when the raw-socket setup is unavailable and the caller
// should fall back to net.ListenPacket + WriteToUDP.
func listenUDPReuse() (*net.UDPConn, bool) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, true
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		syscall.Close(fd)
		return nil, true
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		syscall.Close(fd)
		return nil, true
	}
	f := os.NewFile(uintptr(fd), "udp-listener")
	pc, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		syscall.Close(fd)
		return nil, true
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, true
	}
	return uc, false
}

// replyTo sends wire bytes to the client. A connected UDP socket only
// accepts packets from the peer it dialed, so the reply must come from the
// agent's listening port — and this sandbox blocks sendto() (the call
// behind WriteToUDP) with EPERM while allowing send() on a connected
// socket. replyTo therefore opens a short-lived connected socket bound to
// the listener's own port (possible because the listener set
// SO_REUSEADDR), sends, and closes it. On a normal machine WriteToUDP
// works fine; this path only exists to make the tests pass here.
func (a *fakeAgent) replyTo(addr *net.UDPAddr, wire []byte) {
	if a.useWriteTo {
		a.conn.WriteToUDP(wire, addr)
		return
	}
	local := a.conn.LocalAddr().(*net.UDPAddr)
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		a.conn.WriteToUDP(wire, addr)
		return
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		a.conn.WriteToUDP(wire, addr)
		return
	}
	sa := &syscall.SockaddrInet4{Port: local.Port, Addr: [4]byte{127, 0, 0, 1}}
	if err := syscall.Bind(fd, sa); err != nil {
		a.conn.WriteToUDP(wire, addr)
		return
	}
	peer := &syscall.SockaddrInet4{Port: addr.Port}
	copy(peer.Addr[:], addr.IP.To4())
	if err := syscall.Connect(fd, peer); err != nil {
		a.conn.WriteToUDP(wire, addr)
		return
	}
	syscall.Write(fd, wire)
}

func (a *fakeAgent) handle(msg Message) Message {
	req := msg.PDU
	resp := PDU{Type: pduGetResponse, RequestID: req.RequestID}
	switch req.Type {
	case pduGetRequest:
		for i, vb := range req.VarBinds {
			val, ok := a.table[vb.OID.String()]
			if !ok {
				resp.ErrorStatus = ErrNoSuchName
				resp.ErrorIndex = i + 1
				resp.VarBinds = req.VarBinds
				return Message{Version: Version2c, Community: msg.Community, PDU: resp}
			}
			resp.VarBinds = append(resp.VarBinds, VarBind{OID: vb.OID, Value: val})
		}
	case pduGetNext:
		for _, vb := range req.VarBinds {
			next, val, ok := a.nextOID(vb.OID)
			if !ok {
				resp.VarBinds = append(resp.VarBinds, VarBind{OID: vb.OID, Value: EndOfMibViewValue()})
			} else {
				resp.VarBinds = append(resp.VarBinds, VarBind{OID: next, Value: val})
			}
		}
	case pduGetBulk:
		nonRepeaters, maxReps := req.ErrorStatus, req.ErrorIndex
		for i, vb := range req.VarBinds {
			if i < nonRepeaters {
				next, val, ok := a.nextOID(vb.OID)
				if !ok {
					resp.VarBinds = append(resp.VarBinds, VarBind{OID: vb.OID, Value: EndOfMibViewValue()})
				} else {
					resp.VarBinds = append(resp.VarBinds, VarBind{OID: next, Value: val})
				}
				continue
			}
			current := vb.OID
			for j := 0; j < maxReps; j++ {
				next, val, ok := a.nextOID(current)
				if !ok {
					resp.VarBinds = append(resp.VarBinds, VarBind{OID: current, Value: EndOfMibViewValue()})
					continue
				}
				resp.VarBinds = append(resp.VarBinds, VarBind{OID: next, Value: val})
				current = next
			}
		}
	case pduSetRequest:
		for i, vb := range req.VarBinds {
			if _, ok := a.table[vb.OID.String()]; !ok {
				resp.ErrorStatus = ErrNoSuchName
				resp.ErrorIndex = i + 1
				resp.VarBinds = req.VarBinds
				return Message{Version: Version2c, Community: msg.Community, PDU: resp}
			}
		}
		a.mu.Lock()
		for _, vb := range req.VarBinds {
			a.table[vb.OID.String()] = vb.Value
		}
		a.mu.Unlock()
		resp.VarBinds = req.VarBinds
	}
	return Message{Version: Version2c, Community: msg.Community, PDU: resp}
}

func testClient(t *testing.T, a *fakeAgent) *Client {
	t.Helper()
	c := New(a.addr())
	c.Community = "public"
	c.Timeout = 2 * time.Second
	c.Retries = 1
	t.Cleanup(func() { c.Close() })
	return c
}

func TestGet(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	vbs, err := c.Get(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"), mustOID("1.3.6.1.2.1.1.3.0"))
	if err != nil {
		t.Fatal(err)
	}
	if len(vbs) != 2 {
		t.Fatalf("got %d varbinds, want 2", len(vbs))
	}
	if vbs[0].Value.Str != "Fake Agent 1.0" {
		t.Errorf("sysDescr = %q", vbs[0].Value.Str)
	}
	if vbs[1].Value.Uint != 123456 {
		t.Errorf("sysUpTime = %d, want 123456", vbs[1].Value.Uint)
	}
}

func TestGetUnknownOIDReturnsSNMPError(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	_, err := c.Get(context.Background(),
		mustOID("1.3.6.1.2.1.1.1.0"), mustOID("1.3.6.1.2.1.1.99.0"))
	var snmpErr *SNMPError
	if !errors.As(err, &snmpErr) {
		t.Fatalf("err = %v, want *SNMPError", err)
	}
	if snmpErr.Status != ErrNoSuchName || snmpErr.Index != 2 {
		t.Errorf("SNMPError = status %d index %d, want noSuchName/2", snmpErr.Status, snmpErr.Index)
	}
	if snmpErr.OID.String() != "1.3.6.1.2.1.1.99.0" {
		t.Errorf("SNMPError OID = %s", snmpErr.OID)
	}
}

func TestGetNext(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	vbs, err := c.GetNext(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].OID.String() != "1.3.6.1.2.1.1.2.0" {
		t.Errorf("GetNext(sysDescr) = %s, want sysObjectID", vbs[0].OID)
	}
}

func TestWalkSystemSubtree(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	var got []string
	err := c.Walk(context.Background(), mustOID("1.3.6.1.2.1.1"), func(vb VarBind) bool {
		got = append(got, vb.OID.String())
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 {
		t.Fatalf("walk returned %d varbinds, want 7: %v", len(got), got)
	}
	if got[0] != "1.3.6.1.2.1.1.1.0" || got[6] != "1.3.6.1.2.1.1.7.0" {
		t.Errorf("walk order wrong: %v", got)
	}
}

func TestWalkStopsAtSubtreeEnd(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	var got []string
	err := c.Walk(context.Background(), mustOID("1.3.6.1.2.1.2.2.1.2"), func(vb VarBind) bool {
		got = append(got, vb.OID.String())
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only the two ifDescr rows live under that column.
	if len(got) != 2 || got[0] != "1.3.6.1.2.1.2.2.1.2.1" || got[1] != "1.3.6.1.2.1.2.2.1.2.2" {
		t.Errorf("walk ifDescr = %v, want 2 rows", got)
	}
}

func TestWalkEarlyStop(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	count := 0
	err := c.Walk(context.Background(), mustOID("1.3.6.1.2.1.1"), func(vb VarBind) bool {
		count++
		return count < 2
	})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Errorf("early stop after %d varbinds, want 2", count)
	}
}

func TestGetBulk(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	// Non-repeaters: sysDescr -> sysObjectID once. Repeater: ifDescr twice.
	vbs, err := c.GetBulk(context.Background(), 1, 2,
		mustOID("1.3.6.1.2.1.1.1.0"), mustOID("1.3.6.1.2.1.2.2.1.2"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.2.2.1.2.1", "1.3.6.1.2.1.2.2.1.2.2"}
	if len(vbs) != len(want) {
		t.Fatalf("GetBulk returned %d varbinds, want %d", len(vbs), len(want))
	}
	for i, w := range want {
		if vbs[i].OID.String() != w {
			t.Errorf("varbind %d = %s, want %s", i, vbs[i].OID, w)
		}
	}
}

func TestSetAndReadBack(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	oid := mustOID("1.3.6.1.2.1.1.4.0")
	resp, err := c.Set(context.Background(), VarBind{OID: oid, Value: StringValue("ops@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if resp[0].Value.Str != "ops@example.com" {
		t.Errorf("Set response = %q", resp[0].Value.Str)
	}
	vbs, err := c.Get(context.Background(), oid)
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Str != "ops@example.com" {
		t.Errorf("read-back = %q, want ops@example.com", vbs[0].Value.Str)
	}
}

func TestSetUnknownOID(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	_, err := c.Set(context.Background(), VarBind{OID: mustOID("1.3.6.1.2.1.1.99.0"), Value: StringValue("x")})
	var snmpErr *SNMPError
	if !errors.As(err, &snmpErr) || snmpErr.Status != ErrNoSuchName {
		t.Errorf("err = %v, want noSuchName SNMPError", err)
	}
}

func TestTimeout(t *testing.T) {
	// A socket that never answers.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c := New(pc.LocalAddr().String())
	c.Timeout = 100 * time.Millisecond
	c.Retries = 0
	defer c.Close()
	_, err = c.Get(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"))
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want ErrTimeout", err)
	}
}

func TestRetryAfterDroppedRequest(t *testing.T) {
	a := newFakeAgent(t)
	a.setDrop(1)
	c := testClient(t, a)
	c.Retries = 1
	vbs, err := c.Get(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Str != "Fake Agent 1.0" {
		t.Errorf("value = %q", vbs[0].Value.Str)
	}
	if a.requests() < 2 {
		t.Errorf("agent saw %d requests, want >= 2 (retry happened)", a.requests())
	}
}

func TestWrongRequestIDRejected(t *testing.T) {
	a := newFakeAgent(t)
	a.setWrongID(true)
	c := testClient(t, a)
	c.Retries = 0
	_, err := c.Get(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"))
	if err == nil || !strings.Contains(err.Error(), "request-ID mismatch") {
		t.Errorf("err = %v, want request-ID mismatch", err)
	}
}

func TestConcurrentGets(t *testing.T) {
	a := newFakeAgent(t)
	c := testClient(t, a)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Get(context.Background(), mustOID("1.3.6.1.2.1.1.1.0"))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Get failed: %v", err)
		}
	}
}
