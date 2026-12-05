# go-snmp-client

A zero-dependency SNMPv2c client library and CLI in Go. The BER codec, OID
handling, message/PDU encoding and the UDP client are all hand-rolled on the
standard library — no external SNMP packages.

## Why this exists

SNMP is still how most network gear, printers and UPSs expose their state,
and the protocol is a good fit for learning binary wire formats: BER TLV
encoding, base-128 OID arcs, request-ID matching over lossy UDP, and the
lexicographic ordering that makes `GETNEXT`/`WALK` work. This project
implements the client side of SNMPv2c (RFC 1905) completely enough to query
real agents, and includes a fake in-process agent so the whole client is
tested without any network hardware.

## Features

- **BER codec** — definite-form TLV encoding/decoding, minimal
  two's-complement integers, base-128 OIDs, long-form lengths; indefinite
  form is rejected rather than silently accepted.
- **Full SNMPv2c value set** — Integer, OctetString, OID, IpAddress,
  Counter32, Gauge32, TimeTicks, Opaque, Counter64, Null, plus the
  `noSuchObject` / `noSuchInstance` / `endOfMibView` exception values.
- **Operations** — `GET`, `GETNEXT`, `GETBULK`, `SET`, and `WALK`
  (repeated `GETNEXT` with subtree-boundary, non-advancing-OID and
  repetition guards).
- **UDP client** — per-attempt timeout, configurable retries, request-ID
  matching with stale-response rejection, concurrent-safe (requests are
  serialized under one lock).
- **MIB-II names** — `sysDescr`, `ifDescr.3`, `system`, `interfaces` and
  other common names resolve to OIDs, so `snmp get router sysDescr`
  just works.
- **CLI** — `snmpget`/`snmpwalk`-style text output plus `--json`.

## Quick start

```sh
# Build the CLI
go build -o snmp ./cmd/snmp

# Read a scalar (name or dotted OID both work)
./snmp get 192.168.1.1 sysDescr
# 1.3.6.1.2.1.1.1.0 = STRING: "Cisco IOS Software, ..."

# Walk the whole system subtree
./snmp walk 192.168.1.1 system

# Bulk-fetch an interface table, JSON output
./snmp --json bulk -n 0 -m 5 192.168.1.1 ifDescr

# Set a writable scalar (type prefix required)
./snmp set 192.168.1.1 sysContact=s:"ops@example.com" sysLocation=s:"Rack 4"
```

Set value types: `i` integer, `u` counter32, `s` string, `x` hex bytes,
`o` OID, `a` IPv4 address, `t` timeticks, `g` gauge32, `c` counter64,
`n` null. The type prefix may be omitted for strings.

## Library usage

```go
client := snmp.New("192.168.1.1") // port defaults to 161
client.Community = "public"
client.Timeout = 5 * time.Second
client.Retries = 1
defer client.Close()

ctx := context.Background()

// GET
vbs, err := client.Get(ctx, mustOID("1.3.6.1.2.1.1.1.0"))
fmt.Println(vbs[0].Value) // "Cisco IOS Software, ..."

// WALK a subtree
err = client.Walk(ctx, mustOID("1.3.6.1.2.1.2.2.1.2"), func(vb snmp.VarBind) bool {
    fmt.Printf("%s = %s\n", vb.OID, vb.Value)
    return true // return false to stop early
})

// GETBULK: 0 non-repeaters, 10 repetitions
vbs, err = client.GetBulk(ctx, 0, 10, mustOID("1.3.6.1.2.1.2.2.1.10"))

// SET
_, err = client.Set(ctx, snmp.VarBind{
    OID:   mustOID("1.3.6.1.2.1.1.4.0"),
    Value: snmp.StringValue("ops@example.com"),
})
```

Agent-side failures surface as `*snmp.SNMPError` (error-status, 1-based
error-index and the offending OID); a silent agent surfaces as
`snmp.ErrTimeout` after all retries.

## Design decisions

1. **Zero dependencies.** SNMP's wire format is small enough to implement
   correctly by hand, and doing so is the point: the BER codec is ~200
   lines and fully covered by known-vector tests.
2. **SNMPv2c only.** SNMPv3's User-based Security Model (auth/priv,
   engine-ID discovery, timeliness windows) is a separate protocol-sized
   problem; community strings cover the lab and home-network use cases
   this client targets.
3. **One UDP socket, serialized requests.** SNMP has no multiplexing:
   the only way to match a response is its request-ID, and concurrent
   requests on one socket invite exactly the misattribution bugs that
   make clients flaky. Serialization trades a little throughput for
   correctness; bulk operations cover the throughput need.
4. **Strict decoding.** Truncated input, indefinite lengths, trailing
   bytes and unknown tags are errors, not best-effort guesses — a client
   that silently accepts malformed packets hides agent bugs.
5. **Walk guards.** A walk stops at the subtree boundary, on
   `endOfMibView`, and errors out on a non-advancing or repeated OID, so
   a misbehaving agent can never spin the client forever.

## Project layout

```
snmp/           library: ber.go, oid.go, value.go, pdu.go, client.go
cmd/snmp/       CLI (get / walk / bulk / set)
```

## Testing

```sh
go test -race ./...
```

The suite includes BER known-vector tests (including the textbook
`1.3.6.1.2.1.1.1.0` encoding), OID round trips, value round trips, and
client integration tests against a fake in-process agent: GET/SET,
unknown-OID errors, walk termination, GetBulk semantics, timeout,
retry-after-drop, request-ID mismatch rejection, and concurrent use.

## Limitations

- SNMPv2c only — no SNMPv1 traps, no SNMPv3.
- No MIB file parsing; only the built-in MIB-II names resolve.
- No trap/inform listener (client side only).
