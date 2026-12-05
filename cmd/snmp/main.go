// Command snmp is a small SNMPv2c client in the spirit of net-snmp's
// snmpget/snmpwalk: it queries agents over UDP using only the standard
// library.
//
// Usage:
//
//	snmp [flags] get  <host> <oid>...
//	snmp [flags] walk <host> <oid>
//	snmp [flags] bulk <host> <oid>...
//	snmp [flags] set  <host> <oid>=<type>:<value>...
//
// OIDs may be dotted-decimal ("1.3.6.1.2.1.1.1.0") or a well-known MIB-II
// name ("sysDescr", "ifDescr.3"). Set value types: i (integer), u (uint32),
// s (string), x (hex bytes), o (OID), a (IPv4 address), t (timeticks),
// g (gauge32), c (counter64), n (null).
//
// Flags:
//
//	-c community   SNMP community string (default "public")
//	-p port        UDP port (default 161)
//	-t timeout     per-attempt timeout (default 5s)
//	-r retries     retries after the first attempt (default 1)
//	-n nonRepeaters  GetBulk non-repeaters (default 0)
//	-m maxRepetitions GetBulk max-repetitions (default 10)
//	--json         emit JSON instead of snmpget-style text
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Subhanmalik138/go-snmp-client/snmp"
)

const usage = `snmp — zero-dependency SNMPv2c client

Usage:
  snmp [flags] get  <host> <oid>...
  snmp [flags] walk <host> <oid>
  snmp [flags] bulk <host> <oid>...
  snmp [flags] set  <host> <oid>=<type>:<value>...

OIDs may be dotted-decimal ("1.3.6.1.2.1.1.1.0") or a MIB-II name
("sysDescr", "ifDescr.3"). Set value types: i, u, s, x, o, a, t, g, c, n.

Flags:
  -c community       SNMP community string (default "public")
  -p port            UDP port (default 161)
  -t timeout         per-attempt timeout (default 5s)
  -r retries         retries after the first attempt (default 1)
  -n nonRepeaters    GetBulk non-repeaters (default 0)
  -m maxRepetitions  GetBulk max-repetitions (default 10)
  --json             emit JSON instead of snmpget-style text
`

type options struct {
	community      string
	port           int
	timeout        time.Duration
	retries        int
	nonRepeaters   int
	maxRepetitions int
	json           bool
}

type jsonVarBind struct {
	OID   string `json:"oid"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func main() {
	fs := flag.NewFlagSet("snmp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	opts := options{}
	fs.StringVar(&opts.community, "c", "public", "SNMP community string")
	fs.IntVar(&opts.port, "p", snmp.DefaultPort, "UDP port")
	fs.DurationVar(&opts.timeout, "t", 5*time.Second, "per-attempt timeout")
	fs.IntVar(&opts.retries, "r", 1, "retries after the first attempt")
	fs.IntVar(&opts.nonRepeaters, "n", 0, "GetBulk non-repeaters")
	fs.IntVar(&opts.maxRepetitions, "m", 10, "GetBulk max-repetitions")
	fs.BoolVar(&opts.json, "json", false, "emit JSON")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}
	args := fs.Args()
	if len(args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}
	cmd, host, rest := args[0], args[1], args[2:]

	client := snmp.New(targetWithPort(host, opts.port))
	client.Community = opts.community
	client.Timeout = opts.timeout
	client.Retries = opts.retries
	defer client.Close()

	ctx := context.Background()
	var code int
	switch cmd {
	case "get":
		code = runGet(ctx, client, opts, rest)
	case "walk":
		code = runWalk(ctx, client, opts, rest)
	case "bulk":
		code = runBulk(ctx, client, opts, rest)
	case "set":
		code = runSet(ctx, client, opts, rest)
	default:
		fmt.Fprintf(os.Stderr, "snmp: unknown command %q\n\n%s", cmd, usage)
		code = 1
	}
	os.Exit(code)
}

func targetWithPort(host string, port int) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func resolveOIDs(args []string) ([]snmp.OID, error) {
	oids := make([]snmp.OID, 0, len(args))
	for _, a := range args {
		oid, err := snmp.ResolveOID(a)
		if err != nil {
			return nil, err
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

func emit(opts options, vbs []snmp.VarBind) {
	if opts.json {
		out := make([]jsonVarBind, len(vbs))
		for i, vb := range vbs {
			out[i] = jsonVarBind{OID: vb.OID.String(), Type: vb.Value.TypeName(), Value: vb.Value.String()}
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(data))
		return
	}
	for _, vb := range vbs {
		if vb.Value.IsException() {
			fmt.Printf("%s = %s\n", vb.OID, vb.Value.TypeName())
			continue
		}
		fmt.Printf("%s = %s: %s\n", vb.OID, vb.Value.TypeName(), vb.Value)
	}
}

func runGet(ctx context.Context, client *snmp.Client, opts options, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "snmp: get needs at least one OID")
		return 1
	}
	oids, err := resolveOIDs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 1
	}
	vbs, err := client.Get(ctx, oids...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 2
	}
	emit(opts, vbs)
	return 0
}

func runWalk(ctx context.Context, client *snmp.Client, opts options, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "snmp: walk needs exactly one root OID")
		return 1
	}
	root, err := snmp.ResolveOID(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 1
	}
	var vbs []snmp.VarBind
	err = client.Walk(ctx, root, func(vb snmp.VarBind) bool {
		vbs = append(vbs, vb)
		return true
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 2
	}
	emit(opts, vbs)
	return 0
}

func runBulk(ctx context.Context, client *snmp.Client, opts options, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "snmp: bulk needs at least one OID")
		return 1
	}
	oids, err := resolveOIDs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 1
	}
	vbs, err := client.GetBulk(ctx, opts.nonRepeaters, opts.maxRepetitions, oids...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 2
	}
	emit(opts, vbs)
	return 0
}

// parseSetSpec parses "oid=type:value" into a varbind. The type prefix may
// be omitted, in which case the value is treated as a string.
func parseSetSpec(spec string) (snmp.VarBind, error) {
	eq := strings.Index(spec, "=")
	if eq <= 0 {
		return snmp.VarBind{}, fmt.Errorf("invalid set spec %q: want oid=type:value", spec)
	}
	oid, err := snmp.ResolveOID(spec[:eq])
	if err != nil {
		return snmp.VarBind{}, err
	}
	raw := spec[eq+1:]
	val, err := parseSetValue(raw)
	if err != nil {
		return snmp.VarBind{}, fmt.Errorf("invalid value in %q: %w", spec, err)
	}
	return snmp.VarBind{OID: oid, Value: val}, nil
}

func parseSetValue(raw string) (snmp.Value, error) {
	typ, val := "s", raw
	if len(raw) >= 2 && raw[1] == ':' {
		typ, val = raw[:1], raw[2:]
	}
	switch typ {
	case "i":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.IntegerValue(n), nil
	case "u":
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.Counter32Value(uint32(n)), nil
	case "s":
		return snmp.StringValue(val), nil
	case "x":
		b, err := parseHex(val)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.BytesValue(b), nil
	case "o":
		oid, err := snmp.ResolveOID(val)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.OIDValue(oid), nil
	case "a":
		ip := net.ParseIP(val)
		if ip == nil {
			return snmp.Value{}, fmt.Errorf("invalid IP address %q", val)
		}
		return snmp.IPValue(ip), nil
	case "t":
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.TimeTicksValue(uint32(n)), nil
	case "g":
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.Gauge32Value(uint32(n)), nil
	case "c":
		n, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.Counter64Value(n), nil
	case "n":
		return snmp.NullValue(), nil
	default:
		return snmp.Value{}, fmt.Errorf("unknown value type %q (want i, u, s, x, o, a, t, g, c or n)", typ)
	}
}

func parseHex(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, ":", "")
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("hex value must have an even number of digits")
	}
	out := make([]byte, 0, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		n, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(n))
	}
	return out, nil
}

func runSet(ctx context.Context, client *snmp.Client, opts options, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "snmp: set needs at least one oid=type:value assignment")
		return 1
	}
	vbs := make([]snmp.VarBind, 0, len(args))
	for _, a := range args {
		vb, err := parseSetSpec(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "snmp:", err)
			return 1
		}
		vbs = append(vbs, vb)
	}
	resp, err := client.Set(ctx, vbs...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmp:", err)
		return 2
	}
	emit(opts, resp)
	return 0
}
