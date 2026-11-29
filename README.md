firecore
========

firecore is a reusable Go library for firewall-style packet filtering. It provides stateless packet filtering against an ordered list of **rules** with `accept`/`drop` actions, per-rule packet and byte counters, a full trace of every rule a packet touched, and an independent connection-tracking package for new vs. established flows.

## Install

```sh
go get github.com/mazdakn/firecore
```

Requires Go 1.27.4+.

## Quick start

```go
package main

import (
	"fmt"

	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/packet"
	"github.com/mazdakn/firecore/proto"
)

func main() {
	allowHTTP, err := filter.NewRule(
		filter.WithName("allow-http"),
		filter.WithProto(proto.TCP),
		filter.WithDstPort(80),
		filter.WithAction(filter.Accept),
	)
	if err != nil {
		panic(err)
	}

	engine := filter.New()
	if err := engine.AddRule(allowHTTP); err != nil {
		panic(err)
	}

	pkt, err := packet.New(
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(12345),
		packet.WithDstPort(80),
	)
	if err != nil {
		panic(err)
	}

	result, err := engine.Evaluate(pkt)
	if err != nil {
		panic(err)
	}

	fmt.Println(result.Verdict) // Accept
}
```

## Packages

| Package | Purpose |
|---|---|
| `filter` | `Engine`, `Result`, `Rule`, `Action`, and the `With*` functional options used to build rules and match packets |
| `packet` | `Packet` — the metadata a rule matches against |
| `proto` | IP protocol numbers/names (tcp, udp, icmp, ...) |
| `port` | Port numbers, well-known names, and ranges |
| `set` | Named, reusable sets of IPs, ports, IP:port pairs, interfaces, and protocols |
| `conntrack` | Connection-state tracking (new vs. established) |
| `fabricate` | SOCKS5 and UDP proxy with Lua hooks (see [fabricate/README.md](fabricate/README.md)) |

## Testing

```sh
make test
```

Runs `go vet`, `golangci-lint`, and `go test -race -cover` across all packages. Filter tests are split between `package filter` (internal, e.g. `filter/filter_test.go`, `filter/rule_test.go`) and `package filter_test` (external, black-box tests named `*_ext_test.go`).

## License

`firecore` is released under the [Apache 2.0 License](LICENSE).
