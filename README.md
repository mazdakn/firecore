# firecore

**firecore** is a standalone, zero-dependency Go packet-filtering and abstract firewall policy evaluation engine with a JSON Standard IR (`v1`), label selectors, named sets, lock-free dynamic updates, and structured tracing.

## Architecture

- **Standard IR (`v1`)**: `Engine` → ordered `Tier`s → scoped `Policy` objects (`Direction` + label `Selector`) → sequential `Rule`s (`accept`, `drop`, `pass`, `log`).
- **Abstract Firewall Semantics**: Models tiered policies with `selected_only` vs `always` isolation defaults (e.g., Calico and Kubernetes NetworkPolicy semantics) as well as flat zero-allocation data-plane rule lists.
- **Matchers & Named Sets**: `IPSet` (with `except` CIDR exclusions), `PortSet` (exact ports and ranges), `IPPortSet`, `IfaceSet`, `selector` label expressions (`all()`, `has()`, `==`, `!=`, `in`, `not in`, `&&`, `||`, `!`), L3/L4 header flags, flow state/direction, `Meta`/`FlowMeta`, and RE2 `Payload` regex.
- **Lock-Free Runtime**: Immutable compiled `Engine` and `SetSnapshot` with `Store` (`atomic.Pointer`) for live set updates without rule recompilation or read locks.
- **Zero-Allocation Hot Path**: `Engine.EvaluateFast` and `Store.EvaluateFast` allocate `0 B/op` (`0 allocs/op`).

## CLI

```sh
go run ./cmd/firecore validate -f ./examples/tiered_policy.json

go run ./cmd/firecore trace -f ./examples/tiered_policy.json -detailed \
  -proto tcp -src 10.1.2.3:50000 -dst 10.2.3.4:443 \
  -direction ingress -target-label app=web
```

## Testing

```sh
go vet ./...
go test -vet=all -race -cover ./...
go test -bench=. -benchmem ./...
```

## License

Apache 2.0 (see [LICENSE](LICENSE)).
