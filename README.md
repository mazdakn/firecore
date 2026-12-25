# firecore

**firecore** is a standalone, zero-dependency Go network policy linter, static analyzer, and abstract firewall evaluation engine with a JSON Standard IR (`v1`), Kubernetes `NetworkPolicy` JSON adapter, exact CIDR/port/selector set algebra, SARIF v2.1.0 output, and structured packet tracing.

## Architecture

- **Standard IR (`v1`)**: `Engine` → ordered `Tier`s → scoped `Policy` objects (`Direction` + label `Selector`) → sequential `Rule`s (`accept`, `drop`, `pass`, `log`), with `SourceRef` provenance (`file`, `line`, `column`, `path`, object metadata).
- **Static Analysis & Linting (`lint`)**: Sound symbolic rule-domain analysis for hygiene (`FC0xx`), shadowing/conflicts/reachability (`FC1xx`), security posture (`FC2xx`), and optional workload-inventory checks (`FC3xx`), with text, JSON, and SARIF v2.1.0 output.
- **Exact Set Algebra (`firecore`, `selector`)**: Canonical merged IPv4/IPv6 CIDR interval operations on `IPSet`, merged interval operations on `PortSet`, and exact finite-domain satisfiability, witness generation, overlap, and subsumption on `selector.Selector`.
- **Kubernetes Adapter (`k8s`)**: Stdlib-only `networking.k8s.io/v1` `NetworkPolicy` and `NetworkPolicyList` JSON translator honoring Kubernetes additive isolation semantics.
- **Lock-Free Evaluation Engine**: Immutable compiled `Engine` and `SetSnapshot` with `Store` (`atomic.Pointer`) and zero-allocation `EvaluateFast` (`0 B/op`, `0 allocs/op`).

## CLI

```sh
# Validate a firecore IR or Kubernetes NetworkPolicy JSON file
go run ./cmd/firecore validate -f ./examples/tiered_policy.json

# Lint a policy (supports text, json, and sarif; auto-detects IR v1 and K8s NetworkPolicy JSON)
go run ./cmd/firecore lint -f ./examples/tiered_policy.json -format text
kubectl get networkpolicy -A -o json | go run ./cmd/firecore lint -f - -format sarif

# List all built-in lint rules
go run ./cmd/firecore lint -list-rules

# Trace packet evaluation step-by-step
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
