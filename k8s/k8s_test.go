package k8s_test

import (
	"net/netip"
	"testing"

	"github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/k8s"
	"github.com/mazdakn/firecore/lint"
)

const sampleK8sListJSON = `{
  "apiVersion": "networking.k8s.io/v1",
  "kind": "NetworkPolicyList",
  "items": [
    {
      "apiVersion": "networking.k8s.io/v1",
      "kind": "NetworkPolicy",
      "metadata": { "name": "default-deny-ingress", "namespace": "prod" },
      "spec": {
        "podSelector": {},
        "policyTypes": ["Ingress"]
      }
    },
    {
      "apiVersion": "networking.k8s.io/v1",
      "kind": "NetworkPolicy",
      "metadata": { "name": "allow-api", "namespace": "prod" },
      "spec": {
        "podSelector": { "matchLabels": { "app": "api" } },
        "policyTypes": ["Ingress", "Egress"],
        "ingress": [
          {
            "from": [
              {
                "podSelector": {
                  "matchExpressions": [
                    { "key": "role", "operator": "In", "values": ["frontend", "gateway"] }
                  ]
                }
              },
              {
                "ipBlock": {
                  "cidr": "10.0.0.0/8",
                  "except": ["10.99.0.0/16"]
                }
              }
            ],
            "ports": [
              { "protocol": "TCP", "port": 8080, "endPort": 8085 },
              { "protocol": "TCP", "port": "metrics" }
            ]
          }
        ],
        "egress": [
          {
            "to": [
              {
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "data" } },
                "podSelector": { "matchLabels": { "app": "postgres" } }
              }
            ],
            "ports": [{ "protocol": "TCP", "port": 5432 }]
          }
        ]
      }
    }
  ]
}`

func TestK8sTranslateEvaluateAndLint(t *testing.T) {
	if !k8s.IsKubernetesJSON([]byte(sampleK8sListJSON)) {
		t.Fatal("IsKubernetesJSON returned false for NetworkPolicyList")
	}

	nps, err := k8s.ParseNetworkPoliciesJSON([]byte(sampleK8sListJSON))
	if err != nil {
		t.Fatalf("ParseNetworkPoliciesJSON: %v", err)
	}
	if len(nps) != 2 {
		t.Fatalf("got %d policies; want 2", len(nps))
	}

	cfg, err := k8s.Translate(nps, k8s.TranslateOptions{
		SourceFile: "cluster-netpols.json",
		NamedPorts: map[string]uint16{"metrics": 9090},
	})
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}

	eng, err := firecore.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Frontend pod in prod -> api pod in prod on 8082: ACCEPT
	pktAllow := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.5.0.1:45000"),
		Dst:          netip.MustParseAddrPort("10.5.0.2:8082"),
		Direction:    firecore.DirectionIngress,
		SrcLabels:    firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "role": "frontend"},
		TargetLabels: firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "app": "api"},
	}
	if got := eng.EvaluateFast(pktAllow); got != firecore.Accept {
		t.Fatalf("frontend->api:8082 = %v; want accept", got)
	}

	// 2. Named port "metrics" (9090) from allowed CIDR: ACCEPT
	pktMetrics := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.5.0.1:45000"),
		Dst:          netip.MustParseAddrPort("10.5.0.2:9090"),
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "app": "api"},
	}
	if got := eng.EvaluateFast(pktMetrics); got != firecore.Accept {
		t.Fatalf("10.5.0.1->api:9090 = %v; want accept", got)
	}

	// 3. Excluded ipBlock 10.99.1.1 without frontend label: DROP (isolated by default-deny & allow-api)
	pktExcept := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.99.1.1:45000"),
		Dst:          netip.MustParseAddrPort("10.5.0.2:8082"),
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "app": "api"},
	}
	if got := eng.EvaluateFast(pktExcept); got != firecore.Drop {
		t.Fatalf("excluded 10.99.1.1->api:8082 = %v; want drop", got)
	}

	// 4. Egress from prod/api to data/postgres:5432 -> ACCEPT, to prod/postgres:5432 -> DROP
	pktEgressOK := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.5.0.2:45000"),
		Dst:          netip.MustParseAddrPort("10.6.0.9:5432"),
		Direction:    firecore.DirectionEgress,
		TargetLabels: firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "app": "api"},
		DstLabels:    firecore.MapLabels{k8s.NamespaceLabelKey: "data", "app": "postgres"},
	}
	if got := eng.EvaluateFast(pktEgressOK); got != firecore.Accept {
		t.Fatalf("api->data/postgres:5432 = %v; want accept", got)
	}
	pktEgressWrongNS := *pktEgressOK
	pktEgressWrongNS.DstLabels = firecore.MapLabels{k8s.NamespaceLabelKey: "prod", "app": "postgres"}
	if got := eng.EvaluateFast(&pktEgressWrongNS); got != firecore.Drop {
		t.Fatalf("api->prod/postgres:5432 = %v; want drop", got)
	}

	// 5. Unselected namespace ("staging") is non-isolated -> ACCEPT
	pktStaging := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("198.51.100.1:45000"),
		Dst:          netip.MustParseAddrPort("10.7.0.1:80"),
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{k8s.NamespaceLabelKey: "staging", "app": "web"},
	}
	if got := eng.EvaluateFast(pktStaging); got != firecore.Accept {
		t.Fatalf("staging non-isolated = %v; want accept", got)
	}

	// 6. Lint the translated K8s policies: should have zero errors (and no false-positive FC003 on default-deny)
	rep := lint.New(lint.Options{DisableRules: []string{"FC204"}}).Analyze(eng)
	if rep.Summary.Total != 0 {
		t.Fatalf("expected clean lint on valid K8s policies, got %+v", rep.Diagnostics)
	}
}

func TestK8sValidationErrors(t *testing.T) {
	// ipBlock combined with podSelector must fail
	badPeer := `{
		"apiVersion": "networking.k8s.io/v1",
		"kind": "NetworkPolicy",
		"metadata": { "name": "bad" },
		"spec": {
			"podSelector": {},
			"ingress": [{
				"from": [{
					"ipBlock": { "cidr": "10.0.0.0/8" },
					"podSelector": {}
				}]
			}]
		}
	}`
	nps, err := k8s.ParseNetworkPoliciesJSON([]byte(badPeer))
	if err != nil {
		t.Fatalf("ParseNetworkPoliciesJSON: %v", err)
	}
	if _, err := k8s.Translate(nps, k8s.TranslateOptions{}); err == nil {
		t.Fatal("expected error when ipBlock is combined with podSelector")
	}
}
