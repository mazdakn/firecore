// Command firecore validates, lints, evaluates, and traces firecore Standard
// IR JSON and Kubernetes NetworkPolicy JSON policies from the command line.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/k8s"
	"github.com/mazdakn/firecore/lint"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "lint":
		return runLint(args[1:], stdin, stdout, stderr)
	case "eval":
		return runEvalOrTrace(false, args[1:], stdin, stdout, stderr)
	case "trace":
		return runEvalOrTrace(true, args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: firecore <command> [flags]

Commands:
  validate   Validate a firecore IR or Kubernetes NetworkPolicy JSON file
  lint       Statically lint policies for conflicts, shadowing, hygiene, and security risks
  eval       Evaluate one or more packets against a policy
  trace      Evaluate with a full tier/policy/rule trace

Run "firecore <command> -h" for command-specific flags.`)
}

type validateSummary struct {
	Name          string `json:"name"`
	DefaultAction string `json:"default_action"`
	Tiers         int    `json:"tiers"`
	Policies      int    `json:"policies"`
	Rules         int    `json:"rules"`
	IPSets        int    `json:"ip_sets"`
	PortSets      int    `json:"port_sets"`
	IPPortSets    int    `json:"ip_port_sets"`
	IfaceSets     int    `json:"iface_sets"`
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		filePath  string
		inputMode string
		format    string
	)
	fs.StringVar(&filePath, "f", "", "Path to policy JSON file ('-' for stdin; required)")
	fs.StringVar(&inputMode, "input", "auto", "Input format: auto, ir, or k8s")
	fs.StringVar(&format, "format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if filePath == "" {
		_, _ = fmt.Fprintln(stderr, "validate: -f <policy.json> is required")
		return 2
	}
	if format != "text" && format != "json" {
		_, _ = fmt.Fprintf(stderr, "validate: unsupported format %q (supported: text, json)\n", format)
		return 2
	}

	cfg, eng, err := loadPolicyInput(filePath, inputMode, nil, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "validate: %v\n", err)
		return 1
	}

	var policies, rules int
	for _, t := range eng.Tiers() {
		pols := t.Policies()
		policies += len(pols)
		for _, p := range pols {
			rules += len(p.Rules())
		}
	}
	summary := validateSummary{
		Name:          eng.Name(),
		DefaultAction: eng.DefaultAction().String(),
		Tiers:         len(eng.Tiers()),
		Policies:      policies,
		Rules:         rules,
		IPSets:        len(cfg.Sets.IPSets),
		PortSets:      len(cfg.Sets.PortSets),
		IPPortSets:    len(cfg.Sets.IPPortSets),
		IfaceSets:     len(cfg.Sets.IfaceSets),
	}

	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			_, _ = fmt.Fprintf(stderr, "validate: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "valid: %s (default=%s, tiers=%d, policies=%d, rules=%d, sets=ip:%d/port:%d/ipport:%d/iface:%d)\n",
		summary.Name, summary.DefaultAction, summary.Tiers, summary.Policies, summary.Rules,
		summary.IPSets, summary.PortSets, summary.IPPortSets, summary.IfaceSets)
	return 0
}

func runLint(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		filePath      string
		inputMode     string
		inventoryPath string
		format        string
		failOn        string
		enableStr     string
		disableStr    string
		minSevStr     string
		listRules     bool
	)
	fs.StringVar(&filePath, "f", "", "Path to policy JSON file ('-' for stdin; required unless -list-rules)")
	fs.StringVar(&inputMode, "input", "auto", "Input format: auto, ir, or k8s")
	fs.StringVar(&inventoryPath, "inventory", "", "Optional path to workload inventory JSON file (enables FC301/FC302)")
	fs.StringVar(&format, "format", "text", "Output format: text, json, or sarif")
	fs.StringVar(&failOn, "fail-on", "error", "Exit non-zero on findings at or above severity: error, warning, info, or none")
	fs.StringVar(&enableStr, "enable", "", "Comma-separated list of rule IDs or names to enable exclusively")
	fs.StringVar(&disableStr, "disable", "", "Comma-separated list of rule IDs or names to disable")
	fs.StringVar(&minSevStr, "min-severity", "", "Minimum severity to report: error, warning, or info")
	fs.BoolVar(&listRules, "list-rules", false, "List all built-in lint rules and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if listRules {
		rules := lint.BuiltinRules()
		if format == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(rules); err != nil {
				_, _ = fmt.Fprintf(stderr, "lint: encode json: %v\n", err)
				return 1
			}
			return 0
		}
		for _, r := range rules {
			_, _ = fmt.Fprintf(stdout, "%-6s %-26s %-11s %-7s %s\n",
				r.ID, r.Name, r.Category, r.DefaultSeverity, r.Description)
		}
		return 0
	}

	if filePath == "" {
		_, _ = fmt.Fprintln(stderr, "lint: -f <policy.json> is required")
		return 2
	}
	if format != "text" && format != "json" && format != "sarif" {
		_, _ = fmt.Fprintf(stderr, "lint: unsupported format %q (supported: text, json, sarif)\n", format)
		return 2
	}

	var failSev lint.Severity
	if strings.ToLower(strings.TrimSpace(failOn)) != "none" {
		sev, err := lint.ParseSeverity(failOn)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: invalid -fail-on: %v\n", err)
			return 2
		}
		failSev = sev
	}

	var opts lint.Options
	if minSevStr != "" {
		sev, err := lint.ParseSeverity(minSevStr)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: invalid -min-severity: %v\n", err)
			return 2
		}
		opts.MinSeverity = sev
	}
	opts.EnableRules = splitCSV(enableStr)
	opts.DisableRules = splitCSV(disableStr)

	var namedPorts map[string]uint16
	if inventoryPath != "" {
		inv, err := loadInventoryFile(inventoryPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: load inventory: %v\n", err)
			return 1
		}
		opts.Inventory = inv
		namedPorts = collectInventoryNamedPorts(inv)
	}

	_, eng, err := loadPolicyInput(filePath, inputMode, namedPorts, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lint: %v\n", err)
		return 1
	}

	rep := lint.New(opts).Analyze(eng)
	switch format {
	case "json":
		if err := rep.WriteJSON(stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: encode json: %v\n", err)
			return 1
		}
	case "sarif":
		if err := rep.WriteSARIF(stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: encode sarif: %v\n", err)
			return 1
		}
	default:
		if err := rep.WriteText(stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "lint: write output: %v\n", err)
			return 1
		}
	}

	if failSev != "" && rep.HasSeverityAtLeast(failSev) {
		return 1
	}
	return 0
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadInventoryFile(path string) (*lint.Inventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var inv lint.Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

func collectInventoryNamedPorts(inv *lint.Inventory) map[string]uint16 {
	if inv == nil {
		return nil
	}
	out := make(map[string]uint16)
	for _, w := range inv.Workloads {
		for k, v := range w.NamedPorts {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

type kvFlag map[string]string

func (k *kvFlag) String() string { return "" }

func (k *kvFlag) Set(val string) error {
	key, v, ok := strings.Cut(val, "=")
	if !ok || strings.TrimSpace(key) == "" {
		return fmt.Errorf("expected key=value, got %q", val)
	}
	if *k == nil {
		*k = make(map[string]string)
	}
	(*k)[strings.TrimSpace(key)] = strings.TrimSpace(v)
	return nil
}

type evalOutput struct {
	Packet string           `json:"packet,omitempty"`
	Result *firecore.Result `json:"result"`
}

func runEvalOrTrace(isTrace bool, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmdName := "eval"
	if isTrace {
		cmdName = "trace"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		policyPath   string
		inputMode    string
		packetPath   string
		format       string
		detailed     bool
		matchAll     bool
		protoStr     string
		srcStr       string
		dstStr       string
		dirStr       string
		inIface      string
		outIface     string
		payloadStr   string
		tcpFlagsStr  string
		srcLabels    kvFlag
		dstLabels    kvFlag
		targetLabels kvFlag
	)

	fs.StringVar(&policyPath, "f", "", "Path to policy JSON file ('-' for stdin; required)")
	fs.StringVar(&inputMode, "input", "auto", "Input format: auto, ir, or k8s")
	fs.StringVar(&packetPath, "p", "", "Path to packet JSON file (object, array, or NDJSON; '-' for stdin)")
	fs.StringVar(&format, "format", "text", "Output format: text or json")
	if isTrace {
		fs.BoolVar(&detailed, "detailed", false, "Include per-criterion pass/fail breakdown in trace")
		fs.BoolVar(&matchAll, "match-all", false, "Continue evaluating after matches to surface overlapping/shadowed rules")
	}
	fs.StringVar(&protoStr, "proto", "", "Inline packet protocol (tcp, udp, icmp, icmpv6, or 0-255)")
	fs.StringVar(&srcStr, "src", "", "Inline packet source ip:port or ip")
	fs.StringVar(&dstStr, "dst", "", "Inline packet destination ip:port or ip")
	fs.StringVar(&dirStr, "direction", "", "Inline packet policy direction (ingress, egress, any)")
	fs.StringVar(&inIface, "src-iface", "", "Inline packet ingress interface")
	fs.StringVar(&outIface, "dst-iface", "", "Inline packet egress interface")
	fs.StringVar(&payloadStr, "payload", "", "Inline packet payload string")
	fs.StringVar(&tcpFlagsStr, "tcp-flags", "", "Inline packet TCP flags (e.g. syn,ack or none)")
	fs.Var(&srcLabels, "src-label", "Inline source label in key=value form (repeatable)")
	fs.Var(&dstLabels, "dst-label", "Inline destination label in key=value form (repeatable)")
	fs.Var(&targetLabels, "target-label", "Inline target endpoint label in key=value form (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if policyPath == "" {
		_, _ = fmt.Fprintf(stderr, "%s: -f <policy.json> is required\n", cmdName)
		return 2
	}
	if format != "text" && format != "json" {
		_, _ = fmt.Fprintf(stderr, "%s: unsupported format %q (supported: text, json)\n", cmdName, format)
		return 2
	}

	_, eng, err := loadPolicyInput(policyPath, inputMode, nil, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmdName, err)
		return 1
	}

	var specs []firecore.PacketSpec
	if packetPath != "" {
		var raw []byte
		if packetPath == "-" {
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(packetPath)
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: read packets: %v\n", cmdName, err)
			return 1
		}
		specs, err = firecore.ParsePacketSpecsJSON(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmdName, err)
			return 1
		}
	} else {
		spec, err := buildInlinePacketSpec(protoStr, srcStr, dstStr, dirStr, inIface, outIface, payloadStr, tcpFlagsStr, srcLabels, dstLabels, targetLabels)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmdName, err)
			return 2
		}
		specs = []firecore.PacketSpec{spec}
	}

	opts := []firecore.EvalOption{firecore.WithDryRun()}
	if detailed {
		opts = append(opts, firecore.WithDetailedTrace())
	}
	if matchAll {
		opts = append(opts, firecore.WithMatchAll())
	}

	outputs := make([]evalOutput, 0, len(specs))
	for i, sp := range specs {
		pkt, err := sp.ToPacket()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: packet[%d]: %v\n", cmdName, i, err)
			return 1
		}
		res, err := eng.Evaluate(&pkt, opts...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: evaluate packet[%d]: %v\n", cmdName, i, err)
			return 1
		}
		if !isTrace {
			// Keep eval output focused on the decision and logs.
			res.Trace = nil
		}
		label := pkt.Name
		if label == "" {
			label = fmt.Sprintf("#%d", i)
		}
		outputs = append(outputs, evalOutput{Packet: label, Result: res})
	}

	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		var payload any = outputs
		if len(outputs) == 1 {
			payload = outputs[0]
		}
		if err := enc.Encode(payload); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: encode json: %v\n", cmdName, err)
			return 1
		}
		return 0
	}

	for _, item := range outputs {
		if isTrace {
			writeTextTrace(stdout, item)
		} else {
			writeTextEval(stdout, item)
		}
	}
	return 0
}

func loadPolicyInput(path, inputMode string, namedPorts map[string]uint16, stdin io.Reader) (firecore.EngineConfig, *firecore.Engine, error) {
	var (
		raw        []byte
		err        error
		sourceFile string
	)
	if path == "-" {
		raw, err = io.ReadAll(stdin)
		sourceFile = "<stdin>"
	} else {
		raw, err = os.ReadFile(path)
		sourceFile = path
	}
	if err != nil {
		return firecore.EngineConfig{}, nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(inputMode))
	switch mode {
	case "", "auto":
		if k8s.IsKubernetesJSON(raw) {
			mode = "k8s"
		} else {
			mode = "ir"
		}
	case "ir", "k8s":
	default:
		return firecore.EngineConfig{}, nil, fmt.Errorf("unsupported -input %q (supported: auto, ir, k8s)", inputMode)
	}

	var cfg firecore.EngineConfig
	if mode == "k8s" {
		nps, err := k8s.ParseNetworkPoliciesJSON(raw)
		if err != nil {
			return firecore.EngineConfig{}, nil, err
		}
		cfg, err = k8s.Translate(nps, k8s.TranslateOptions{
			SourceFile: sourceFile,
			NamedPorts: namedPorts,
		})
		if err != nil {
			return firecore.EngineConfig{}, nil, err
		}
	} else {
		cfg, err = firecore.ParseEngineConfigJSON(raw)
		if err != nil {
			return firecore.EngineConfig{}, nil, err
		}
		attachDefaultSourceFile(&cfg, sourceFile)
	}

	eng, err := firecore.NewEngine(cfg)
	if err != nil {
		return firecore.EngineConfig{}, nil, err
	}
	return cfg, eng, nil
}

func attachDefaultSourceFile(cfg *firecore.EngineConfig, file string) {
	if file == "" {
		return
	}
	for ti := range cfg.Tiers {
		if cfg.Tiers[ti].Source != nil && cfg.Tiers[ti].Source.File == "" {
			cfg.Tiers[ti].Source.File = file
		}
		for pi := range cfg.Tiers[ti].Policies {
			if cfg.Tiers[ti].Policies[pi].Source != nil && cfg.Tiers[ti].Policies[pi].Source.File == "" {
				cfg.Tiers[ti].Policies[pi].Source.File = file
			}
			for ri := range cfg.Tiers[ti].Policies[pi].Rules {
				if cfg.Tiers[ti].Policies[pi].Rules[ri].Source != nil && cfg.Tiers[ti].Policies[pi].Rules[ri].Source.File == "" {
					cfg.Tiers[ti].Policies[pi].Rules[ri].Source.File = file
				}
			}
		}
	}
}

func buildInlinePacketSpec(
	protoStr, srcStr, dstStr, dirStr, inIface, outIface, payloadStr, tcpFlagsStr string,
	srcLabels, dstLabels, targetLabels map[string]string,
) (firecore.PacketSpec, error) {
	spec := firecore.PacketSpec{
		Name:         "inline",
		Src:          srcStr,
		Dst:          dstStr,
		IngressIface: inIface,
		EgressIface:  outIface,
		Payload:      payloadStr,
		SrcLabels:    srcLabels,
		DstLabels:    dstLabels,
		TargetLabels: targetLabels,
	}
	if protoStr != "" {
		p, err := firecore.ParseProto(protoStr)
		if err != nil {
			return firecore.PacketSpec{}, err
		}
		spec.Proto = p
	}
	if dirStr != "" {
		d, err := firecore.ParseDirection(dirStr)
		if err != nil {
			return firecore.PacketSpec{}, err
		}
		spec.Direction = d
	}
	if tcpFlagsStr != "" {
		f, err := firecore.ParseTCPFlags(tcpFlagsStr)
		if err != nil {
			return firecore.PacketSpec{}, err
		}
		spec.TCPFlags = &f
	}
	return spec, nil
}

func writeTextEval(w io.Writer, out evalOutput) {
	r := out.Result
	loc := "engine-default"
	switch {
	case r.MatchedRuleID != "":
		loc = fmt.Sprintf("%s/%s/%s", r.MatchedTier, r.MatchedPolicy, r.MatchedRuleID)
	case r.MatchedTier != "":
		loc = fmt.Sprintf("%s (tier-default)", r.MatchedTier)
	}
	_, _ = fmt.Fprintf(w, "%s: %s (verdict=%s, via=%s, logs=%d)\n",
		out.Packet, strings.ToUpper(r.FinalAction.String()), r.Verdict, loc, len(r.Logs))
}

func writeTextTrace(w io.Writer, out evalOutput) {
	writeTextEval(w, out)
	for _, ev := range out.Result.Trace {
		switch ev.Kind {
		case firecore.TraceTierEnter:
			_, _ = fmt.Fprintf(w, "  [tier] %s\n", ev.Tier)
		case firecore.TracePolicySkip:
			_, _ = fmt.Fprintf(w, "    [policy:skip] %s (%s)\n", ev.Policy, ev.Reason)
		case firecore.TracePolicySelect:
			_, _ = fmt.Fprintf(w, "    [policy:select] %s\n", ev.Policy)
		case firecore.TraceRuleMiss:
			_, _ = fmt.Fprintf(w, "      [rule:miss] %s (%s)%s\n", ev.Rule, ev.Action, formatCriteria(ev.Criteria))
		case firecore.TraceRuleMatch:
			_, _ = fmt.Fprintf(w, "      [rule:match] %s -> %s%s\n", ev.Rule, strings.ToUpper(ev.Action.String()), formatCriteria(ev.Criteria))
		case firecore.TraceRuleLog:
			_, _ = fmt.Fprintf(w, "      [rule:log] %s%s\n", ev.Rule, formatCriteria(ev.Criteria))
		case firecore.TraceTierPass:
			_, _ = fmt.Fprintf(w, "      [tier:pass] %s -> next tier%s\n", ev.Rule, formatCriteria(ev.Criteria))
		case firecore.TraceTierDefault:
			_, _ = fmt.Fprintf(w, "    [tier:default] %s -> %s (%s)\n", ev.Tier, strings.ToUpper(ev.Action.String()), ev.Reason)
		case firecore.TraceEngineDefault:
			_, _ = fmt.Fprintf(w, "  [engine:default] -> %s\n", strings.ToUpper(ev.Action.String()))
		}
	}
}

func formatCriteria(criteria []firecore.CriterionResult) string {
	if len(criteria) == 0 {
		return ""
	}
	parts := make([]string, len(criteria))
	for i, c := range criteria {
		mark := "ok"
		if !c.Matched {
			mark = "fail"
		}
		parts[i] = c.Field + "=" + mark
	}
	return " [" + strings.Join(parts, ", ") + "]"
}
