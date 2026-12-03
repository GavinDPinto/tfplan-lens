package analyze

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// Level is an overall or per-reason risk level.
type Level string

// Risk levels, from least to most severe.
const (
	Low    Level = "low"
	Medium Level = "medium"
	High   Level = "high"
)

// Rank orders levels: low < medium < high.
func (l Level) Rank() int {
	switch l {
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Risk is the overall assessment for a plan.
type Risk struct {
	Level   Level    `json:"level"`
	Reasons []Reason `json:"reasons"`
}

// Reason explains part of the risk score. Resources that triggered the same
// rule are grouped under a single reason.
type Reason struct {
	Severity Level        `json:"severity"`
	Message  string       `json:"message"`
	Items    []ReasonItem `json:"resources,omitempty"`
}

// ReasonItem is one resource that triggered a reason, with optional detail.
type ReasonItem struct {
	Address string `json:"address"`
	Detail  string `json:"detail,omitempty"`
}

// largePlanThreshold is the number of changed resources above which a plan is
// considered to have a large blast radius on its own.
const largePlanThreshold = 50

type finding struct {
	severity Level
	message  string
	item     ReasonItem
}

// assess applies the per-resource risk rules.
func assess(c *Change, rc plan.ResourceChange) []finding {
	var out []finding
	add := func(sev Level, msg, detail string) {
		out = append(out, finding{sev, msg, ReasonItem{Address: c.Address, Detail: detail}})
	}
	label := c.Category.Label()
	before, after := rc.Change.Before, rc.Change.After

	switch c.Action {
	case plan.Destroy:
		detail := noSnapshotDetail(c, before)
		switch {
		case c.Stateful:
			add(High, fmt.Sprintf("Stateful %s destroyed — data will be permanently lost", label), detail)
		case c.Category != CategoryNone:
			add(High, capitalize(label)+" resource destroyed", detail)
		default:
			add(Medium, "Resource destroyed", detail)
		}
	case plan.Replace:
		detail := replaceDetail(c)
		if d := noSnapshotDetail(c, before); d != "" {
			detail = joinDetail(detail, d)
		}
		switch {
		case c.Stateful:
			add(High, fmt.Sprintf("Stateful %s replaced — the existing object and its data are destroyed", label), detail)
		case c.Category != CategoryNone:
			add(High, capitalize(label)+" resource replaced", detail)
		default:
			add(Medium, "Resource replaced", detail)
		}
	case plan.Update:
		if c.Category != CategoryNone {
			add(Medium, capitalize(label)+" resource modified", changedAttrsDetail(c.Attributes))
		}
	case plan.Create:
		if c.Category != CategoryNone {
			add(Low, capitalize(label)+" resource created", "")
		}
	case plan.Forget:
		add(Medium, "Removed from state without being destroyed (forget)", "")
	}

	if c.Action == plan.Create || c.Action == plan.Update || c.Action == plan.Replace {
		out = append(out, contentFindings(c, before, after)...)
	}
	return out
}

// contentFindings inspects the new values for dangerous settings that did not
// exist before: internet-facing ingress, wildcard IAM grants, admin policy
// attachments, disabled deletion protection and weakened S3 public access
// blocks.
func contentFindings(c *Change, before, after any) []finding {
	var out []finding
	add := func(sev Level, msg, detail string) {
		out = append(out, finding{sev, msg, ReasonItem{Address: c.Address, Detail: detail}})
	}

	if c.Category == CategoryNetworkSecurity {
		old := map[string]bool{}
		for _, r := range publicIngress(c.Type, before, false) {
			old[r.key()] = true
		}
		// Merge IPv4 and IPv6 rules for the same ports into one finding.
		var order []string
		merged := map[string]*ingressRule{}
		cidrs := map[string][]string{}
		for _, r := range publicIngress(c.Type, after, false) {
			if old[r.key()] {
				continue
			}
			k := r.portKey()
			if merged[k] == nil {
				rc := r
				merged[k] = &rc
				order = append(order, k)
			}
			if !containsString(cidrs[k], r.cidr) {
				cidrs[k] = append(cidrs[k], r.cidr)
			}
		}
		for _, k := range order {
			r := *merged[k]
			r.cidr = strings.Join(cidrs[k], ", ")
			if r.webOnly() {
				add(Medium, "Ingress opened to the internet on HTTP/HTTPS", r.String())
			} else {
				add(High, "Ingress opened to the internet on non-web ports", r.String())
			}
		}
	}

	if c.Category == CategoryIAM {
		oldGrants := map[string]bool{}
		for _, g := range wildcardGrants(before) {
			oldGrants[g.key()] = true
		}
		for _, g := range wildcardGrants(after) {
			if oldGrants[g.key()] {
				continue
			}
			if g.admin {
				add(High, "IAM policy grants full admin (Action \"*\")", g.String())
			} else {
				add(Medium, "IAM policy grants wildcard service permissions", g.String())
			}
		}
		oldTrust := map[string]bool{}
		for _, t := range broadTrust(before) {
			oldTrust[t.String()] = true
		}
		for _, t := range broadTrust(after) {
			if oldTrust[t.String()] {
				continue
			}
			if t.anyPrincipal {
				add(High, "Policy allows any principal (\"*\")", t.String())
			} else {
				add(High, "Trust policy allows wildcard OIDC subjects", t.String())
			}
		}
		oldAdmin := adminPolicyARNs(before)
		for _, arn := range adminPolicyARNs(after) {
			if !containsString(oldAdmin, arn) {
				add(High, "AdministratorAccess policy attached", arn)
			}
		}
	}

	bm, _ := before.(map[string]any)
	am, _ := after.(map[string]any)
	for _, attr := range []string{"deletion_protection", "deletion_protection_enabled"} {
		if bm[attr] == true && am[attr] == false {
			add(High, "Deletion protection disabled", attr+" = false")
		}
	}

	if c.Type == "aws_s3_bucket_public_access_block" || c.Type == "aws_s3_account_public_access_block" {
		var weakened []string
		for _, attr := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if am[attr] == false && (bm == nil || bm[attr] == true) {
				weakened = append(weakened, attr+" = false")
			}
		}
		if len(weakened) > 0 {
			add(High, "S3 public access block weakened", strings.Join(weakened, ", "))
		}
	}
	return out
}

// noSnapshotDetail points out settings that make a destroy unrecoverable.
func noSnapshotDetail(c *Change, before any) string {
	bm, _ := before.(map[string]any)
	switch {
	case c.Category == CategoryDatabase && bm["skip_final_snapshot"] == true:
		return "no final snapshot (skip_final_snapshot = true)"
	case c.Category == CategoryStorage && bm["force_destroy"] == true:
		return "force_destroy = true deletes all objects"
	}
	return ""
}

func replaceDetail(c *Change) string {
	switch {
	case len(c.ForcedBy) > 0:
		return "forced by " + strings.Join(c.ForcedBy, ", ")
	case c.ActionReason == "replace_by_request":
		return "requested with -replace"
	case c.ActionReason == "replace_by_triggers":
		return "triggered by replace_triggered_by"
	case c.ActionReason == "replace_because_tainted":
		return "resource is tainted"
	}
	return ""
}

func changedAttrsDetail(attrs []AttrDiff) string {
	const max = 3
	seen := map[string]bool{}
	var names []string
	for _, a := range attrs {
		top := topLevelAttr(a.Path)
		if seen[top] {
			continue
		}
		seen[top] = true
		names = append(names, top)
	}
	if len(names) == 0 {
		return ""
	}
	if len(names) > max {
		return "changes " + strings.Join(names[:max], ", ") + fmt.Sprintf(" +%d more", len(names)-max)
	}
	return "changes " + strings.Join(names, ", ")
}

func topLevelAttr(path string) string {
	if i := strings.IndexAny(path, ".["); i > 0 {
		return path[:i]
	}
	return path
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// --- network security --------------------------------------------------------

type ingressRule struct {
	protocol string
	from, to int
	cidr     string
}

func (r ingressRule) key() string { return r.portKey() + "/" + r.cidr }

func (r ingressRule) portKey() string { return fmt.Sprintf("%s/%d-%d", r.protocol, r.from, r.to) }

func (r ingressRule) ports() string {
	switch {
	case r.protocol == "-1" || r.protocol == "all":
		return "all ports"
	case r.from == r.to:
		return "port " + strconv.Itoa(r.from)
	case r.from == 0 && r.to == 65535:
		return "all ports"
	}
	return fmt.Sprintf("ports %d-%d", r.from, r.to)
}

func (r ingressRule) String() string {
	proto := r.protocol
	if proto == "-1" {
		proto = "all protocols"
	}
	return fmt.Sprintf("%s %s from %s", proto, r.ports(), r.cidr)
}

// webOnly reports whether the rule only exposes HTTP and/or HTTPS.
func (r ingressRule) webOnly() bool {
	if r.protocol != "tcp" && r.protocol != "6" {
		return false
	}
	return r.from == r.to && (r.from == 80 || r.from == 443)
}

var worldCIDRs = map[string]bool{"0.0.0.0/0": true, "::/0": true}

// publicIngress finds ingress rules open to the whole internet in a resource
// value. It understands aws_security_group inline ingress blocks,
// aws_security_group_rule, aws_vpc_security_group_ingress_rule and similar
// shapes that use cidr_blocks / cidr_ipv4 / source_ranges fields.
func publicIngress(resourceType string, v any, inIngress bool) []ingressRule {
	isIngressType := strings.Contains(resourceType, "ingress") || strings.Contains(resourceType, "firewall")
	var out []ingressRule
	var visit func(v any, ingress bool)
	visit = func(v any, ingress bool) {
		switch t := v.(type) {
		case map[string]any:
			if t["type"] == "ingress" || t["direction"] == "INGRESS" {
				ingress = true
			}
			if t["type"] == "egress" || t["direction"] == "EGRESS" {
				ingress = false
			}
			if ingress {
				for _, cidr := range ruleCIDRs(t) {
					if worldCIDRs[cidr] {
						from, to := portRange(t)
						out = append(out, ingressRule{protocol: str(t["protocol"], t["ip_protocol"]), from: from, to: to, cidr: cidr})
					}
				}
			}
			for _, k := range unionKeys(t) {
				switch {
				case k == "ingress":
					visit(t[k], true)
				case k == "egress":
					visit(t[k], false)
				default:
					if _, isContainer := t[k].(map[string]any); isContainer {
						visit(t[k], ingress)
					} else if _, isList := t[k].([]any); isList && !isScalarList(t[k].([]any)) {
						visit(t[k], ingress)
					}
				}
			}
		case []any:
			for _, e := range t {
				visit(e, ingress)
			}
		}
	}
	visit(v, inIngress || isIngressType)
	return out
}

func ruleCIDRs(m map[string]any) []string {
	var out []string
	for _, k := range []string{"cidr_blocks", "ipv6_cidr_blocks", "source_ranges"} {
		if l, ok := m[k].([]any); ok {
			for _, e := range l {
				if s, ok := e.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	for _, k := range []string{"cidr_ipv4", "cidr_ipv6"} {
		if s, ok := m[k].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func portRange(m map[string]any) (int, int) {
	from, fok := toInt(m["from_port"])
	to, tok := toInt(m["to_port"])
	if !fok && !tok {
		return 0, 65535
	}
	if !tok {
		to = from
	}
	if !fok {
		from = to
	}
	return from, to
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := strconv.Atoi(n.String())
		return i, err == nil
	case float64:
		return int(n), true
	case string:
		i, err := strconv.Atoi(n)
		return i, err == nil
	}
	return 0, false
}

func str(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && s != "" {
			return strings.ToLower(s)
		}
	}
	return "tcp"
}

// --- IAM -----------------------------------------------------------------------

type grant struct {
	action   string
	resource string
	admin    bool
}

func (g grant) key() string { return g.action + "|" + g.resource }

func (g grant) String() string {
	return fmt.Sprintf("Allow %s on %s", g.action, g.resource)
}

// wildcardGrants finds Allow statements in any IAM policy document embedded
// in v (as a JSON string) that use "*" or "service:*" actions.
func wildcardGrants(v any) []grant {
	var out []grant
	walkStrings(v, func(s string) {
		for _, sm := range policyStatements(s) {
			if sm["Effect"] != "Allow" {
				continue
			}
			resources := strings.Join(stringList(sm["Resource"]), ", ")
			if resources == "" {
				resources = "*"
			}
			for _, a := range stringList(sm["Action"]) {
				switch {
				case a == "*" || a == "*:*":
					out = append(out, grant{action: a, resource: resources, admin: true})
				case strings.HasSuffix(a, ":*"):
					out = append(out, grant{action: a, resource: resources})
				}
			}
		}
	})
	return out
}

type trust struct {
	anyPrincipal bool
	key, value   string
}

func (t trust) String() string {
	if t.anyPrincipal {
		return "Principal " + t.value
	}
	return t.key + " = " + strconv.Quote(t.value)
}

// broadTrust finds Allow statements that trust any principal, or federated
// (OIDC) subjects matched with a wildcard, e.g. "repo:acme/*" for GitHub Actions.
func broadTrust(v any) []trust {
	var out []trust
	walkStrings(v, func(s string) {
		for _, sm := range policyStatements(s) {
			if sm["Effect"] != "Allow" {
				continue
			}
			switch p := sm["Principal"].(type) {
			case string:
				if p == "*" {
					out = append(out, trust{anyPrincipal: true, value: `"*"`})
				}
			case map[string]any:
				for _, k := range unionKeys(p) {
					for _, v := range stringList(p[k]) {
						if v == "*" {
							out = append(out, trust{anyPrincipal: true, value: fmt.Sprintf(`{%s: "*"}`, k)})
						}
					}
				}
			}
			cond, _ := sm["Condition"].(map[string]any)
			for _, op := range unionKeys(cond) {
				keys, _ := cond[op].(map[string]any)
				for _, k := range unionKeys(keys) {
					if !strings.HasSuffix(k, ":sub") {
						continue
					}
					for _, v := range stringList(keys[k]) {
						if strings.Contains(v, "*") {
							out = append(out, trust{key: k, value: v})
						}
					}
				}
			}
		}
	})
	return out
}

// policyStatements decodes s as an IAM policy document and returns its
// statements, or nil when s is not a policy.
func policyStatements(s string) []map[string]any {
	doc, ok := decodeJSONDoc(s)
	if !ok {
		return nil
	}
	dm, ok := doc.(map[string]any)
	if !ok {
		return nil
	}
	var raw []any
	switch st := dm["Statement"].(type) {
	case []any:
		raw = st
	case map[string]any:
		raw = []any{st}
	}
	var out []map[string]any
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// adminPolicyARNs finds references to the AWS managed AdministratorAccess policy.
func adminPolicyARNs(v any) []string {
	var out []string
	walkStrings(v, func(s string) {
		if strings.HasPrefix(s, "arn:") && strings.HasSuffix(s, ":policy/AdministratorAccess") {
			out = append(out, s)
		}
	})
	sort.Strings(out)
	return out
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func walkStrings(v any, fn func(string)) {
	switch t := v.(type) {
	case string:
		fn(t)
	case map[string]any:
		for _, k := range unionKeys(t) {
			walkStrings(t[k], fn)
		}
	case []any:
		for _, e := range t {
			walkStrings(e, fn)
		}
	}
}

// --- aggregation -----------------------------------------------------------------

// buildRisk groups findings into reasons and computes the overall level.
func buildRisk(findings []finding, r *Report) Risk {
	type key struct {
		sev Level
		msg string
	}
	index := map[key]int{}
	var reasons []Reason
	for _, f := range findings {
		k := key{f.severity, f.message}
		i, ok := index[k]
		if !ok {
			i = len(reasons)
			index[k] = i
			reasons = append(reasons, Reason{Severity: f.severity, Message: f.message})
		}
		if f.item.Address != "" {
			reasons[i].Items = append(reasons[i].Items, f.item)
		}
	}
	if r.Errored {
		reasons = append(reasons, Reason{Severity: High, Message: "Terraform reported errors while planning — this plan is incomplete"})
	}
	if total := r.Summary.Total; total >= largePlanThreshold {
		reasons = append(reasons, Reason{Severity: Medium, Message: fmt.Sprintf("Large change set (%d resources)", total)})
	}
	sort.SliceStable(reasons, func(i, j int) bool {
		return reasons[i].Severity.Rank() > reasons[j].Severity.Rank()
	})

	level := Low
	for _, rs := range reasons {
		if rs.Severity.Rank() > level.Rank() {
			level = rs.Severity
		}
	}
	if level == Low {
		msg := "No destroys, replacements or changes to existing sensitive resources"
		if r.Summary.Total == 0 {
			msg = "No changes"
		}
		reasons = append([]Reason{{Severity: Low, Message: msg}}, reasons...)
	}
	return Risk{Level: level, Reasons: reasons}
}
