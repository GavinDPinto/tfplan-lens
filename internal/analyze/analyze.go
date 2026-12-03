// Package analyze turns a decoded Terraform plan into a report: changes
// grouped by action, attribute-level diffs with sensitive values masked, and
// a risk assessment with reasons.
package analyze

import (
	"sort"
	"strings"
	"unicode"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// Options control the analysis.
type Options struct {
	// Ignore holds resource address globs. Matching resources are excluded
	// from the report, the counts and the risk score.
	Ignore []string
}

// Report is the result of analysing a plan.
type Report struct {
	TerraformVersion string   `json:"terraform_version"`
	FormatVersion    string   `json:"format_version"`
	Errored          bool     `json:"errored,omitempty"`
	Summary          Summary  `json:"summary"`
	Risk             Risk     `json:"risk"`
	Changes          []Change `json:"changes"`
	Ignored          []string `json:"ignored,omitempty"`
}

// Summary counts changes per action.
type Summary struct {
	Create  int `json:"create"`
	Update  int `json:"update"`
	Replace int `json:"replace"`
	Destroy int `json:"destroy"`
	Forget  int `json:"forget,omitempty"`
	Total   int `json:"total"`
	Ignored int `json:"ignored,omitempty"`
}

// Change is a single resource change in the report.
type Change struct {
	Address             string      `json:"address"`
	PreviousAddress     string      `json:"previous_address,omitempty"`
	Type                string      `json:"type"`
	Provider            string      `json:"provider"`
	Action              plan.Action `json:"action"`
	ActionReason        string      `json:"action_reason,omitempty"`
	CreateBeforeDestroy bool        `json:"create_before_destroy,omitempty"`
	Deposed             string      `json:"deposed,omitempty"`
	Category            Category    `json:"category,omitempty"`
	Stateful            bool        `json:"stateful,omitempty"`
	Dangerous           bool        `json:"dangerous"`
	ForcedBy            []string    `json:"forced_by,omitempty"`
	Attributes          []AttrDiff  `json:"attributes,omitempty"`
	// HiddenComputed counts attributes of a replaced resource that only
	// change because they become "known after apply" (ids, ARNs, ...).
	HiddenComputed int `json:"hidden_computed,omitempty"`
}

// ActionOrder is the order in which action groups are presented: most
// dangerous first.
var ActionOrder = []plan.Action{plan.Destroy, plan.Replace, plan.Update, plan.Forget, plan.Create}

func actionRank(a plan.Action) int {
	for i, x := range ActionOrder {
		if x == a {
			return i
		}
	}
	return len(ActionOrder)
}

// Analyze builds a report for p.
func Analyze(p *plan.Plan, opts Options) *Report {
	r := &Report{
		TerraformVersion: p.TerraformVersion,
		FormatVersion:    p.FormatVersion,
		Errored:          p.Errored,
	}

	type pending struct {
		change *Change
		rc     plan.ResourceChange
	}
	var items []pending
	for _, rc := range p.ResourceChanges {
		action := rc.Change.Action()
		if action == plan.NoOp || action == plan.Read || rc.Mode == "data" {
			continue
		}
		if _, ok := MatchAny(opts.Ignore, rc.Address); ok {
			r.Ignored = append(r.Ignored, rc.Address)
			continue
		}
		c := newChange(rc, action)
		items = append(items, pending{c, rc})
		switch action {
		case plan.Create:
			r.Summary.Create++
		case plan.Update:
			r.Summary.Update++
		case plan.Replace:
			r.Summary.Replace++
		case plan.Destroy:
			r.Summary.Destroy++
		case plan.Forget:
			r.Summary.Forget++
		}
		r.Summary.Total++
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].change, items[j].change
		if ra, rb := actionRank(a.Action), actionRank(b.Action); ra != rb {
			return ra < rb
		}
		return naturalLess(a.Address, b.Address)
	})
	sort.Slice(r.Ignored, func(i, j int) bool { return naturalLess(r.Ignored[i], r.Ignored[j]) })
	r.Summary.Ignored = len(r.Ignored)

	var findings []finding
	r.Changes = make([]Change, 0, len(items))
	for _, it := range items {
		fs := assess(it.change, it.rc)
		for _, f := range fs {
			if f.severity == High {
				it.change.Dangerous = true
			}
		}
		findings = append(findings, fs...)
		r.Changes = append(r.Changes, *it.change)
	}
	r.Risk = buildRisk(findings, r)
	return r
}

func newChange(rc plan.ResourceChange, action plan.Action) *Change {
	cat, stateful := Classify(rc.Type)
	c := &Change{
		Address:             rc.Address,
		PreviousAddress:     rc.PreviousAddress,
		Type:                rc.Type,
		Provider:            rc.ProviderName,
		Action:              action,
		ActionReason:        rc.ActionReason,
		CreateBeforeDestroy: action == plan.Replace && rc.Change.CreateBeforeDestroy(),
		Deposed:             rc.Deposed,
		Category:            cat,
		Stateful:            stateful,
		Dangerous:           action == plan.Destroy || action == plan.Replace || cat != CategoryNone,
	}
	if action == plan.Replace {
		for _, rp := range rc.Change.ReplacePaths {
			c.ForcedBy = append(c.ForcedBy, FormatPath(normalizePath(rp)))
		}
	}
	if action == plan.Update || action == plan.Replace {
		for _, d := range DiffAttributes(rc.Change) {
			if action == plan.Replace && d.Unknown && !d.ForcesReplacement {
				c.HiddenComputed++
				continue
			}
			c.Attributes = append(c.Attributes, d)
		}
	}
	return c
}

// normalizePath converts replace_paths segments (strings and JSON numbers)
// into walker segments (strings and ints).
func normalizePath(p []any) []any {
	out := make([]any, 0, len(p))
	for _, seg := range p {
		if n, ok := toInt(seg); ok {
			if _, isString := seg.(string); !isString {
				out = append(out, n)
				continue
			}
		}
		out = append(out, seg)
	}
	return out
}

// Group returns the changes with the given action, in report order.
func (r *Report) Group(a plan.Action) []Change {
	var out []Change
	for _, c := range r.Changes {
		if c.Action == a {
			out = append(out, c)
		}
	}
	return out
}

// HasChanges reports whether the plan changes anything.
func (r *Report) HasChanges() bool { return r.Summary.Total > 0 }

// naturalLess compares strings so that embedded numbers sort numerically,
// e.g. aws_subnet.private[2] < aws_subnet.private[10].
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		ad, bd := unicode.IsDigit(rune(a[0])), unicode.IsDigit(rune(b[0]))
		if ad && bd {
			na, ra := splitDigits(a)
			nb, rb := splitDigits(b)
			ta, tb := strings.TrimLeft(na, "0"), strings.TrimLeft(nb, "0")
			if len(ta) != len(tb) {
				return len(ta) < len(tb)
			}
			if ta != tb {
				return ta < tb
			}
			a, b = ra, rb
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func splitDigits(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i], s[i:]
}
