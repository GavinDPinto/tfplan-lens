// Package render formats an analyze.Report for terminals, Markdown (pull
// request comments) and JSON.
package render

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/GavinDPinto/tfplan-lens/internal/analyze"
	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// Format is an output format.
type Format string

// Supported formats.
const (
	Terminal Format = "terminal"
	Markdown Format = "markdown"
	JSON     Format = "json"
)

// ParseFormat validates a format name. "md" and "text" are accepted aliases.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "terminal", "text", "term", "":
		return Terminal, nil
	case "markdown", "md":
		return Markdown, nil
	case "json":
		return JSON, nil
	}
	return "", fmt.Errorf("unknown format %q (want terminal, markdown or json)", s)
}

// Options control rendering.
type Options struct {
	// Color enables ANSI colors in terminal output.
	Color bool
	// Version of tfplan-lens, shown in the Markdown footer and JSON output.
	Version string
	// Title overrides the Markdown heading, e.g. to name a workspace.
	Title string
	// MaxAttributes caps the attribute diffs shown per resource (0 = default).
	MaxAttributes int
	// MaxResources caps the resources listed per reason (0 = default).
	MaxResources int
}

const (
	defaultMaxAttributes = 30
	defaultMaxResources  = 5
	maxValueLen          = 100
)

func (o Options) maxAttrs() int {
	if o.MaxAttributes > 0 {
		return o.MaxAttributes
	}
	return defaultMaxAttributes
}

func (o Options) maxResources() int {
	if o.MaxResources > 0 {
		return o.MaxResources
	}
	return defaultMaxResources
}

// Render writes r to w in format f.
func Render(w io.Writer, f Format, r *analyze.Report, o Options) error {
	switch f {
	case Markdown:
		return renderMarkdown(w, r, o)
	case JSON:
		return renderJSON(w, r, o)
	default:
		return renderTerminal(w, r, o)
	}
}

// actionInfo describes how each action group is presented.
type actionInfo struct {
	title  string // group heading
	symbol string // Terraform-style prefix
	emoji  string
	verb   string // for the counts line
}

var actions = map[plan.Action]actionInfo{
	plan.Create:  {"Create", "+", "➕", "to create"},
	plan.Update:  {"Update", "~", "🔄", "to update"},
	plan.Replace: {"Replace", "-/+", "♻️", "to replace"},
	plan.Destroy: {"Destroy", "-", "🗑️", "to destroy"},
	plan.Forget:  {"Forget", ".", "👋", "to forget"},
}

func count(r *analyze.Report, a plan.Action) int {
	switch a {
	case plan.Create:
		return r.Summary.Create
	case plan.Update:
		return r.Summary.Update
	case plan.Replace:
		return r.Summary.Replace
	case plan.Destroy:
		return r.Summary.Destroy
	case plan.Forget:
		return r.Summary.Forget
	}
	return 0
}

// countOrder is the order of the counts line, matching Terraform's own summary.
var countOrder = []plan.Action{plan.Create, plan.Update, plan.Replace, plan.Destroy}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func value(p *string) string {
	if p == nil {
		return "null"
	}
	return truncate(*p, maxValueLen)
}

// resourceNote describes a change in a few words, e.g. "database, deposed".
func resourceNote(c analyze.Change) string {
	var parts []string
	if c.Category != analyze.CategoryNone {
		parts = append(parts, c.Category.Label())
	}
	if c.Deposed != "" {
		parts = append(parts, "deposed object "+c.Deposed)
	}
	if c.PreviousAddress != "" {
		parts = append(parts, "moved from "+c.PreviousAddress)
	}
	if c.Action == plan.Replace {
		if c.CreateBeforeDestroy {
			parts = append(parts, "create before destroy")
		}
		switch c.ActionReason {
		case "replace_by_request":
			parts = append(parts, "requested with -replace")
		case "replace_by_triggers":
			parts = append(parts, "replace_triggered_by")
		case "replace_because_tainted":
			parts = append(parts, "tainted")
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, singular, pluralForm string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, pluralForm)
}

func levelTitle(l analyze.Level) string {
	return strings.ToUpper(string(l))
}
