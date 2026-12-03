package render

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/GavinDPinto/tfplan-lens/internal/analyze"
	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
)

type painter struct{ enabled bool }

func (p painter) paint(s string, codes ...string) string {
	if !p.enabled || s == "" {
		return s
	}
	return strings.Join(codes, "") + s + ansiReset
}

func actionColor(a plan.Action) string {
	switch a {
	case plan.Create:
		return ansiGreen
	case plan.Update:
		return ansiYellow
	case plan.Replace, plan.Destroy:
		return ansiRed
	}
	return ansiMagenta
}

func levelColor(l analyze.Level) string {
	switch l {
	case analyze.High:
		return ansiRed
	case analyze.Medium:
		return ansiYellow
	}
	return ansiGreen
}

func renderTerminal(out io.Writer, r *analyze.Report, o Options) error {
	w := bufio.NewWriter(out)
	p := painter{o.Color}
	pf := func(format string, args ...any) { fmt.Fprintf(w, format, args...) }

	header := "Terraform plan summary"
	if o.Title != "" {
		header = o.Title
	}
	pf("%s", p.paint(header, ansiBold))
	if r.TerraformVersion != "" {
		pf("%s", p.paint(" (Terraform "+r.TerraformVersion+")", ansiDim))
	}
	pf("\n\n")

	if r.Errored {
		pf("%s\n\n", p.paint("! Terraform reported errors while planning; this plan is incomplete.", ansiBold, ansiRed))
	}

	// Counts.
	var counts []string
	for _, a := range countOrder {
		info, n := actions[a], count(r, a)
		s := fmt.Sprintf("%s %d %s", info.symbol, n, info.verb)
		if n > 0 {
			s = p.paint(s, actionColor(a))
			if a == plan.Destroy || a == plan.Replace {
				s = p.paint(fmt.Sprintf("%s %d %s", info.symbol, n, info.verb), ansiBold, ansiRed)
			}
		} else {
			s = p.paint(s, ansiDim)
		}
		counts = append(counts, s)
	}
	if r.Summary.Forget > 0 {
		counts = append(counts, p.paint(fmt.Sprintf(". %d to forget", r.Summary.Forget), ansiMagenta))
	}
	pf("  %s\n\n", strings.Join(counts, "   "))

	// Risk.
	pf("%s %s\n", p.paint("Risk:", ansiBold), p.paint(levelTitle(r.Risk.Level), ansiBold, levelColor(r.Risk.Level)))
	for _, reason := range r.Risk.Reasons {
		tag := fmt.Sprintf("%-6s", levelTitle(reason.Severity))
		pf("  %s %s\n", p.paint(tag, levelColor(reason.Severity)), reason.Message)
		max := o.maxResources()
		for i, item := range reason.Items {
			if i == max {
				pf("         %s\n", p.paint(fmt.Sprintf("… and %d more", len(reason.Items)-max), ansiDim))
				break
			}
			line := "         • " + item.Address
			if item.Detail != "" {
				line += p.paint(" ("+item.Detail+")", ansiDim)
			}
			pf("%s\n", line)
		}
	}

	if !r.HasChanges() {
		pf("\n%s\n", p.paint("No changes. Your infrastructure matches the configuration.", ansiGreen))
	}

	// Groups.
	for _, a := range analyze.ActionOrder {
		group := r.Group(a)
		if len(group) == 0 {
			continue
		}
		info := actions[a]
		pf("\n%s\n", p.paint(fmt.Sprintf("%s (%d)", strings.ToUpper(info.title), len(group)), ansiBold, actionColor(a)))
		for _, c := range group {
			writeTerminalChange(w, p, c, info, o)
		}
	}

	if len(r.Ignored) > 0 {
		pf("\n%s\n", p.paint(fmt.Sprintf("Ignored %s via --ignore:", plural(len(r.Ignored), "resource", "resources")), ansiDim))
		for _, addr := range r.Ignored {
			pf("%s\n", p.paint("  "+addr, ansiDim))
		}
	}
	return w.Flush()
}

func writeTerminalChange(w io.Writer, p painter, c analyze.Change, info actionInfo, o Options) {
	symbol := fmt.Sprintf("%3s", info.symbol)
	addr := c.Address
	if c.Dangerous {
		symbol = p.paint(symbol, ansiBold, ansiRed)
		addr = p.paint(addr, ansiBold, ansiRed)
	} else {
		symbol = p.paint(symbol, actionColor(c.Action))
	}
	line := "  " + symbol + " " + addr
	if note := resourceNote(c); note != "" {
		line += "  " + p.paint("["+note+"]", ansiCyan)
	}
	fmt.Fprintln(w, line)

	max := o.maxAttrs()
	for i, d := range c.Attributes {
		if i == max {
			fmt.Fprintf(w, "        %s\n", p.paint(fmt.Sprintf("… %d more attribute changes", len(c.Attributes)-max), ansiDim))
			break
		}
		fmt.Fprintf(w, "        %s\n", terminalAttr(p, d))
	}
	if c.HiddenComputed > 0 {
		fmt.Fprintf(w, "        %s\n", p.paint(fmt.Sprintf("(%s known after apply)", plural(c.HiddenComputed, "computed attribute", "computed attributes")), ansiDim))
	}
}

func terminalAttr(p painter, d analyze.AttrDiff) string {
	var s string
	switch d.Kind() {
	case analyze.Added:
		s = p.paint("+", ansiGreen) + " " + d.Path + " = " + value(d.After)
	case analyze.Removed:
		s = p.paint("-", ansiRed) + " " + d.Path + " = " + value(d.Before)
	default:
		s = p.paint("~", ansiYellow) + " " + d.Path + " = " + value(d.Before) + " -> " + value(d.After)
	}
	if d.ForcesReplacement {
		s += " " + p.paint("# forces replacement", ansiBold, ansiRed)
	}
	return s
}
