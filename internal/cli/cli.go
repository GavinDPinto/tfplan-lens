// Package cli implements the tfplan-lens command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/GavinDPinto/tfplan-lens/internal/analyze"
	"github.com/GavinDPinto/tfplan-lens/internal/plan"
	"github.com/GavinDPinto/tfplan-lens/internal/render"
)

// Exit codes.
const (
	ExitOK     = 0 // summary printed, no --fail-on condition met
	ExitFailOn = 1 // summary printed, a --fail-on condition was met
	ExitError  = 2 // bad usage or unreadable input
)

// Env is the process environment the CLI needs; it is injectable for tests.
type Env struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Getenv  func(string) string
	IsTTY   func(io.Writer) bool
	Version string
}

// FailCondition is a --fail-on value.
type FailCondition string

// Supported --fail-on conditions.
const (
	FailOnDestroy FailCondition = "destroy"
	FailOnReplace FailCondition = "replace"
	FailOnHigh    FailCondition = "high"
	FailOnMedium  FailCondition = "medium"
	FailOnChanges FailCondition = "any"
)

var allFailConditions = []FailCondition{FailOnDestroy, FailOnReplace, FailOnHigh, FailOnMedium, FailOnChanges}

// ParseFailOn parses a comma-separated list of fail conditions.
func ParseFailOn(s string) ([]FailCondition, error) {
	var out []FailCondition
	for _, part := range splitList(s) {
		c := FailCondition(strings.ToLower(part))
		valid := false
		for _, known := range allFailConditions {
			if c == known {
				valid = true
			}
		}
		if !valid {
			return nil, fmt.Errorf("invalid --fail-on value %q (want destroy, replace, high, medium or any)", part)
		}
		out = append(out, c)
	}
	return out, nil
}

// Check returns a description of every condition the report meets.
func Check(conds []FailCondition, r *analyze.Report) []string {
	var hits []string
	for _, c := range conds {
		switch c {
		case FailOnDestroy:
			if r.Summary.Destroy > 0 {
				hits = append(hits, fmt.Sprintf("plan destroys %d resource(s)", r.Summary.Destroy))
			}
		case FailOnReplace:
			if r.Summary.Replace > 0 {
				hits = append(hits, fmt.Sprintf("plan replaces %d resource(s)", r.Summary.Replace))
			}
		case FailOnHigh:
			if r.Risk.Level == analyze.High {
				hits = append(hits, "risk is high")
			}
		case FailOnMedium:
			if r.Risk.Level.Rank() >= analyze.Medium.Rank() {
				hits = append(hits, fmt.Sprintf("risk is %s", r.Risk.Level))
			}
		case FailOnChanges:
			if r.Summary.Total > 0 {
				hits = append(hits, fmt.Sprintf("plan changes %d resource(s)", r.Summary.Total))
			}
		}
	}
	return hits
}

// listFlag collects repeatable, comma-separated flag values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error {
	*l = append(*l, splitList(s)...)
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const usage = `tfplan-lens turns Terraform JSON plans into readable, risk-scored summaries.

Usage:
  terraform show -json plan.out | tfplan-lens [flags]
  tfplan-lens [flags] plan.json

Flags:
  -f, --format string    output format: terminal, markdown or json (default "terminal")
      --fail-on list     exit 1 when the plan matches any of: destroy, replace,
                         high, medium, any (comma-separated or repeated)
      --ignore glob      skip resources whose address matches the glob; * matches
                         anything, ? one character (comma-separated or repeated)
      --title string     heading for the summary (e.g. the workspace name)
      --color string     terminal colors: auto, always or never (default "auto")
      --no-color         same as --color=never
      --max-attrs int    attribute changes shown per resource (default 30)
  -v, --version          print the version and exit
  -h, --help             show this help

Exit codes:
  0  summary printed
  1  summary printed and a --fail-on condition was met
  2  usage error or invalid input
`

// Run executes the CLI and returns the process exit code.
func Run(args []string, env Env) int {
	fs := flag.NewFlagSet("tfplan-lens", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		format, failOn, title, color string
		noColor, showVersion, help   bool
		maxAttrs                     int
		ignore                       listFlag
	)
	fs.StringVar(&format, "format", "terminal", "")
	fs.StringVar(&format, "f", "terminal", "")
	fs.StringVar(&failOn, "fail-on", "", "")
	fs.Var(&ignore, "ignore", "")
	fs.StringVar(&title, "title", "", "")
	fs.StringVar(&color, "color", "auto", "")
	fs.BoolVar(&noColor, "no-color", false, "")
	fs.IntVar(&maxAttrs, "max-attrs", 0, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "v", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")

	// Allow flags after positional arguments (`tfplan-lens plan.json --format md`).
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(env.Stdout, usage)
				return ExitOK
			}
			return usageError(env, err.Error())
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}

	if help {
		fmt.Fprint(env.Stdout, usage)
		return ExitOK
	}
	if showVersion {
		fmt.Fprintf(env.Stdout, "tfplan-lens %s\n", env.Version)
		return ExitOK
	}
	if len(positional) > 1 {
		return usageError(env, "expected at most one plan file, got "+strings.Join(positional, ", "))
	}

	f, err := render.ParseFormat(format)
	if err != nil {
		return usageError(env, err.Error())
	}
	conds, err := ParseFailOn(failOn)
	if err != nil {
		return usageError(env, err.Error())
	}
	useColor, err := resolveColor(color, noColor, env)
	if err != nil {
		return usageError(env, err.Error())
	}

	input := env.Stdin
	source := "stdin"
	if len(positional) == 1 && positional[0] != "-" {
		file, err := os.Open(positional[0])
		if err != nil {
			fmt.Fprintf(env.Stderr, "tfplan-lens: %v\n", err)
			return ExitError
		}
		defer file.Close()
		input, source = file, positional[0]
	} else if isTerminalReader(env.Stdin) {
		return usageError(env, "no plan given: pipe `terraform show -json plan.out` into tfplan-lens or pass a file")
	}

	p, err := plan.Decode(input)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tfplan-lens: %s: %v\n", source, err)
		return ExitError
	}

	report := analyze.Analyze(p, analyze.Options{Ignore: ignore})
	opts := render.Options{Color: useColor, Version: env.Version, Title: title, MaxAttributes: maxAttrs}
	if err := render.Render(env.Stdout, f, report, opts); err != nil {
		fmt.Fprintf(env.Stderr, "tfplan-lens: writing output: %v\n", err)
		return ExitError
	}

	if hits := Check(conds, report); len(hits) > 0 {
		fmt.Fprintf(env.Stderr, "tfplan-lens: failing (--fail-on=%s): %s\n", strings.Join(splitList(failOn), ","), strings.Join(hits, "; "))
		return ExitFailOn
	}
	return ExitOK
}

func usageError(env Env, msg string) int {
	fmt.Fprintf(env.Stderr, "tfplan-lens: %s\nRun 'tfplan-lens --help' for usage.\n", msg)
	return ExitError
}

func resolveColor(mode string, noColor bool, env Env) (bool, error) {
	if noColor {
		return false, nil
	}
	switch strings.ToLower(mode) {
	case "always", "true", "yes":
		return true, nil
	case "never", "false", "no":
		return false, nil
	case "auto", "":
		if env.Getenv != nil && env.Getenv("NO_COLOR") != "" {
			return false, nil
		}
		if env.Getenv != nil && env.Getenv("TERM") == "dumb" {
			return false, nil
		}
		return env.IsTTY != nil && env.IsTTY(env.Stdout), nil
	}
	return false, fmt.Errorf("invalid --color value %q (want auto, always or never)", mode)
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return isCharDevice(f)
}

// IsTerminal reports whether w is an interactive terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isCharDevice(f)
}

func isCharDevice(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
