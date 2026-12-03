package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(name string) string {
	return filepath.Join("..", "..", "testdata", "fixtures", name+".json")
}

type result struct {
	code           int
	stdout, stderr string
}

func run(t *testing.T, stdin io.Reader, env map[string]string, args ...string) result {
	t.Helper()
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	var stdout, stderr bytes.Buffer
	code := Run(args, Env{
		Stdin:   stdin,
		Stdout:  &stdout,
		Stderr:  &stderr,
		Getenv:  func(k string) string { return env[k] },
		IsTTY:   func(io.Writer) bool { return env["TTY"] == "1" },
		Version: "v9.9.9",
	})
	return result{code, stdout.String(), stderr.String()}
}

func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"summary only", []string{fixture("rds_replace")}, ExitOK, "Risk: HIGH", ""},
		{"fail on destroy without destroys", []string{"--fail-on=destroy", fixture("rds_replace")}, ExitOK, "REPLACE (1)", ""},
		{"fail on replace", []string{"--fail-on=replace", fixture("rds_replace")}, ExitFailOn, "REPLACE (1)", "plan replaces 1 resource(s)"},
		{"fail on destroy", []string{"--fail-on", "destroy", fixture("s3_destroy")}, ExitFailOn, "DESTROY (5)", "plan destroys 5 resource(s)"},
		{"fail on high", []string{"--fail-on=high", fixture("iam_changes")}, ExitFailOn, "", "risk is high"},
		{"fail on high with medium plan", []string{"--fail-on=high", fixture("create_40")}, ExitOK, "Risk: MEDIUM", ""},
		{"fail on medium", []string{"--fail-on=medium", fixture("create_40")}, ExitFailOn, "", "risk is medium"},
		{"fail on any", []string{"--fail-on=any", fixture("create_40")}, ExitFailOn, "", "plan changes 40 resource(s)"},
		{"fail on any without changes", []string{"--fail-on=any", fixture("no_changes")}, ExitOK, "No changes", ""},
		{"multiple conditions, comma separated", []string{"--fail-on=destroy,replace", fixture("rds_replace")}, ExitFailOn, "", "--fail-on=destroy,replace"},
		{"multiple conditions reported together", []string{"--fail-on=destroy,high", fixture("s3_destroy")}, ExitFailOn, "", "plan destroys 5 resource(s); risk is high"},
		{"ignore removes the destroy", []string{"--fail-on=destroy", "--ignore=aws_s3_bucket*", fixture("s3_destroy")}, ExitOK, "Ignored 5 resources", ""},
		{"ignore is repeatable", []string{"--fail-on=high", "--ignore", "aws_iam_*", "--ignore", "nothing", fixture("iam_changes")}, ExitOK, "No changes", ""},
		{"flags after the file", []string{fixture("s3_destroy"), "--format", "json", "--fail-on=destroy"}, ExitFailOn, `"tool": "tfplan-lens"`, "plan destroys 5"},
		{"short format flag", []string{"-f", "md", fixture("no_changes")}, ExitOK, "### Terraform plan: 🟢 LOW risk", ""},
		{"title flag", []string{"--format=markdown", "--title=staging", fixture("no_changes")}, ExitOK, "### staging: 🟢 LOW risk", ""},
		{"version", []string{"--version"}, ExitOK, "tfplan-lens v9.9.9", ""},
		{"help", []string{"--help"}, ExitOK, "Usage:", ""},
		{"unknown flag", []string{"--bogus"}, ExitError, "", "flag provided but not defined: -bogus"},
		{"invalid fail-on", []string{"--fail-on=sometimes", fixture("rds_replace")}, ExitError, "", `invalid --fail-on value "sometimes"`},
		{"invalid format", []string{"--format=yaml", fixture("rds_replace")}, ExitError, "", `unknown format "yaml"`},
		{"invalid color", []string{"--color=rainbow", fixture("rds_replace")}, ExitError, "", "invalid --color value"},
		{"two files", []string{fixture("rds_replace"), fixture("s3_destroy")}, ExitError, "", "expected at most one plan file"},
		{"missing file", []string{"does-not-exist.json"}, ExitError, "", "does-not-exist.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, nil, nil, tt.args...)
			if r.code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\nstdout: %s\nstderr: %s", r.code, tt.wantCode, r.stdout, r.stderr)
			}
			if !strings.Contains(r.stdout, tt.wantStdout) {
				t.Errorf("stdout missing %q:\n%s", tt.wantStdout, r.stdout)
			}
			if !strings.Contains(r.stderr, tt.wantStderr) {
				t.Errorf("stderr missing %q:\n%s", tt.wantStderr, r.stderr)
			}
			if tt.wantStderr == "" && r.stderr != "" {
				t.Errorf("unexpected stderr: %s", r.stderr)
			}
		})
	}
}

func TestRunReadsStdin(t *testing.T) {
	data, err := os.ReadFile(fixture("sg_update"))
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--format=json"}, {"--format=json", "-"}} {
		r := run(t, bytes.NewReader(data), nil, args...)
		if r.code != ExitOK {
			t.Fatalf("exit code = %d, stderr: %s", r.code, r.stderr)
		}
		var out struct {
			Summary struct{ Total int } `json:"summary"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
			t.Fatal(err)
		}
		if out.Summary.Total != 4 {
			t.Errorf("total = %d, want 4", out.Summary.Total)
		}
	}
}

func TestRunInvalidInput(t *testing.T) {
	tests := []struct {
		name, input, wantErr string
	}{
		{"binary plan", "PK\x03\x04\x14\x00", "not the binary plan file"},
		{"empty", "", "input is empty"},
		{"not a plan", `{"hello":"world"}`, "no format_version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, strings.NewReader(tt.input), nil)
			if r.code != ExitError || !strings.Contains(r.stderr, tt.wantErr) {
				t.Errorf("code = %d, stderr = %q; want %d and %q", r.code, r.stderr, ExitError, tt.wantErr)
			}
		})
	}
}

func TestColorResolution(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want bool
	}{
		{"auto, not a tty", nil, nil, false},
		{"auto, tty", nil, map[string]string{"TTY": "1"}, true},
		{"auto, tty, NO_COLOR", nil, map[string]string{"TTY": "1", "NO_COLOR": "1"}, false},
		{"auto, tty, dumb terminal", nil, map[string]string{"TTY": "1", "TERM": "dumb"}, false},
		{"always", []string{"--color=always"}, nil, true},
		{"always beats NO_COLOR", []string{"--color=always"}, map[string]string{"NO_COLOR": "1"}, true},
		{"never", []string{"--color=never"}, map[string]string{"TTY": "1"}, false},
		{"--no-color", []string{"--no-color", "--color=always"}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(tt.args, fixture("s3_destroy"))
			r := run(t, nil, tt.env, args...)
			if got := strings.Contains(r.stdout, "\x1b["); got != tt.want {
				t.Errorf("colored = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseFailOn(t *testing.T) {
	tests := []struct {
		in      string
		want    []FailCondition
		wantErr bool
	}{
		{"", nil, false},
		{"destroy", []FailCondition{FailOnDestroy}, false},
		{"DESTROY, replace", []FailCondition{FailOnDestroy, FailOnReplace}, false},
		{"high,medium,any", []FailCondition{FailOnHigh, FailOnMedium, FailOnChanges}, false},
		{"low", nil, true},
	}
	for _, tt := range tests {
		got, err := ParseFailOn(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseFailOn(%q) error = %v", tt.in, err)
			continue
		}
		if len(got) != len(tt.want) {
			t.Errorf("ParseFailOn(%q) = %v, want %v", tt.in, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("ParseFailOn(%q) = %v, want %v", tt.in, got, tt.want)
			}
		}
	}
}
