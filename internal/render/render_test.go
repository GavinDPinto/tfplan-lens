package render

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GavinDPinto/tfplan-lens/internal/analyze"
	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// Run `go test ./internal/render -update` (or `make golden`) to rewrite the
// golden files after an intentional output change, then review the diff.
var update = flag.Bool("update", false, "rewrite golden files")

var fixtures = []string{"rds_replace", "sg_update", "s3_destroy", "iam_changes", "create_40", "mixed", "no_changes"}

// testdata returns a path under the repository's testdata directory.
func testdata(parts ...string) string {
	return filepath.Join(append([]string{"..", "..", "testdata"}, parts...)...)
}

func analyzeFixture(t *testing.T, name string, opts analyze.Options) *analyze.Report {
	t.Helper()
	data, err := os.ReadFile(testdata("fixtures", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return analyze.Analyze(p, opts)
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading golden file (run `make golden` to create it): %v", err)
	}
	// Tolerate CRLF checkouts on Windows.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (run `make golden` to update)\n%s", path, lineDiff(string(want), string(got)))
	}
}

// lineDiff shows the first differing lines, which is enough to locate a
// golden mismatch without pulling in a diff library.
func lineDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	var sb strings.Builder
	shown := 0
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			sb.WriteString("line " + itoa(i+1) + ":\n  want: " + w + "\n  got:  " + g + "\n")
			if shown++; shown == 5 {
				sb.WriteString("  ...\n")
				break
			}
		}
	}
	return sb.String()
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

var goldenOpts = Options{Version: "v0.0.0-test"}

func TestGoldenMarkdown(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, Markdown, analyzeFixture(t, name, analyze.Options{}), goldenOpts); err != nil {
				t.Fatal(err)
			}
			checkGolden(t, testdata("golden", name+".md"), buf.Bytes())
		})
	}
}

func TestGoldenMarkdownWithOptions(t *testing.T) {
	r := analyzeFixture(t, "mixed", analyze.Options{Ignore: []string{"module.monitoring.*"}})
	var buf bytes.Buffer
	opts := goldenOpts
	opts.Title = "prod / us-east-1"
	opts.MaxAttributes = 2
	opts.MaxResources = 1
	if err := Render(&buf, Markdown, r, opts); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, testdata("golden", "mixed_options.md"), buf.Bytes())
}

func TestGoldenTerminal(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, Terminal, analyzeFixture(t, name, analyze.Options{}), goldenOpts); err != nil {
				t.Fatal(err)
			}
			checkGolden(t, testdata("golden", name+".txt"), buf.Bytes())
		})
	}
}

func TestGoldenJSON(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, JSON, analyzeFixture(t, name, analyze.Options{}), goldenOpts); err != nil {
				t.Fatal(err)
			}
			checkGolden(t, testdata("golden", name+".json"), buf.Bytes())
		})
	}
}

// secrets are raw sensitive values present in the fixtures. They must never
// appear in any output format.
var secrets = []string{
	"correct-horse-battery-staple", // aws_db_instance.orders password (before)
	"n3w-Sup3r-S3cret!",            // aws_db_instance.orders password (after)
	"tok_live_51Hx8sQ2eZvKYlo2C",   // lambda API_TOKEN (name heuristic only)
	"tok_live_99Zz1aB7cDeFgHiJk",
}

func TestNoSensitiveValuesInOutput(t *testing.T) {
	for _, name := range fixtures {
		for _, f := range []Format{Terminal, Markdown, JSON} {
			t.Run(name+"/"+string(f), func(t *testing.T) {
				var buf bytes.Buffer
				if err := Render(&buf, f, analyzeFixture(t, name, analyze.Options{}), Options{Color: true}); err != nil {
					t.Fatal(err)
				}
				for _, s := range secrets {
					if strings.Contains(buf.String(), s) {
						t.Errorf("output contains secret %q", s)
					}
				}
			})
		}
	}
}

func TestTerminalColor(t *testing.T) {
	r := analyzeFixture(t, "s3_destroy", analyze.Options{})
	tests := []struct {
		color bool
		want  bool
	}{{true, true}, {false, false}}
	for _, tt := range tests {
		var buf bytes.Buffer
		if err := Render(&buf, Terminal, r, Options{Color: tt.color}); err != nil {
			t.Fatal(err)
		}
		hasANSI := strings.Contains(buf.String(), "\x1b[")
		if hasANSI != tt.want {
			t.Errorf("Color=%v: ANSI present = %v", tt.color, hasANSI)
		}
		// Dangerous resources are highlighted in bold red.
		if tt.color && !strings.Contains(buf.String(), ansiBold+ansiRed+"aws_s3_bucket.audit_logs"+ansiReset) {
			t.Error("destroyed bucket is not highlighted in red")
		}
	}
}

func TestJSONIsValidAndComplete(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, JSON, analyzeFixture(t, name, analyze.Options{}), Options{Version: "1.2.3"}); err != nil {
				t.Fatal(err)
			}
			var out struct {
				Tool    string `json:"tool"`
				Version string `json:"version"`
				Risk    struct {
					Level   string            `json:"level"`
					Reasons []json.RawMessage `json:"reasons"`
				} `json:"risk"`
				Summary map[string]int    `json:"summary"`
				Changes []json.RawMessage `json:"changes"`
			}
			if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}
			if out.Tool != "tfplan-lens" || out.Version != "1.2.3" {
				t.Errorf("tool/version = %q/%q", out.Tool, out.Version)
			}
			if out.Risk.Level == "" || out.Risk.Reasons == nil || out.Changes == nil {
				t.Errorf("missing fields: %s", buf.String())
			}
			if len(out.Changes) != out.Summary["total"] {
				t.Errorf("changes = %d, total = %d", len(out.Changes), out.Summary["total"])
			}
		})
	}
}

func TestParseFormat(t *testing.T) {
	tests := []struct {
		in      string
		want    Format
		wantErr bool
	}{
		{"", Terminal, false},
		{"terminal", Terminal, false},
		{"TEXT", Terminal, false},
		{"markdown", Markdown, false},
		{"md", Markdown, false},
		{"json", JSON, false},
		{"yaml", "", true},
	}
	for _, tt := range tests {
		got, err := ParseFormat(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ParseFormat(%q) = %q, %v", tt.in, got, err)
		}
	}
}

func TestMarkdownEscaping(t *testing.T) {
	r := &analyze.Report{
		Summary: analyze.Summary{Update: 1, Total: 1},
		Risk: analyze.Risk{Level: analyze.Medium, Reasons: []analyze.Reason{{
			Severity: analyze.Medium, Message: "Policy <b>allows</b> *",
			Items: []analyze.ReasonItem{{Address: "aws_x.y[\"a`b\"]", Detail: "Allow s3:* on *"}},
		}}},
		Changes: []analyze.Change{{
			Address: `aws_x.y["<a>"]`, Action: plan.Update,
			Attributes: []analyze.AttrDiff{{Path: "doc", Before: ptr("```"), After: ptr("x")}},
		}},
	}
	var buf bytes.Buffer
	if err := Render(&buf, Markdown, r, Options{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`Policy &lt;b&gt;allows&lt;/b&gt; \*`,
		"<code>aws_x.y[\"a`b\"]</code> — Allow s3:\\* on \\*",
		`<code>aws_x.y["&lt;a&gt;"]</code>`,
		"- doc = `\u200b``\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestTruncateLongValues(t *testing.T) {
	long := strings.Repeat("x", 500)
	got := value(&long)
	if n := len([]rune(got)); n != maxValueLen {
		t.Errorf("len = %d, want %d", n, maxValueLen)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("truncated value should end with an ellipsis: %q", got)
	}
}

func ptr(s string) *string { return &s }
