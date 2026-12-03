package analyze

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// decodeChange decodes a plan "change" object the same way plan.Parse does.
func decodeChange(t *testing.T, js string) plan.Change {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(js))
	dec.UseNumber()
	var c plan.Change
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("decoding change: %v", err)
	}
	return c
}

// describe renders a diff compactly for comparisons in tests.
func describe(d AttrDiff) string {
	val := func(p *string) string {
		if p == nil {
			return "null"
		}
		return *p
	}
	var s string
	switch d.Kind() {
	case Added:
		s = "+ " + d.Path + ": " + val(d.After)
	case Removed:
		s = "- " + d.Path + ": " + val(d.Before)
	default:
		s = "~ " + d.Path + ": " + val(d.Before) + " -> " + val(d.After)
	}
	if d.ForcesReplacement {
		s += " [forces]"
	}
	return s
}

func TestDiffAttributes(t *testing.T) {
	tests := []struct {
		name   string
		change string
		want   []string
	}{
		{
			name:   "scalar changes and unchanged attributes",
			change: `{"before":{"a":"x","n":1,"b":true,"same":"s"},"after":{"a":"y","n":2,"b":false,"same":"s"}}`,
			want:   []string{`~ a: "x" -> "y"`, `~ b: true -> false`, `~ n: 1 -> 2`},
		},
		{
			name:   "added and removed map keys",
			change: `{"before":{"tags":{"Name":"web","Old":"1"}},"after":{"tags":{"Name":"web","Owner":"team"}}}`,
			want:   []string{`- tags.Old: "1"`, `+ tags.Owner: "team"`},
		},
		{
			name:   "map keys that are not identifiers are quoted",
			change: `{"before":{"tags":{}},"after":{"tags":{"kubernetes.io/role":"elb"}}}`,
			want:   []string{`+ tags["kubernetes.io/role"]: "elb"`},
		},
		{
			name:   "provider-marked sensitive values are masked",
			change: `{"before":{"password":"old-secret"},"after":{"password":"new-secret"},"before_sensitive":{"password":true},"after_sensitive":{"password":true}}`,
			want:   []string{`~ password: (sensitive) -> (sensitive)`},
		},
		{
			name:   "sensitivity of a whole block applies to its children",
			change: `{"before":{"config":{"host":"a","port":1}},"after":{"config":{"host":"b","port":1}},"after_sensitive":{"config":true}}`,
			want:   []string{`~ config.host: (sensitive) -> (sensitive)`},
		},
		{
			name:   "secret-looking names are masked even when not marked",
			change: `{"before":{"environment":[{"variables":{"API_TOKEN":"abc","DB_PASSWORD":"p1","MODE":"a"}}]},"after":{"environment":[{"variables":{"API_TOKEN":"def","DB_PASSWORD":"p2","MODE":"b"}}]}}`,
			want: []string{
				`~ environment[0].variables.API_TOKEN: (sensitive) -> (sensitive)`,
				`~ environment[0].variables.DB_PASSWORD: (sensitive) -> (sensitive)`,
				`~ environment[0].variables.MODE: "a" -> "b"`,
			},
		},
		{
			name:   "unknown after values",
			change: `{"before":{"arn":"arn:old","records":["a.example.com"]},"after":{"arn":null,"records":null},"after_unknown":{"arn":true,"records":true}}`,
			want:   []string{`~ arn: "arn:old" -> (known after apply)`, `~ records: ["a.example.com"] -> (known after apply)`},
		},
		{
			name:   "unknown attribute that was null before",
			change: `{"before":{},"after":{},"after_unknown":{"endpoint":true}}`,
			want:   []string{`+ endpoint: (known after apply)`},
		},
		{
			name:   "replace paths mark attributes that force replacement",
			change: `{"before":{"storage_encrypted":false,"multi_az":false,"ebs":[{"size":10}]},"after":{"storage_encrypted":true,"multi_az":true,"ebs":[{"size":20}]},"replace_paths":[["storage_encrypted"],["ebs",0,"size"]]}`,
			want:   []string{`~ ebs[0].size: 10 -> 20 [forces]`, `~ multi_az: false -> true`, `~ storage_encrypted: false -> true [forces]`},
		},
		{
			name:   "JSON documents in strings are expanded",
			change: `{"before":{"policy":"{\"Statement\":[{\"Action\":\"s3:GetObject\",\"Effect\":\"Allow\"}]}"},"after":{"policy":"{\"Statement\":[{\"Action\":\"s3:*\",\"Effect\":\"Allow\"}]}"}}`,
			want:   []string{`~ policy.Statement[0].Action: "s3:GetObject" -> "s3:*"`},
		},
		{
			name:   "set insertion is a single addition, not shifted indices",
			change: `{"before":{"ingress":[{"from_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"from_port":22,"cidr_blocks":["0.0.0.0/0"]},{"from_port":443,"cidr_blocks":["10.0.0.0/8"]}]}}`,
			want:   []string{`+ ingress[0].cidr_blocks: ["0.0.0.0/0"]`, `+ ingress[0].from_port: 22`},
		},
		{
			name:   "modified set element is paired with its most similar counterpart",
			change: `{"before":{"parameter":[{"name":"a","value":"1"},{"name":"b","value":"0"}]},"after":{"parameter":[{"name":"b","value":"1"},{"name":"a","value":"1"}]}}`,
			want:   []string{`~ parameter[0].value: "0" -> "1"`},
		},
		{
			name:   "removed list element",
			change: `{"before":{"rule":[{"id":"a"},{"id":"b"}]},"after":{"rule":[{"id":"a"}]}}`,
			want:   []string{`- rule[1].id: "b"`},
		},
		{
			name:   "lists of scalars are compared as a whole",
			change: `{"before":{"subnets":["s-1","s-2"]},"after":{"subnets":["s-1","s-3"]}}`,
			want:   []string{`~ subnets: ["s-1","s-2"] -> ["s-1","s-3"]`},
		},
		{
			name:   "null and empty values are equivalent",
			change: `{"before":{"a":null,"b":[],"c":"","d":{}},"after":{"a":[],"b":null,"c":null,"d":null}}`,
			want:   nil,
		},
		{
			name:   "false is not treated as empty",
			change: `{"before":{"enabled":null},"after":{"enabled":false}}`,
			want:   []string{`+ enabled: false`},
		},
		{
			name:   "type change is a single leaf",
			change: `{"before":{"v":"1"},"after":{"v":{"nested":1}}}`,
			want:   []string{`~ v: "1" -> {"nested":1}`},
		},
		{
			name:   "no differences",
			change: `{"before":{"a":1,"b":[{"c":2}]},"after":{"a":1,"b":[{"c":2}]}}`,
			want:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, d := range DiffAttributes(decodeChange(t, tt.change)) {
				got = append(got, describe(d))
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("diff mismatch\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

func TestDiffFlags(t *testing.T) {
	c := decodeChange(t, `{"before":{"password":"a","id":"x"},"after":{"password":"b"},"after_unknown":{"id":true},"after_sensitive":{"password":true}}`)
	diffs := DiffAttributes(c)
	if len(diffs) != 2 {
		t.Fatalf("got %d diffs, want 2", len(diffs))
	}
	if !diffs[0].Unknown || diffs[0].Path != "id" {
		t.Errorf("id diff = %+v, want unknown", diffs[0])
	}
	if !diffs[1].Sensitive || diffs[1].Path != "password" {
		t.Errorf("password diff = %+v, want sensitive", diffs[1])
	}
}

func TestDiffNeverLeaksSensitiveValues(t *testing.T) {
	c := decodeChange(t, `{
		"before":{"master_password":"hunter2","conn":{"uri":"postgres://u:pw@h/db"},"list":["s3cr3t-a"]},
		"after":{"master_password":"hunter3","conn":{"uri":"postgres://u:pw2@h/db"},"list":["s3cr3t-b"]},
		"before_sensitive":{"conn":{"uri":true},"list":[true]},
		"after_sensitive":{"conn":true,"list":true}}`)
	var buf bytes.Buffer
	for _, d := range DiffAttributes(c) {
		buf.WriteString(describe(d) + "\n")
	}
	for _, secret := range []string{"hunter", "pw@", "pw2@", "s3cr3t"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("output leaks %q:\n%s", secret, buf.String())
		}
	}
}

func TestFormatPath(t *testing.T) {
	tests := []struct {
		path []any
		want string
	}{
		{nil, ""},
		{[]any{"a"}, "a"},
		{[]any{"a", 0, "b"}, "a[0].b"},
		{[]any{"tags", "kubernetes.io/role"}, `tags["kubernetes.io/role"]`},
		{[]any{"tags", "cost-center"}, "tags.cost-center"},
		{[]any{0, "x"}, "[0].x"},
	}
	for _, tt := range tests {
		if got := FormatPath(tt.path); got != tt.want {
			t.Errorf("FormatPath(%v) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestRenderValue(t *testing.T) {
	tests := []struct {
		in   any
		want string
	}{
		{nil, "null"},
		{"a<b>&", `"a<b>&"`},
		{json.Number("1.50"), "1.50"},
		{true, "true"},
		{[]any{"a", json.Number("1")}, `["a",1]`},
		{map[string]any{"b": 1, "a": "x"}, `{"a":"x","b":1}`},
	}
	for _, tt := range tests {
		if got := RenderValue(tt.in); got != tt.want {
			t.Errorf("RenderValue(%v) = %s, want %s", tt.in, got, tt.want)
		}
	}
}
