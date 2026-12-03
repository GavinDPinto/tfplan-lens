package plan

import (
	"errors"
	"strings"
	"testing"
)

func TestChangeAction(t *testing.T) {
	tests := []struct {
		actions []string
		want    Action
		cbd     bool
	}{
		{[]string{"create"}, Create, false},
		{[]string{"update"}, Update, false},
		{[]string{"delete"}, Destroy, false},
		{[]string{"read"}, Read, false},
		{[]string{"forget"}, Forget, false},
		{[]string{"no-op"}, NoOp, false},
		{nil, NoOp, false},
		{[]string{"delete", "create"}, Replace, false},
		{[]string{"create", "delete"}, Replace, true},
		{[]string{"something", "new"}, Action("something,new"), false},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.actions, "+"), func(t *testing.T) {
			c := Change{Actions: tt.actions}
			if got := c.Action(); got != tt.want {
				t.Errorf("Action() = %q, want %q", got, tt.want)
			}
			if got := c.CreateBeforeDestroy(); got != tt.cbd {
				t.Errorf("CreateBeforeDestroy() = %v, want %v", got, tt.cbd)
			}
		})
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string
		check   func(t *testing.T, p *Plan)
	}{
		{
			name:  "minimal plan",
			input: `{"format_version":"1.2","terraform_version":"1.9.5","resource_changes":[{"address":"aws_vpc.main","type":"aws_vpc","change":{"actions":["create"],"after":{"cidr_block":"10.0.0.0/16","enable_dns_support":true}}}]}`,
			check: func(t *testing.T, p *Plan) {
				if p.TerraformVersion != "1.9.5" || len(p.ResourceChanges) != 1 {
					t.Fatalf("unexpected plan: %+v", p)
				}
				after := p.ResourceChanges[0].Change.After.(map[string]any)
				if after["cidr_block"] != "10.0.0.0/16" {
					t.Errorf("cidr_block = %v", after["cidr_block"])
				}
			},
		},
		{
			name:  "numbers keep their text",
			input: `{"format_version":"1.0","resource_changes":[{"change":{"actions":["update"],"after":{"size":12345678901234567890}}}]}`,
			check: func(t *testing.T, p *Plan) {
				after := p.ResourceChanges[0].Change.After.(map[string]any)
				if got := after["size"].(interface{ String() string }).String(); got != "12345678901234567890" {
					t.Errorf("size = %s", got)
				}
			},
		},
		{name: "leading whitespace", input: "\n\t " + `{"format_version":"1.2"}`},
		{name: "empty", input: "  ", wantErr: "input is empty"},
		{name: "binary plan file", input: "PK\x03\x04tfplan", wantErr: "not JSON"},
		{name: "invalid JSON", input: `{"format_version":`, wantErr: "decoding plan JSON"},
		{name: "state instead of plan", input: `{"values":{}}`, wantErr: "no format_version"},
		{name: "unsupported major version", input: `{"format_version":"2.0"}`, wantErr: "unsupported plan format_version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Decode(strings.NewReader(tt.input))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, p)
			}
		})
	}
}

func TestParseBinaryIsErrNotJSON(t *testing.T) {
	_, err := Parse([]byte("PK\x03\x04"))
	if !errors.Is(err, ErrNotJSON) {
		t.Fatalf("err = %v, want ErrNotJSON", err)
	}
}
