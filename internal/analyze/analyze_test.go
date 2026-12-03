package analyze

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

func loadFixture(t *testing.T, name string) *plan.Plan {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", "fixtures", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := plan.Decode(f)
	if err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
	return p
}

// reasonsByMessage indexes reasons for assertions.
func reasonsByMessage(r *Report) map[string]Reason {
	out := map[string]Reason{}
	for _, rs := range r.Risk.Reasons {
		out[rs.Message] = rs
	}
	return out
}

func TestAnalyzeFixtures(t *testing.T) {
	tests := []struct {
		fixture string
		ignore  []string
		summary Summary
		level   Level
		// reasons maps expected reason messages to the addresses they list.
		reasons map[string][]string
		// dangerous lists addresses that must be flagged dangerous.
		dangerous []string
	}{
		{
			fixture: "rds_replace",
			summary: Summary{Update: 2, Replace: 1, Total: 3},
			level:   High,
			reasons: map[string][]string{
				"Stateful database replaced — the existing object and its data are destroyed": {"aws_db_instance.orders"},
				"DNS resource modified": {"aws_route53_record.orders_db"},
			},
			dangerous: []string{"aws_db_instance.orders", "aws_route53_record.orders_db"},
		},
		{
			fixture: "sg_update",
			summary: Summary{Create: 1, Update: 2, Destroy: 1, Total: 4},
			level:   High,
			reasons: map[string][]string{
				"Ingress opened to the internet on non-web ports": {"aws_security_group.bastion"},
				"Ingress opened to the internet on HTTP/HTTPS":    {"aws_security_group.web_alb"},
				"Security group / firewall resource destroyed":    {"aws_security_group_rule.legacy_office_ssh"},
				"Security group / firewall resource modified":     {"aws_security_group.bastion", "aws_security_group.web_alb"},
			},
			dangerous: []string{"aws_security_group.bastion", "aws_security_group_rule.legacy_office_ssh"},
		},
		{
			fixture: "s3_destroy",
			summary: Summary{Destroy: 5, Total: 5},
			level:   High,
			reasons: map[string][]string{
				"Stateful storage destroyed — data will be permanently lost": {"aws_s3_bucket.audit_logs"},
			},
			dangerous: []string{"aws_s3_bucket.audit_logs", "aws_s3_bucket_versioning.audit_logs"},
		},
		{
			fixture: "iam_changes",
			summary: Summary{Create: 2, Update: 2, Destroy: 1, Total: 5},
			level:   High,
			reasons: map[string][]string{
				"AdministratorAccess policy attached":            {"aws_iam_role_policy_attachment.break_glass_admin"},
				"Trust policy allows wildcard OIDC subjects":     {"aws_iam_role.github_actions"},
				"IAM policy grants wildcard service permissions": {"aws_iam_policy.deploy"},
				"IAM resource destroyed":                         {"aws_iam_user.legacy_ci"},
			},
		},
		{
			fixture: "create_40",
			summary: Summary{Create: 40, Total: 40},
			level:   Medium,
			reasons: map[string][]string{
				"Ingress opened to the internet on HTTP/HTTPS": {"module.app.aws_security_group.alb"},
				"IAM resource created":                         {"module.app.aws_iam_role.task_execution", "module.app.aws_iam_role_policy_attachment.task_execution"},
			},
		},
		{
			fixture: "create_40",
			ignore:  []string{"module.app.aws_security_group.*"},
			summary: Summary{Create: 38, Total: 38, Ignored: 2},
			level:   Low,
			reasons: map[string][]string{
				"No destroys, replacements or changes to existing sensitive resources": nil,
			},
		},
		{
			fixture: "mixed",
			summary: Summary{Create: 3, Update: 4, Replace: 2, Destroy: 1, Forget: 1, Total: 11},
			level:   High,
			reasons: map[string][]string{
				"Deletion protection disabled":                        {"aws_dynamodb_table.sessions"},
				"Resource replaced":                                   {`aws_instance.worker["blue"]`, "module.app.aws_ecs_task_definition.api"},
				"Resource destroyed":                                  {"aws_instance.legacy"},
				"Removed from state without being destroyed (forget)": {"aws_ssm_parameter.feature_flags"},
			},
			dangerous: []string{"aws_dynamodb_table.sessions", "aws_kms_key.app"},
		},
		{
			fixture: "mixed",
			ignore:  []string{"module.*", "aws_instance.*", "aws_dynamodb_table.sessions"},
			summary: Summary{Create: 1, Update: 2, Forget: 1, Total: 4, Ignored: 7},
			level:   Medium,
		},
		{
			fixture: "no_changes",
			summary: Summary{},
			level:   Low,
			reasons: map[string][]string{"No changes": nil},
		},
	}
	for _, tt := range tests {
		name := tt.fixture
		if len(tt.ignore) > 0 {
			name += "/ignore=" + strings.Join(tt.ignore, ",")
		}
		t.Run(name, func(t *testing.T) {
			r := Analyze(loadFixture(t, tt.fixture), Options{Ignore: tt.ignore})
			if r.Summary != tt.summary {
				t.Errorf("summary = %+v, want %+v", r.Summary, tt.summary)
			}
			if r.Risk.Level != tt.level {
				t.Errorf("risk = %s, want %s (reasons: %+v)", r.Risk.Level, tt.level, r.Risk.Reasons)
			}
			got := reasonsByMessage(r)
			for msg, addrs := range tt.reasons {
				rs, ok := got[msg]
				if !ok {
					t.Errorf("missing reason %q; got %v", msg, keys(got))
					continue
				}
				var gotAddrs []string
				for _, it := range rs.Items {
					gotAddrs = append(gotAddrs, it.Address)
				}
				if fmt.Sprint(gotAddrs) != fmt.Sprint(addrs) {
					t.Errorf("reason %q addresses = %v, want %v", msg, gotAddrs, addrs)
				}
			}
			for _, addr := range tt.dangerous {
				found := false
				for _, c := range r.Changes {
					if c.Address == addr {
						found = true
						if !c.Dangerous {
							t.Errorf("%s not flagged dangerous", addr)
						}
					}
				}
				if !found {
					t.Errorf("%s not in report", addr)
				}
			}
			if len(r.Changes) != r.Summary.Total {
				t.Errorf("len(changes) = %d, total = %d", len(r.Changes), r.Summary.Total)
			}
		})
	}
}

func keys(m map[string]Reason) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestChangeOrdering(t *testing.T) {
	r := Analyze(loadFixture(t, "mixed"), Options{})
	var got []string
	for _, c := range r.Changes {
		got = append(got, string(c.Action)+" "+c.Address)
	}
	want := []string{
		"destroy aws_instance.legacy",
		`replace aws_instance.worker["blue"]`,
		"replace module.app.aws_ecs_task_definition.api",
		"update aws_dynamodb_table.sessions",
		"update aws_kms_key.app",
		"update aws_lambda_function.thumbnailer",
		"update module.app.aws_ecs_service.api",
		"forget aws_ssm_parameter.feature_flags",
		"create aws_cloudwatch_log_group.thumbnailer",
		"create module.monitoring.aws_cloudwatch_metric_alarm.api_5xx",
		"create module.monitoring.aws_cloudwatch_metric_alarm.api_latency",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("order:\n got %q\nwant %q", got, want)
	}
}

func TestReplaceHidesComputedAttributes(t *testing.T) {
	r := Analyze(loadFixture(t, "rds_replace"), Options{})
	db := r.Group(plan.Replace)[0]
	if db.HiddenComputed != 9 {
		t.Errorf("HiddenComputed = %d, want 9", db.HiddenComputed)
	}
	if fmt.Sprint(db.ForcedBy) != "[storage_encrypted kms_key_id]" {
		t.Errorf("ForcedBy = %v", db.ForcedBy)
	}
	for _, a := range db.Attributes {
		if a.Unknown {
			t.Errorf("unknown attribute %s should be hidden", a.Path)
		}
	}
}

func TestNaturalLess(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"a[2]", "a[10]", true},
		{"a[10]", "a[2]", false},
		{"a", "b", true},
		{"a", "a[0]", true},
		{"x007", "x7", false},
		{"x7", "x007", false},
	}
	for _, tt := range tests {
		if got := naturalLess(tt.a, tt.b); got != tt.want {
			t.Errorf("naturalLess(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}
