package analyze

import (
	"fmt"
	"strings"
	"testing"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// planOf builds a plan from resource_changes JSON objects.
func planOf(t *testing.T, changes ...string) *plan.Plan {
	t.Helper()
	p, err := plan.Parse([]byte(`{"format_version":"1.2","terraform_version":"1.9.5","resource_changes":[` + strings.Join(changes, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func rc(addr, typ, actions, before, after string) string {
	return fmt.Sprintf(`{"address":%q,"mode":"managed","type":%q,"change":{"actions":%s,"before":%s,"after":%s}}`, addr, typ, actions, before, after)
}

func policyJSON(statement string) string {
	return fmt.Sprintf("%q", `{"Version":"2012-10-17","Statement":[`+statement+`]}`)
}

func TestRiskRules(t *testing.T) {
	sg := func(ingress string) string {
		return `{"name":"sg","ingress":[` + ingress + `]}`
	}
	sshWorld := `{"cidr_blocks":["0.0.0.0/0"],"from_port":22,"to_port":22,"protocol":"tcp"}`
	httpsWorld := `{"cidr_blocks":["0.0.0.0/0"],"from_port":443,"to_port":443,"protocol":"tcp"}`
	allWorld := `{"cidr_blocks":[],"ipv6_cidr_blocks":["::/0"],"from_port":0,"to_port":0,"protocol":"-1"}`
	vpnSSH := `{"cidr_blocks":["10.0.0.0/8"],"from_port":22,"to_port":22,"protocol":"tcp"}`

	tests := []struct {
		name    string
		changes []string
		level   Level
		message string // expected reason (substring match); "" = none expected beyond level
		detail  string // expected detail of the first item of that reason
		absent  string // reason that must not be present
	}{
		{
			name:    "non-sensitive create is low",
			changes: []string{rc("aws_instance.web", "aws_instance", `["create"]`, `null`, `{"ami":"ami-1"}`)},
			level:   Low,
			message: "No destroys, replacements",
		},
		{
			name:    "non-sensitive update is low",
			changes: []string{rc("aws_instance.web", "aws_instance", `["update"]`, `{"instance_type":"t3.small"}`, `{"instance_type":"t3.large"}`)},
			level:   Low,
		},
		{
			name:    "non-sensitive destroy is medium",
			changes: []string{rc("aws_instance.web", "aws_instance", `["delete"]`, `{"ami":"ami-1"}`, `null`)},
			level:   Medium,
			message: "Resource destroyed",
		},
		{
			name:    "non-sensitive replace is medium",
			changes: []string{rc("aws_instance.web", "aws_instance", `["delete","create"]`, `{"ami":"ami-1"}`, `{"ami":"ami-2"}`)},
			level:   Medium,
			message: "Resource replaced",
		},
		{
			name:    "stateful destroy is high",
			changes: []string{rc("aws_dynamodb_table.t", "aws_dynamodb_table", `["delete"]`, `{"name":"t"}`, `null`)},
			level:   High,
			message: "Stateful database destroyed",
		},
		{
			name:    "database destroy without final snapshot says so",
			changes: []string{rc("aws_db_instance.db", "aws_db_instance", `["delete"]`, `{"skip_final_snapshot":true}`, `null`)},
			level:   High,
			message: "Stateful database destroyed",
			detail:  "no final snapshot (skip_final_snapshot = true)",
		},
		{
			name:    "sensitive non-stateful replace is high",
			changes: []string{rc("aws_iam_role.r", "aws_iam_role", `["create","delete"]`, `{"name":"a"}`, `{"name":"b"}`)},
			level:   High,
			message: "IAM resource replaced",
		},
		{
			name:    "sensitive update is medium",
			changes: []string{rc("aws_route53_record.www", "aws_route53_record", `["update"]`, `{"ttl":300}`, `{"ttl":60}`)},
			level:   Medium,
			message: "DNS resource modified",
			detail:  "changes ttl",
		},
		{
			name:    "sensitive create is low but listed",
			changes: []string{rc("aws_kms_key.k", "aws_kms_key", `["create"]`, `null`, `{"description":"k"}`)},
			level:   Low,
			message: "KMS / secrets resource created",
		},
		{
			name:    "opening SSH to the world is high",
			changes: []string{rc("aws_security_group.sg", "aws_security_group", `["update"]`, sg(vpnSSH), sg(vpnSSH+","+sshWorld))},
			level:   High,
			message: "Ingress opened to the internet on non-web ports",
			detail:  "tcp port 22 from 0.0.0.0/0",
		},
		{
			name:    "opening HTTPS to the world is medium",
			changes: []string{rc("aws_security_group.sg", "aws_security_group", `["create"]`, `null`, sg(httpsWorld))},
			level:   Medium,
			message: "Ingress opened to the internet on HTTP/HTTPS",
		},
		{
			name:    "all protocols from ::/0 is high",
			changes: []string{rc("aws_security_group.sg", "aws_security_group", `["update"]`, sg(``), sg(allWorld))},
			level:   High,
			message: "non-web ports",
			detail:  "all protocols all ports from ::/0",
		},
		{
			name:    "existing world rule is not reported again",
			changes: []string{rc("aws_security_group.sg", "aws_security_group", `["update"]`, `{"name":"a","ingress":[`+sshWorld+`]}`, `{"name":"b","ingress":[`+sshWorld+`]}`)},
			level:   Medium,
			absent:  "Ingress opened",
		},
		{
			name:    "egress to the world is fine",
			changes: []string{rc("aws_security_group.sg", "aws_security_group", `["create"]`, `null`, `{"egress":[`+sshWorld+`]}`)},
			level:   Low,
			absent:  "Ingress opened",
		},
		{
			name:    "standalone ingress rule",
			changes: []string{rc("aws_security_group_rule.r", "aws_security_group_rule", `["create"]`, `null`, `{"type":"ingress","cidr_blocks":["0.0.0.0/0"],"from_port":3389,"to_port":3389,"protocol":"tcp"}`)},
			level:   High,
			detail:  "tcp port 3389 from 0.0.0.0/0",
			message: "non-web ports",
		},
		{
			name:    "vpc ingress rule resource",
			changes: []string{rc("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", `["create"]`, `null`, `{"cidr_ipv4":"0.0.0.0/0","from_port":5432,"to_port":5432,"ip_protocol":"tcp"}`)},
			level:   High,
			detail:  "tcp port 5432 from 0.0.0.0/0",
			message: "non-web ports",
		},
		{
			name:    "full admin policy is high",
			changes: []string{rc("aws_iam_policy.p", "aws_iam_policy", `["create"]`, `null`, `{"policy":`+policyJSON(`{"Effect":"Allow","Action":"*","Resource":"*"}`)+`}`)},
			level:   High,
			message: "IAM policy grants full admin",
			detail:  "Allow * on *",
		},
		{
			name:    "Deny statements are ignored",
			changes: []string{rc("aws_iam_policy.p", "aws_iam_policy", `["create"]`, `null`, `{"policy":`+policyJSON(`{"Effect":"Deny","Action":"*","Resource":"*"}`)+`}`)},
			level:   Low,
			absent:  "IAM policy grants",
		},
		{
			name:    "service wildcard is medium",
			changes: []string{rc("aws_iam_role_policy.p", "aws_iam_role_policy", `["create"]`, `null`, `{"policy":`+policyJSON(`{"Effect":"Allow","Action":["s3:GetObject","s3:*"],"Resource":["arn:aws:s3:::b","arn:aws:s3:::b/*"]}`)+`}`)},
			level:   Medium,
			message: "wildcard service permissions",
			detail:  "Allow s3:* on arn:aws:s3:::b, arn:aws:s3:::b/*",
		},
		{
			name:    "any principal in trust policy is high",
			changes: []string{rc("aws_iam_role.r", "aws_iam_role", `["create"]`, `null`, `{"assume_role_policy":`+policyJSON(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`)+`}`)},
			level:   High,
			message: "Policy allows any principal",
		},
		{
			name:    "AdministratorAccess attachment is high",
			changes: []string{rc("aws_iam_user_policy_attachment.a", "aws_iam_user_policy_attachment", `["create"]`, `null`, `{"policy_arn":"arn:aws:iam::aws:policy/AdministratorAccess"}`)},
			level:   High,
			message: "AdministratorAccess policy attached",
		},
		{
			name:    "disabling deletion protection is high",
			changes: []string{rc("aws_rds_cluster.c", "aws_rds_cluster", `["update"]`, `{"deletion_protection":true}`, `{"deletion_protection":false}`)},
			level:   High,
			message: "Deletion protection disabled",
		},
		{
			name:    "deletion protection on a non-sensitive resource is still high",
			changes: []string{rc("aws_lb.alb", "aws_lb", `["update"]`, `{"deletion_protection_enabled":true}`, `{"deletion_protection_enabled":false}`)},
			level:   High,
			message: "Deletion protection disabled",
		},
		{
			name:    "weakening S3 public access block is high",
			changes: []string{rc("aws_s3_bucket_public_access_block.b", "aws_s3_bucket_public_access_block", `["update"]`, `{"block_public_acls":true,"block_public_policy":true}`, `{"block_public_acls":true,"block_public_policy":false}`)},
			level:   High,
			message: "S3 public access block weakened",
			detail:  "block_public_policy = false",
		},
		{
			name:    "forget is medium",
			changes: []string{rc("aws_instance.web", "aws_instance", `["forget"]`, `{"ami":"a"}`, `null`)},
			level:   Medium,
			message: "forget",
		},
		{
			name: "data sources and no-ops are ignored",
			changes: []string{
				`{"address":"data.aws_iam_policy_document.p","mode":"data","type":"aws_iam_policy_document","change":{"actions":["read"],"before":null,"after":{}}}`,
				rc("aws_s3_bucket.b", "aws_s3_bucket", `["no-op"]`, `{"bucket":"b"}`, `{"bucket":"b"}`),
			},
			level:   Low,
			message: "No changes",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Analyze(planOf(t, tt.changes...), Options{})
			if r.Risk.Level != tt.level {
				t.Errorf("level = %s, want %s; reasons %+v", r.Risk.Level, tt.level, r.Risk.Reasons)
			}
			if tt.message != "" {
				rs, ok := findReason(r, tt.message)
				if !ok {
					t.Fatalf("no reason containing %q; got %+v", tt.message, r.Risk.Reasons)
				}
				if tt.detail != "" && (len(rs.Items) == 0 || rs.Items[0].Detail != tt.detail) {
					t.Errorf("detail = %+v, want %q", rs.Items, tt.detail)
				}
			}
			if tt.absent != "" {
				if rs, ok := findReason(r, tt.absent); ok {
					t.Errorf("unexpected reason %+v", rs)
				}
			}
		})
	}
}

func findReason(r *Report, substr string) (Reason, bool) {
	for _, rs := range r.Risk.Reasons {
		if strings.Contains(rs.Message, substr) {
			return rs, true
		}
	}
	return Reason{}, false
}

func TestLargePlanIsMedium(t *testing.T) {
	var changes []string
	for i := 0; i < largePlanThreshold; i++ {
		changes = append(changes, rc(fmt.Sprintf("aws_instance.web[%d]", i), "aws_instance", `["create"]`, `null`, `{}`))
	}
	r := Analyze(planOf(t, changes...), Options{})
	if r.Risk.Level != Medium {
		t.Errorf("level = %s, want medium", r.Risk.Level)
	}
	if _, ok := findReason(r, "Large change set (50 resources)"); !ok {
		t.Errorf("missing large change set reason: %+v", r.Risk.Reasons)
	}
}

func TestErroredPlanIsHigh(t *testing.T) {
	p := planOf(t)
	p.Errored = true
	r := Analyze(p, Options{})
	if r.Risk.Level != High {
		t.Errorf("level = %s, want high", r.Risk.Level)
	}
}

func TestReasonsSortedBySeverity(t *testing.T) {
	r := Analyze(planOf(t,
		rc("aws_kms_key.k", "aws_kms_key", `["create"]`, `null`, `{}`),
		rc("aws_instance.a", "aws_instance", `["delete"]`, `{}`, `null`),
		rc("aws_s3_bucket.b", "aws_s3_bucket", `["delete"]`, `{}`, `null`),
	), Options{})
	var got []Level
	for _, rs := range r.Risk.Reasons {
		got = append(got, rs.Severity)
	}
	if fmt.Sprint(got) != "[high medium low]" {
		t.Errorf("severities = %v", got)
	}
}

func TestLevelRank(t *testing.T) {
	if !(Low.Rank() < Medium.Rank() && Medium.Rank() < High.Rank() && Level("").Rank() < Low.Rank()) {
		t.Error("levels are not ordered")
	}
}
