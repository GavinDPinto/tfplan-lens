package analyze

import "testing"

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"aws_s3_bucket.logs", "aws_s3_bucket.logs", true},
		{"aws_s3_bucket.logs", "aws_s3_bucket.logs2", false},
		{"*", "anything[0]", true},
		{"*", "", true},
		{"", "", true},
		{"", "x", false},
		{"module.monitoring.*", "module.monitoring.aws_cloudwatch_metric_alarm.cpu", true},
		{"module.monitoring.*", "module.app.aws_cloudwatch_metric_alarm.cpu", false},
		{"*.aws_cloudwatch_*", "module.a.aws_cloudwatch_log_group.x", true},
		{"aws_instance.web[?]", "aws_instance.web[3]", true},
		{"aws_instance.web[?]", "aws_instance.web[12]", false},
		{`aws_instance.worker["blue"]`, `aws_instance.worker["blue"]`, true},
		{`aws_instance.worker["*"]`, `aws_instance.worker["green"]`, true},
		{"aws_*_policy*", "aws_iam_policy.deploy", true},
		{"*logs", "aws_s3_bucket.audit_logs", true},
		{"*logs", "aws_s3_bucket.audit_logs_v2", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"**", "x.y", true},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"~"+tt.name, func(t *testing.T) {
			if got := Match(tt.pattern, tt.name); got != tt.want {
				t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
			}
		})
	}
}

func TestMatchAny(t *testing.T) {
	p, ok := MatchAny([]string{"aws_iam_*", "module.x.*"}, "module.x.aws_vpc.this")
	if !ok || p != "module.x.*" {
		t.Fatalf("MatchAny = %q, %v", p, ok)
	}
	if _, ok := MatchAny(nil, "aws_vpc.this"); ok {
		t.Fatal("MatchAny with no patterns matched")
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		typ      string
		cat      Category
		stateful bool
	}{
		{"aws_db_instance", CategoryDatabase, true},
		{"aws_rds_cluster", CategoryDatabase, true},
		{"aws_dynamodb_table", CategoryDatabase, true},
		{"google_sql_database_instance", CategoryDatabase, true},
		{"aws_db_parameter_group", CategoryNone, false},
		{"aws_iam_role", CategoryIAM, false},
		{"aws_iam_role_policy_attachment", CategoryIAM, false},
		{"google_project_iam_member", CategoryIAM, false},
		{"azurerm_role_assignment", CategoryIAM, false},
		{"aws_security_group", CategoryNetworkSecurity, false},
		{"aws_vpc_security_group_ingress_rule", CategoryNetworkSecurity, false},
		{"google_compute_firewall", CategoryNetworkSecurity, false},
		{"aws_route53_record", CategoryDNS, false},
		{"cloudflare_record", CategoryDNS, false},
		{"aws_kms_key", CategoryEncryption, true},
		{"aws_kms_alias", CategoryEncryption, false},
		{"aws_secretsmanager_secret", CategoryEncryption, true},
		{"aws_s3_bucket", CategoryStorage, true},
		{"aws_s3_bucket_versioning", CategoryStorage, false},
		{"aws_s3_object", CategoryNone, false},
		{"aws_ebs_volume", CategoryStorage, true},
		{"aws_instance", CategoryNone, false},
		{"aws_vpc", CategoryNone, false},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			cat, stateful := Classify(tt.typ)
			if cat != tt.cat || stateful != tt.stateful {
				t.Errorf("Classify(%q) = %q, %v; want %q, %v", tt.typ, cat, stateful, tt.cat, tt.stateful)
			}
		})
	}
}
