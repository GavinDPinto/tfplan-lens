package analyze

// Category groups resource types whose changes deserve extra scrutiny.
type Category string

// Sensitive resource categories. The empty Category means "not sensitive".
const (
	CategoryNone            Category = ""
	CategoryDatabase        Category = "database"
	CategoryIAM             Category = "iam"
	CategoryNetworkSecurity Category = "network-security"
	CategoryDNS             Category = "dns"
	CategoryEncryption      Category = "encryption"
	CategoryStorage         Category = "storage"
)

// Label is a short human-readable name for the category.
func (c Category) Label() string {
	switch c {
	case CategoryDatabase:
		return "database"
	case CategoryIAM:
		return "IAM"
	case CategoryNetworkSecurity:
		return "security group / firewall"
	case CategoryDNS:
		return "DNS"
	case CategoryEncryption:
		return "KMS / secrets"
	case CategoryStorage:
		return "storage"
	}
	return ""
}

type typeRule struct {
	pattern  string
	category Category
	// stateful resources hold data that is lost when the object is destroyed.
	stateful bool
}

// typeRules is evaluated in order; the first match wins, so specific stateful
// patterns must come before broader non-stateful ones.
var typeRules = []typeRule{
	// Databases and other data stores.
	{"aws_db_instance", CategoryDatabase, true},
	{"aws_rds_cluster", CategoryDatabase, true},
	{"aws_rds_cluster_instance", CategoryDatabase, true},
	{"aws_rds_global_cluster", CategoryDatabase, true},
	{"aws_dynamodb_table", CategoryDatabase, true},
	{"aws_dynamodb_global_table", CategoryDatabase, true},
	{"aws_elasticache_cluster", CategoryDatabase, true},
	{"aws_elasticache_replication_group", CategoryDatabase, true},
	{"aws_memorydb_cluster", CategoryDatabase, true},
	{"aws_redshift_cluster", CategoryDatabase, true},
	{"aws_redshiftserverless_namespace", CategoryDatabase, true},
	{"aws_docdb_cluster", CategoryDatabase, true},
	{"aws_docdb_cluster_instance", CategoryDatabase, true},
	{"aws_neptune_cluster", CategoryDatabase, true},
	{"aws_opensearch_domain", CategoryDatabase, true},
	{"aws_elasticsearch_domain", CategoryDatabase, true},
	{"google_sql_database_instance", CategoryDatabase, true},
	{"google_sql_database", CategoryDatabase, true},
	{"google_spanner_instance", CategoryDatabase, true},
	{"google_spanner_database", CategoryDatabase, true},
	{"google_bigtable_instance", CategoryDatabase, true},
	{"google_firestore_database", CategoryDatabase, true},
	{"google_redis_instance", CategoryDatabase, true},
	{"azurerm_cosmosdb_account", CategoryDatabase, true},
	{"azurerm_mssql_database", CategoryDatabase, true},
	{"azurerm_mssql_server", CategoryDatabase, true},
	{"azurerm_postgresql_flexible_server", CategoryDatabase, true},
	{"azurerm_mysql_flexible_server", CategoryDatabase, true},
	{"azurerm_redis_cache", CategoryDatabase, true},

	// Identity and access management.
	{"aws_iam_*", CategoryIAM, false},
	{"aws_ssoadmin_*", CategoryIAM, false},
	{"aws_organizations_policy*", CategoryIAM, false},
	{"google_*_iam_*", CategoryIAM, false},
	{"google_service_account*", CategoryIAM, false},
	{"azurerm_role_assignment", CategoryIAM, false},
	{"azurerm_role_definition", CategoryIAM, false},
	{"azuread_*", CategoryIAM, false},

	// Network security.
	{"aws_security_group", CategoryNetworkSecurity, false},
	{"aws_security_group_rule", CategoryNetworkSecurity, false},
	{"aws_default_security_group", CategoryNetworkSecurity, false},
	{"aws_vpc_security_group_ingress_rule", CategoryNetworkSecurity, false},
	{"aws_vpc_security_group_egress_rule", CategoryNetworkSecurity, false},
	{"aws_network_acl*", CategoryNetworkSecurity, false},
	{"aws_default_network_acl", CategoryNetworkSecurity, false},
	{"aws_wafv2_*", CategoryNetworkSecurity, false},
	{"google_compute_firewall*", CategoryNetworkSecurity, false},
	{"azurerm_network_security_group", CategoryNetworkSecurity, false},
	{"azurerm_network_security_rule", CategoryNetworkSecurity, false},

	// DNS.
	{"aws_route53_*", CategoryDNS, false},
	{"google_dns_*", CategoryDNS, false},
	{"azurerm_dns_*", CategoryDNS, false},
	{"azurerm_private_dns_*", CategoryDNS, false},
	{"cloudflare_record", CategoryDNS, false},
	{"cloudflare_dns_record", CategoryDNS, false},
	{"cloudflare_zone", CategoryDNS, false},

	// Encryption keys and secrets. Destroying a key makes data encrypted with it unrecoverable.
	{"aws_kms_key", CategoryEncryption, true},
	{"aws_kms_*", CategoryEncryption, false},
	{"aws_secretsmanager_secret", CategoryEncryption, true},
	{"aws_secretsmanager_*", CategoryEncryption, false},
	{"google_kms_crypto_key", CategoryEncryption, true},
	{"google_kms_*", CategoryEncryption, false},
	{"google_secret_manager_*", CategoryEncryption, false},
	{"azurerm_key_vault", CategoryEncryption, true},
	{"azurerm_key_vault_key", CategoryEncryption, true},
	{"azurerm_key_vault_*", CategoryEncryption, false},

	// Object storage and volumes.
	{"aws_s3_bucket", CategoryStorage, true},
	{"aws_s3_bucket_*", CategoryStorage, false},
	{"aws_efs_file_system", CategoryStorage, true},
	{"aws_ebs_volume", CategoryStorage, true},
	{"aws_fsx_*_file_system", CategoryStorage, true},
	{"google_storage_bucket", CategoryStorage, true},
	{"google_storage_bucket_*", CategoryStorage, false},
	{"google_compute_disk", CategoryStorage, true},
	{"azurerm_storage_account", CategoryStorage, true},
	{"azurerm_storage_container", CategoryStorage, true},
	{"azurerm_managed_disk", CategoryStorage, true},
}

// Classify returns the sensitive category of a resource type and whether
// destroying an instance of it loses data.
func Classify(resourceType string) (cat Category, stateful bool) {
	for _, r := range typeRules {
		if Match(r.pattern, resourceType) {
			return r.category, r.stateful
		}
	}
	return CategoryNone, false
}
