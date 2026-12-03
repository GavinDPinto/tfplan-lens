# tfplan-lens

[![CI](https://github.com/GavinDPinto/tfplan-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/GavinDPinto/tfplan-lens/actions/workflows/ci.yml)

`tfplan-lens` turns `terraform show -json plan.out` output into a short, readable summary that shows what is risky in the plan.

- Changes are grouped by action (**destroy, replace, update, create**), with counts at the top.
- Dangerous changes are shown in red: destroys, replacements (including the attributes that force replacement), and changes to sensitive resource types (databases, IAM, security groups, DNS, KMS/secrets, S3 buckets).
- Updates show attribute-level diffs (`before -> after`). Sensitive values are masked, and so are values whose names look like secrets.
- Each plan gets a **risk score** (low / medium / high) with the reasons listed.
- Output formats: colored **terminal**, **Markdown** for pull request comments, and **JSON** for scripts.
- Built for CI: `--fail-on=destroy|replace|high` exits non-zero, and `--ignore` skips resources by address glob.
- Ships a **GitHub Action** that posts one sticky PR comment and updates it on every push.

A single static binary with no dependencies outside the Go standard library. It needs no cloud credentials and reads only the plan JSON.

![tfplan-lens terminal output](docs/terminal.png)

## Install

**Go** (1.24+):

```bash
go install github.com/GavinDPinto/tfplan-lens/cmd/tfplan-lens@latest
```

**Prebuilt binaries** for Linux, macOS and Windows (amd64 and arm64) are attached to every [release](https://github.com/GavinDPinto/tfplan-lens/releases):

```bash
curl -fsSL https://github.com/GavinDPinto/tfplan-lens/releases/latest/download/tfplan-lens_linux_amd64.tar.gz | tar -xz tfplan-lens
sudo mv tfplan-lens /usr/local/bin/
```

Asset names follow `tfplan-lens_<os>_<arch>.tar.gz` (`.zip` on Windows). Each release also includes a `checksums.txt` file.

**From source:**

```bash
git clone https://github.com/GavinDPinto/tfplan-lens && cd tfplan-lens
make build   # writes ./bin/tfplan-lens
```

## Usage

```bash
terraform plan -out=plan.out
terraform show -json plan.out | tfplan-lens
```

Or save the JSON first and pass the file:

```bash
terraform show -json plan.out > plan.json
tfplan-lens plan.json
```

### Examples

Markdown for a pull request comment:

```bash
tfplan-lens --format=markdown --title="prod (us-east-1)" plan.json > comment.md
```

Fail a CI job if anything would be destroyed or replaced. The summary is still printed:

```bash
tfplan-lens --fail-on=destroy,replace plan.json
```

Fail only when the overall risk is high, and leave out noisy monitoring resources:

```bash
tfplan-lens --fail-on=high --ignore='module.monitoring.*' --ignore='aws_cloudwatch_*' plan.json
```

Read the risk level and counts in a script:

```bash
tfplan-lens --format=json plan.json | jq -r '.risk.level, .summary'
```

Keep colors when output is piped (the GitHub Actions log renders ANSI colors):

```bash
tfplan-lens --color=always plan.json | less -R
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `-f`, `--format` | `terminal` | `terminal`, `markdown` (`md`) or `json`. |
| `--fail-on` | | Exit `1` when the plan matches any of `destroy`, `replace`, `high`, `medium`, `any`. Separate values with commas or repeat the flag. |
| `--ignore` | | Skip resources whose address matches a glob. `*` matches anything (dots and brackets included), `?` matches one character. Separate values with commas or repeat the flag. Ignored resources don't count toward totals or risk, and they are listed at the end of the output. |
| `--title` | | Heading for the summary, such as a workspace or environment name. |
| `--color` | `auto` | `auto`, `always` or `never`. `auto` uses color only on a TTY and respects `NO_COLOR`. |
| `--no-color` | | Same as `--color=never`. |
| `--max-attrs` | `30` | Maximum attribute changes shown per resource (JSON output always includes all of them). |
| `-v`, `--version` | | Print the version. |

Flags can go before or after the file name.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Summary printed. |
| `1` | Summary printed, and a `--fail-on` condition matched (stderr says which). |
| `2` | Usage error or invalid input, such as a binary plan file passed instead of its JSON. |

## Risk scoring

Each change is checked against the rules below. The plan's risk level is the highest severity found, and every rule that fired is listed with the resources it applies to.

| Severity | Rule |
|---|---|
| 🔴 High | A **stateful** resource is destroyed or replaced: databases (RDS, Aurora, DynamoDB, ElastiCache, Redshift, OpenSearch, Cloud SQL, Cosmos DB, …), S3/GCS buckets, EBS/EFS volumes, KMS keys, secrets. Notes `skip_final_snapshot = true` and `force_destroy = true`. |
| 🔴 High | Any other sensitive resource (IAM, security group/firewall, DNS, KMS/secrets, bucket configuration) is destroyed or replaced. |
| 🔴 High | A security group or firewall newly allows ingress from `0.0.0.0/0` or `::/0` on ports other than 80 and 443. |
| 🔴 High | An IAM policy newly grants `Action: "*"`, allows any principal (`"*"`), trusts wildcard OIDC subjects (for example `repo:org/*` for GitHub Actions), or attaches `AdministratorAccess`. |
| 🔴 High | `deletion_protection` (or `deletion_protection_enabled`) changes from `true` to `false`. |
| 🔴 High | An S3 public access block setting is turned off. |
| 🔴 High | Terraform reported errors while planning (`errored: true`). |
| 🟠 Medium | A non-sensitive resource is destroyed or replaced. |
| 🟠 Medium | A sensitive resource is modified in place. |
| 🟠 Medium | Ingress from the internet on HTTP/HTTPS only (80/443), or an IAM grant of a service wildcard such as `s3:*`. |
| 🟠 Medium | A resource is removed from state without being destroyed (`removed { lifecycle { destroy = false } }`). |
| 🟠 Medium | The plan changes 50 or more resources. |
| 🟢 Low | Everything else. Creating sensitive resources is listed for visibility but does not raise the level. |

Content rules (ingress, IAM, deletion protection) only fire for settings that are new in this plan, so existing configuration isn't reported again on every run.

### Sensitive values

Values are replaced with `(sensitive)` in every output format when either:

- Terraform marks them sensitive (`before_sensitive` / `after_sensitive`, including whole blocks), or
- the attribute name looks like a secret (`password`, `secret`, `token`, `private_key`, `api_key`, `access_key`, `credential`, `connection_string`), even if the provider didn't mark it. This catches cases like Lambda environment variables.

Values that Terraform only learns during apply are shown as `(known after apply)`. For replaced resources, computed attributes that only change because they become unknown (ids, ARNs, endpoints) are collapsed into a count.

### Readable diffs

- JSON documents stored as strings, such as IAM policies and ECS container definitions, are decoded so the diff points at the field that changed: `policy.Statement[1].Action = "ecr:*"`.
- Sets of blocks (for example security group `ingress` rules) are matched by content, so adding one rule shows as one addition rather than a cascade of shifted indices.
- Null and empty values (`null`, `""`, `[]`, `{}`) are treated as equal.

## GitHub Action

The action installs `tfplan-lens`, summarizes the plan, writes the result to the job summary, and posts **one sticky comment** on the pull request. Later runs update that comment instead of adding new ones. If `fail-on` matches, the comment is posted first and then the step fails.

```yaml
name: Terraform plan

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write   # needed to post the comment

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=plan.out
      - run: terraform show -json plan.out > plan.json

      - uses: GavinDPinto/tfplan-lens@v1
        with:
          plan: plan.json
          fail-on: destroy,high
          ignore: |
            module.monitoring.*
```

You can also pass the binary `plan.out` directly. The action then runs `terraform show -json` itself, which needs Terraform on `PATH` and an initialized working directory.

**Several environments on one PR:** give each run its own `title` (or `comment-key`) to get one comment per environment:

```yaml
    strategy:
      matrix:
        env: [staging, prod]
    steps:
      # ... terraform plan for ${{ matrix.env }} ...
      - uses: GavinDPinto/tfplan-lens@v1
        with:
          plan: envs/${{ matrix.env }}/plan.json
          title: ${{ matrix.env }}
```

### Inputs

| Input | Default | Description |
|---|---|---|
| `plan` | *(required)* | Plan JSON, or a binary plan file, relative to `working-directory`. |
| `working-directory` | `.` | Directory to run in. |
| `fail-on` | | Comma-separated: `destroy`, `replace`, `high`, `medium`, `any`. |
| `ignore` | | Address globs, separated by commas or newlines. |
| `title` | | Summary heading. Also the default `comment-key`. |
| `comment` | `true` | Post or update the sticky PR comment. |
| `comment-key` | title or `default` | Identifies the sticky comment. |
| `step-summary` | `true` | Also write the summary to the job summary. |
| `github-token` | `${{ github.token }}` | Token used for the comment. Needs `pull-requests: write`. |
| `version` | `latest` | Release tag to install (such as `v1.2.0`), `latest`, or `source` to build the action's own checkout (needs Go). |

### Outputs

`risk`, `create`, `update`, `replace`, `destroy`, `total`, `failed`, `markdown-file`, `json-file`, `comment-url`.

```yaml
      - uses: GavinDPinto/tfplan-lens@v1
        id: lens
        with:
          plan: plan.json
      - if: steps.lens.outputs.risk == 'high'
        run: echo "Needs a second reviewer"
```

On pull requests from forks, `GITHUB_TOKEN` is read-only. In that case the action logs a warning instead of failing, and the summary is still available in the job summary.

## JSON output

```jsonc
{
  "tool": "tfplan-lens",
  "version": "v1.0.0",
  "terraform_version": "1.9.5",
  "summary": { "create": 0, "update": 2, "replace": 1, "destroy": 0, "total": 3 },
  "risk": {
    "level": "high",
    "reasons": [
      {
        "severity": "high",
        "message": "Stateful database replaced — the existing object and its data are destroyed",
        "resources": [
          { "address": "aws_db_instance.orders", "detail": "forced by storage_encrypted, kms_key_id; no final snapshot (skip_final_snapshot = true)" }
        ]
      }
    ]
  },
  "changes": [
    {
      "address": "aws_db_instance.orders",
      "type": "aws_db_instance",
      "action": "replace",
      "category": "database",
      "stateful": true,
      "dangerous": true,
      "forced_by": ["storage_encrypted", "kms_key_id"],
      "attributes": [
        { "path": "storage_encrypted", "before": false, "after": true, "forces_replacement": true },
        { "path": "password", "before": "(sensitive)", "after": "(sensitive)", "sensitive": true }
      ],
      "hidden_computed": 9
    }
  ]
}
```

`action` is one of `create`, `update`, `replace`, `destroy` or `forget`. No-op changes and data source reads are left out. See [`testdata/golden/*.json`](testdata/golden) for complete examples.

## Development

```bash
make test        # unit + golden tests
make check       # gofmt, go vet, tests with the race detector (what CI runs)
make demo        # print the summary of every sample plan
make golden      # regenerate golden files after an intentional output change
make snapshot    # build release archives locally with GoReleaser
```

```
cmd/tfplan-lens/     entry point
internal/plan/       decoding of `terraform show -json` output
internal/analyze/    grouping, attribute diffs, masking, risk rules
internal/render/     terminal, Markdown and JSON output
internal/cli/        flags, --fail-on, exit codes
testdata/fixtures/   sample AWS plans (no cloud credentials needed)
testdata/golden/     expected output for each fixture (.md, .txt, .json)
action.yml           the GitHub Action
```

The fixtures are realistic `terraform show -json` documents (format 1.2, Terraform 1.9) for common scenarios:

| Fixture | Scenario |
|---|---|
| `rds_replace.json` | Enabling encryption forces an RDS Postgres replacement, plus a parameter group update and DNS record change |
| `sg_update.json` | Security groups gain SSH from `0.0.0.0/0` and HTTPS from the internet; a legacy rule is deleted |
| `s3_destroy.json` | An audit-log bucket and its configuration resources are destroyed |
| `iam_changes.json` | OIDC trust broadened to `repo:acme/*`, `ecr:*` granted, `AdministratorAccess` attached, a user deleted |
| `create_40.json` | 40 resources created: a VPC across 3 AZs plus an ECS Fargate service behind an ALB |
| `mixed.json` | Modules, deposed objects, `-replace`, create-before-destroy, `forget`, disabled deletion protection, data sources, no-ops |
| `no_changes.json` | Nothing to do |

The tests are table-driven. Golden tests render every fixture in all three formats and compare the result byte for byte with `testdata/golden`. A separate test checks that none of the secrets planted in the fixtures appear in any output.

### Releasing

Push a tag such as `v1.0.0`. The [release workflow](.github/workflows/release.yml) runs GoReleaser, which builds archives for linux/darwin/windows × amd64/arm64 and publishes them with checksums. To let users pin `GavinDPinto/tfplan-lens@v1`, also move a `v1` tag to the latest `v1.x.y` release.
