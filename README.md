# plugin-aws-iam-account-policies

OPA policy bundle for [plugin-aws-iam](https://github.com/compliance-framework/plugin-aws-iam). Account-level AWS IAM checks: root user, password policy and support access. Evaluated once per account against the `iam-account` subject.

The plugin runs this bundle against the right subjects because its name contains `iam-account-policies`.

## Policies

| Policy | Checks that | SOC 2 controls | CIS AWS v3 |
|--------|-------------|----------------|------------|
| `iam_deny_recent_root_usage` | AWS account root user must not be used for routine access | ctrl-cc6-1-014, ctrl-cc6-3-002, ctrl-cc6-3-007 | 1.7 |
| `iam_deny_root_access_keys` | AWS account root user must not have active access keys | ctrl-cc6-1-014, ctrl-cc6-1-015, ctrl-cc6-3-007 | 1.4 |
| `iam_require_password_policy` | AWS account must have a password policy meeting minimum requirements | ctrl-cc6-1-008, ctrl-cc6-1-009, ctrl-cc6-1-010 | 1.8, 1.9 |
| `iam_require_root_mfa` | AWS account root user must have MFA enabled | ctrl-cc6-1-004, ctrl-cc6-1-005, ctrl-cc6-1-014 | 1.5 |
| `iam_require_support_role` | AWS account must have a role for managing AWS Support incidents | ctrl-cc6-1-025, ctrl-cc6-3-015 | 1.17 |

The full mapping, with the input fields each policy reads, is in plugin-aws-iam's `docs/control-mapping.md`.

## data.json reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `root_usage_lookback_days` | `number` | `90` | Flag any root sign-in or root key use within this many days |
| `min_password_length` | `number` | `14` | Minimum IAM password length |
| `password_reuse_prevention` | `number` | `24` | Previous passwords that cannot be reused |
| `required_password_character_classes` | `string[]` | `[]` | Character classes the policy must require: `symbols`, `numbers`, `uppercase`, `lowercase` |

The CCF agent does not read `data.json` from OCI bundles: copy every key into the agent's `policy_data` (see plugin-aws-iam's `examples/agent-config.yaml`).

## Development

```sh
make test       # opa test policies
make validate   # opa check policies
make build      # dist/bundle.tar.gz
```

CI also runs `opa fmt`, `opa check --strict` and Regal.

## Adding a policy

1. Add `policies/iam_<check>.rego` with package `compliance_framework.iam_<check>`, a `# METADATA` block whose `custom.controls` lists at least one control ID, `title`, `description` and `risk_templates` whose `violation_ids` match the rule's `id`s.
2. Guard every rule with `input.resource_type == "iam-account"`, and write negations as `not input.x == value` so a missing field is a violation.
3. Read every threshold from `data` and add its default to `policies/data.json`.
4. Add `policies/iam_<check>_test.rego` with a passing test, a failing test and boundary tests for each threshold. Pin the clock with `with time.now_ns as ...` for date checks.
