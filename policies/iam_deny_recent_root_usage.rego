# METADATA
# title: AWS account root user must not be used for routine access
# description: The root user should be reserved for the few tasks only it can perform. Any console sign-in or access key use by the root user within the lookback window (root_usage_lookback_days) is flagged for review.
# custom:
#   controls:
#     - ctrl-cc6-1-014
#     - ctrl-cc6-3-002
#     - ctrl-cc6-3-007
#   cis_aws_foundations_v3:
#     - "1.7"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_recent_root_usage

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

ns_per_day := ((24 * 60) * 60) * 1000000000

used_within_lookback(ts) if {
	lookback_ns := data.root_usage_lookback_days * ns_per_day # regal ignore:unresolved-reference
	time.now_ns() - time.parse_rfc3339_ns(ts) <= lookback_ns
}

violation[{"id": "root_console_used_recently", "remarks": sprintf("root password last used %s", [input.root.password_last_used])}] if {
	input.resource_type == "iam-account"
	used_within_lookback(input.root.password_last_used)
}

violation[{"id": "root_access_key_used_recently", "remarks": sprintf("root access key 1 last used %s", [input.root.access_key_1_last_used_date])}] if {
	input.resource_type == "iam-account"
	used_within_lookback(input.root.access_key_1_last_used_date)
}

violation[{"id": "root_access_key_used_recently", "remarks": sprintf("root access key 2 last used %s", [input.root.access_key_2_last_used_date])}] if {
	input.resource_type == "iam-account"
	used_within_lookback(input.root.access_key_2_last_used_date)
}

title := "AWS account root user must not be used for routine access"
description := "The root user should be reserved for the few tasks only it can perform. Any console sign-in or access key use by the root user within the lookback window (root_usage_lookback_days) is flagged for review."

risk_templates := [{
	"name": "AWS root user used for routine access",
	"title": "AWS account root user has been used recently",
	"statement": "Routine use of the root user bypasses role-based access, least privilege and individual accountability, and increases the chance that the root credentials are exposed.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["root_console_used_recently", "root_access_key_used_recently"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-250",
			"title": "Execution with Unnecessary Privileges",
			"url": "https://cwe.mitre.org/data/definitions/250.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1078.004",
			"title": "Valid Accounts: Cloud Accounts",
			"url": "https://attack.mitre.org/techniques/T1078/004/",
		},
	],
	"remediation": {
		"title": "Review root usage and move routine tasks to IAM roles",
		"description": "Confirm each root sign-in was one of the tasks that require root, under the break-glass procedure, and move anything else to named IAM roles.",
		"tasks": [
			{"title": "Look up the root user's recent activity in CloudTrail"},
			{"title": "Confirm each use was authorised and required root"},
			{"title": "Move recurring tasks to IAM roles with least privilege"},
			{"title": "Alert on future root sign-ins (CloudTrail + EventBridge or GuardDuty)"},
		],
	},
}]
