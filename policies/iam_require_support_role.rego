# METADATA
# title: AWS account must have a role for managing AWS Support incidents
# description: At least one IAM role must have the AWSSupportAccess managed policy attached, so that named people can open and manage incidents with AWS Support without using the root user.
# custom:
#   controls:
#     - ctrl-cc6-1-025
#     - ctrl-cc6-3-015
#   cis_aws_foundations_v3:
#     - "1.17"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_support_role

violation[{"id": "support_role_missing", "remarks": sprintf("no role has %s attached", [input.support_policy_arn])}] if {
	input.resource_type == "iam-account"
	count(object.get(input, "support_policy_role_names", [])) == 0
}

title := "AWS account must have a role for managing AWS Support incidents"
description := "At least one IAM role must have the AWSSupportAccess managed policy attached, so that named people can open and manage incidents with AWS Support without using the root user."

risk_templates := [{
	"name": "No AWS Support access role",
	"title": "AWS account has no role for managing AWS Support incidents",
	"statement": "Without a designated support role, incident handling with AWS Support either stalls or falls back to the root user or over-privileged users, delaying response and weakening accountability.",
	"likelihood_hint": "low",
	"impact_hint": "moderate",
	"violation_ids": ["support_role_missing"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-250",
		"title": "Execution with Unnecessary Privileges",
		"url": "https://cwe.mitre.org/data/definitions/250.html",
	}],
	"remediation": {
		"title": "Create a support role with AWSSupportAccess",
		"description": "Create an IAM role assumable by the people responsible for AWS Support cases and attach the AWSSupportAccess managed policy.",
		"tasks": [
			{"title": "Create an IAM role trusted by the incident-response group"},
			{"title": "Attach arn:aws:iam::aws:policy/AWSSupportAccess to it"},
			{"title": "Document the role in the incident-response procedure"},
		],
	},
}]
