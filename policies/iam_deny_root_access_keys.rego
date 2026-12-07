# METADATA
# title: AWS account root user must not have active access keys
# description: Access keys for the root user give programmatic, unrestricted access to the account that MFA does not protect. The root user must have no active access keys or signing certificates.
# custom:
#   controls:
#     - ctrl-cc6-1-014
#     - ctrl-cc6-1-015
#     - ctrl-cc6-3-007
#   cis_aws_foundations_v3:
#     - "1.4"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_root_access_keys

violation[{"id": "root_access_key_active", "remarks": "root access key 1 is active"}] if {
	input.resource_type == "iam-account"
	input.root.access_key_1_active == true
}

violation[{"id": "root_access_key_active", "remarks": "root access key 2 is active"}] if {
	input.resource_type == "iam-account"
	input.root.access_key_2_active == true
}

violation[{"id": "root_signing_certificate_active", "remarks": "root signing certificate 1 is active"}] if {
	input.resource_type == "iam-account"
	input.root.cert_1_active == true
}

violation[{"id": "root_signing_certificate_active", "remarks": "root signing certificate 2 is active"}] if {
	input.resource_type == "iam-account"
	input.root.cert_2_active == true
}

title := "AWS account root user must not have active access keys"
description := "Access keys for the root user give programmatic, unrestricted access to the account that MFA does not protect. The root user must have no active access keys or signing certificates."

risk_templates := [{
	"name": "AWS root user has active long-lived credentials",
	"title": "AWS account root user has active access keys or signing certificates",
	"statement": "A leaked root access key gives an attacker unrestricted programmatic control of the account without any MFA challenge, and cannot be limited by IAM or SCP policies.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["root_access_key_active", "root_signing_certificate_active"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-250",
			"title": "Execution with Unnecessary Privileges",
			"url": "https://cwe.mitre.org/data/definitions/250.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1552.001",
			"title": "Unsecured Credentials: Credentials In Files",
			"url": "https://attack.mitre.org/techniques/T1552/001/",
		},
	],
	"remediation": {
		"title": "Delete the root user's access keys and certificates",
		"description": "Move any automation that uses root credentials to an IAM role with least-privilege permissions, then delete the root access keys and signing certificates.",
		"tasks": [
			{"title": "Find what uses the root keys from the credential report's last-used service and region, and CloudTrail"},
			{"title": "Replace that usage with an IAM role"},
			{"title": "Deactivate, then delete, the root access keys and signing certificates"},
		],
	},
}]
