# METADATA
# title: AWS account root user must have MFA enabled
# description: The root user has unrestricted access to every resource in the account. It must be protected by multi-factor authentication so that a leaked password alone cannot be used to sign in.
# custom:
#   controls:
#     - ctrl-cc6-1-004
#     - ctrl-cc6-1-005
#     - ctrl-cc6-1-014
#   cis_aws_foundations_v3:
#     - "1.5"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_root_mfa

violation[{"id": "root_mfa_not_enabled"}] if {
	input.resource_type == "iam-account"
	not input.root.mfa_active == true
}

title := "AWS account root user must have MFA enabled"
description := "The root user has unrestricted access to every resource in the account. It must be protected by multi-factor authentication so that a leaked password alone cannot be used to sign in."

risk_templates := [{
	"name": "AWS root user without MFA",
	"title": "AWS account root user is not protected by MFA",
	"statement": "Anyone who obtains the root user's password can take full, unrestricted control of the AWS account, including closing it, changing billing and deleting every resource. No other control in the account can restrict the root user.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["root_mfa_not_enabled"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-308",
			"title": "Use of Single-factor Authentication",
			"url": "https://cwe.mitre.org/data/definitions/308.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1078.004",
			"title": "Valid Accounts: Cloud Accounts",
			"url": "https://attack.mitre.org/techniques/T1078/004/",
		},
	],
	"remediation": {
		"title": "Enable MFA on the root user",
		"description": "Register a hardware or virtual MFA device (or passkey) for the root user and store it under the organisation's break-glass procedure.",
		"tasks": [
			{"title": "Sign in as the root user and open Security credentials"},
			{"title": "Assign an MFA device, preferably a hardware security key"},
			{"title": "Record custody of the MFA device in the break-glass procedure"},
			{"title": "Confirm the credential report shows mfa_active=true for <root_account>"},
		],
	},
}]
