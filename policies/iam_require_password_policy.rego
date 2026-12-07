# METADATA
# title: AWS account must have a password policy meeting minimum requirements
# description: The account password policy must exist, require at least min_password_length characters and prevent reuse of the last password_reuse_prevention passwords. Character classes listed in required_password_character_classes (symbols, numbers, uppercase, lowercase) must also be required.
# custom:
#   controls:
#     - ctrl-cc6-1-008
#     - ctrl-cc6-1-009
#     - ctrl-cc6-1-010
#   cis_aws_foundations_v3:
#     - "1.8"
#     - "1.9"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_password_policy

import future.keywords.in

# A missing policy is reported once, as password_policy_missing; the gap rules
# below only apply to a policy that exists.

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

character_class_fields := {
	"symbols": "require_symbols",
	"numbers": "require_numbers",
	"uppercase": "require_uppercase_characters",
	"lowercase": "require_lowercase_characters",
}

violation[{"id": "password_policy_missing"}] if {
	input.resource_type == "iam-account"
	not is_object(input.password_policy)
}

violation[{"id": "password_minimum_length_too_short", "remarks": sprintf("minimum length %v, required %v", [got, want])}] if {
	input.resource_type == "iam-account"
	is_object(input.password_policy)
	got := object.get(input.password_policy, "minimum_password_length", 0)
	want := data.min_password_length # regal ignore:unresolved-reference
	got < want
}

violation[{"id": "password_reuse_prevention_too_low", "remarks": sprintf("reuse prevention %v, required %v", [got, want])}] if {
	input.resource_type == "iam-account"
	is_object(input.password_policy)
	got := object.get(input.password_policy, "password_reuse_prevention", 0)
	want := data.password_reuse_prevention # regal ignore:unresolved-reference
	got < want
}

violation[{"id": "password_character_class_not_required", "remarks": sprintf("%s not required", [class])}] if {
	input.resource_type == "iam-account"
	is_object(input.password_policy)
	some class in data.required_password_character_classes # regal ignore:unresolved-reference
	field := character_class_fields[class]
	not object.get(input.password_policy, field, false) == true
}

title := "AWS account must have a password policy meeting minimum requirements"
description := "The account password policy must exist, require at least min_password_length characters and prevent reuse of the last password_reuse_prevention passwords. Character classes listed in required_password_character_classes (symbols, numbers, uppercase, lowercase) must also be required."

risk_templates := [{
	"name": "AWS password policy is missing or weak",
	"title": "AWS account password policy does not meet requirements",
	"statement": "Without a sufficient password policy IAM users can set short or reused passwords, making console sign-in vulnerable to guessing, credential stuffing and reuse of leaked passwords.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": [
		"password_policy_missing",
		"password_minimum_length_too_short",
		"password_reuse_prevention_too_low",
		"password_character_class_not_required",
	],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-521",
			"title": "Weak Password Requirements",
			"url": "https://cwe.mitre.org/data/definitions/521.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1110",
			"title": "Brute Force",
			"url": "https://attack.mitre.org/techniques/T1110/",
		},
	],
	"remediation": {
		"title": "Set an account password policy that meets the requirements",
		"description": "Create or update the IAM account password policy so that it meets the configured minimum length, reuse prevention and character-class requirements.",
		"tasks": [
			{"title": "Run aws iam update-account-password-policy with the required minimum length and reuse prevention"},
			{"title": "Manage the password policy in infrastructure as code so it cannot drift"},
			{"title": "Prefer federated sign-in (IAM Identity Center) over IAM user passwords"},
		],
	},
}]
