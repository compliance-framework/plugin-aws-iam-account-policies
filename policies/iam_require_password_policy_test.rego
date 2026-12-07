package compliance_framework.iam_require_password_policy

good_policy := {
	"minimum_password_length": 14,
	"password_reuse_prevention": 24,
	"require_symbols": true,
	"require_numbers": false,
	"require_uppercase_characters": false,
	"require_lowercase_characters": false,
}

test_iam_require_password_policy_pass if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "password_policy": good_policy}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as ["symbols"] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_fail_missing if {
	violation[{"id": "password_policy_missing"}] with input as {"resource_type": "iam-account", "password_policy": null}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as [] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_fail_missing_reported_once if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "password_policy": null}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as ["symbols"] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_boundary_length_one_below_fails if {
	violation[{"id": "password_minimum_length_too_short", "remarks": "minimum length 13, required 14"}] with input as {"resource_type": "iam-account", "password_policy": object.union(good_policy, {"minimum_password_length": 13})}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as [] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_boundary_reuse_exact_passes if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "password_policy": object.union(good_policy, {"password_reuse_prevention": 24})}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as [] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_boundary_reuse_one_below_fails if {
	violation[{"id": "password_reuse_prevention_too_low", "remarks": "reuse prevention 23, required 24"}] with input as {"resource_type": "iam-account", "password_policy": object.union(good_policy, {"password_reuse_prevention": 23})}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as [] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_fail_character_class if {
	violation[{"id": "password_character_class_not_required", "remarks": "numbers not required"}] with input as {"resource_type": "iam-account", "password_policy": good_policy}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as ["symbols", "numbers"] # regal ignore:unresolved-reference
}

test_iam_require_password_policy_ignores_other_types if {
	count(violation) == 0 with input as {"resource_type": "iam-user", "password_policy": null}
		with data.min_password_length as 14 # regal ignore:unresolved-reference
		with data.password_reuse_prevention as 24 # regal ignore:unresolved-reference
		with data.required_password_character_classes as [] # regal ignore:unresolved-reference
}
