package compliance_framework.iam_require_support_role

arn := "arn:aws:iam::aws:policy/AWSSupportAccess"

test_iam_require_support_role_pass if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "support_policy_arn": arn, "support_policy_role_names": ["support"]}
}

test_iam_require_support_role_fail if {
	violation[{"id": "support_role_missing", "remarks": "no role has arn:aws:iam::aws:policy/AWSSupportAccess attached"}] with input as {"resource_type": "iam-account", "support_policy_arn": arn, "support_policy_role_names": []}
}

test_iam_require_support_role_fail_missing_field if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "support_policy_arn": arn}
}

test_iam_require_support_role_ignores_other_types if {
	count(violation) == 0 with input as {"resource_type": "iam-role", "support_policy_arn": arn, "support_policy_role_names": []}
}
