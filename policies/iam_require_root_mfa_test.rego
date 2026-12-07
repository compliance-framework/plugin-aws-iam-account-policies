package compliance_framework.iam_require_root_mfa

test_iam_require_root_mfa_pass if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "root": {"mfa_active": true}}
}

test_iam_require_root_mfa_fail if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "root": {"mfa_active": false}}
}

test_iam_require_root_mfa_fail_missing_field if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "root": {}}
}

test_iam_require_root_mfa_ignores_other_types if {
	count(violation) == 0 with input as {"resource_type": "iam-user", "root": {"mfa_active": false}}
}
