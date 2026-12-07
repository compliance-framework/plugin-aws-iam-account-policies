package compliance_framework.iam_deny_root_access_keys

root(overrides) := object.union(
	{"access_key_1_active": false, "access_key_2_active": false, "cert_1_active": false, "cert_2_active": false},
	overrides,
)

test_iam_deny_root_access_keys_pass if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "root": root({})}
}

test_iam_deny_root_access_keys_fail_key_1 if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "root": root({"access_key_1_active": true})}
}

test_iam_deny_root_access_keys_fail_both_keys_counted_separately if {
	count(violation) == 2 with input as {"resource_type": "iam-account", "root": root({"access_key_1_active": true, "access_key_2_active": true})}
}

test_iam_deny_root_access_keys_fail_certificate if {
	violation[{"id": "root_signing_certificate_active", "remarks": "root signing certificate 2 is active"}] with input as {"resource_type": "iam-account", "root": root({"cert_2_active": true})}
}

test_iam_deny_root_access_keys_ignores_other_types if {
	count(violation) == 0 with input as {"resource_type": "iam-user", "root": root({"access_key_1_active": true})}
}
