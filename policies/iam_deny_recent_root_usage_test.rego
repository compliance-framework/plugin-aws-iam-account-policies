package compliance_framework.iam_deny_recent_root_usage

now := time.parse_rfc3339_ns("2026-12-07T00:00:00Z")

root(overrides) := object.union(
	{"password_last_used": null, "access_key_1_last_used_date": null, "access_key_2_last_used_date": null},
	overrides,
)

test_iam_deny_recent_root_usage_pass_never_used if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "root": root({})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 90 # regal ignore:unresolved-reference
}

test_iam_deny_recent_root_usage_fail_console if {
	violation[{"id": "root_console_used_recently", "remarks": "root password last used 2026-12-01T00:00:00Z"}] with input as {"resource_type": "iam-account", "root": root({"password_last_used": "2026-12-01T00:00:00Z"})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 90 # regal ignore:unresolved-reference
}

test_iam_deny_recent_root_usage_fail_access_key if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "root": root({"access_key_2_last_used_date": "2026-11-01T00:00:00Z"})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 90 # regal ignore:unresolved-reference
}

# 2026-09-08T00:00:00Z is exactly 90 days before now: inside the window.
test_iam_deny_recent_root_usage_boundary_exactly_lookback_fails if {
	count(violation) == 1 with input as {"resource_type": "iam-account", "root": root({"password_last_used": "2026-09-08T00:00:00Z"})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 90 # regal ignore:unresolved-reference
}

test_iam_deny_recent_root_usage_boundary_just_outside_passes if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "root": root({"password_last_used": "2026-09-07T23:59:59Z"})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 90 # regal ignore:unresolved-reference
}

test_iam_deny_recent_root_usage_respects_data if {
	count(violation) == 0 with input as {"resource_type": "iam-account", "root": root({"password_last_used": "2026-11-01T00:00:00Z"})}
		with time.now_ns as now
		with data.root_usage_lookback_days as 30 # regal ignore:unresolved-reference
}
