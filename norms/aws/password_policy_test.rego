package nomos.norms.aws.password_policy_test

import data.nomos.norms.aws.password_policy

test_no_policy if {
	some d in password_policy.deviation with input as {"item": {"attrs": {"password_policy": false}}}
	d.cites == ["password_policy"]
}

test_short_and_forgetful if {
	count(password_policy.deviation) == 2 with input as {"item": {"attrs": {"password_policy": true, "password_minimum_length": 8, "password_reuse_prevention": 0}}}
}

test_long_and_remembered if {
	count(password_policy.deviation) == 0 with input as {"item": {"attrs": {"password_policy": true, "password_minimum_length": 14, "password_reuse_prevention": 24}}}
}
