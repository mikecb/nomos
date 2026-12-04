package nomos.norms.aws.root_account_test

import data.nomos.norms.aws.root_account

test_keys_and_no_mfa_are_two_deviations if {
	count(root_account.deviation) == 2 with input as {"item": {"attrs": {"root_has_access_keys": true, "root_mfa": false}}}
}

test_no_keys_and_mfa_conforms if {
	count(root_account.deviation) == 0 with input as {"item": {"attrs": {"root_has_access_keys": false, "root_mfa": true}}}
}
