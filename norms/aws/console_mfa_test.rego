package nomos.norms.aws.console_mfa_test

import data.nomos.norms.aws.console_mfa

test_no_device if {
	count(console_mfa.deviation) == 1 with input as {"item": {"attrs": {"mfa_devices": 0}}}
}

test_a_device if {
	count(console_mfa.deviation) == 0 with input as {"item": {"attrs": {"mfa_devices": 1}}}
}
