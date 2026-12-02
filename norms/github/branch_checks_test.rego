package nomos.norms.github.branch_checks_test

import data.nomos.norms.github.branch_checks

test_conforms if {
	count(branch_checks.deviation) == 0 with input as {"item": {"attrs": {"default_branch.requires_status_checks": true}}}
}

test_deviates if {
	count(branch_checks.deviation) == 1 with input as {"item": {"attrs": {"default_branch.requires_status_checks": false}}}
}
