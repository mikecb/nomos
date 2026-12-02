package nomos.norms.github.branch_history_test

import data.nomos.norms.github.branch_history

test_conforms if {
	count(branch_history.deviation) == 0 with input as {"item": {"attrs": {"default_branch.blocks_force_push": true, "default_branch.blocks_deletion": true}}}
}

test_deviates_on_both if {
	count(branch_history.deviation) == 2 with input as {"item": {"attrs": {"default_branch.blocks_force_push": false, "default_branch.blocks_deletion": false}}}
}

test_says_nothing_of_what_it_was_not_shown if {
	count(branch_history.deviation) == 0 with input as {"item": {"attrs": {"default_branch.blocks_force_push": null, "default_branch.blocks_deletion": null}}}
}
