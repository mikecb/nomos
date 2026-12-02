package nomos.norms.github.branch_review_test

import data.nomos.norms.github.branch_review

test_conforms if {
	count(branch_review.deviation) == 0 with input as {"item": {"attrs": {"default_branch.requires_pull_request": true, "default_branch.required_approvals": 1}}}
}

test_deviates_without_pull_requests if {
	count(branch_review.deviation) == 1 with input as {"item": {"attrs": {"default_branch.requires_pull_request": false, "default_branch.required_approvals": 0}}}
}

test_deviates_without_approvals if {
	count(branch_review.deviation) == 1 with input as {"item": {"attrs": {"default_branch.requires_pull_request": true, "default_branch.required_approvals": 0}}}
}
