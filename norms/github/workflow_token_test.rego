package nomos.norms.github.workflow_token_test

import data.nomos.norms.github.workflow_token

test_conforms if {
	count(workflow_token.deviation) == 0 with input as {"item": {"attrs": {"actions.default_workflow_permissions": "read", "actions.can_approve_pull_requests": false}}}
}

test_deviates if {
	count(workflow_token.deviation) == 2 with input as {"item": {"attrs": {"actions.default_workflow_permissions": "write", "actions.can_approve_pull_requests": true}}}
}
