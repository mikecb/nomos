package nomos.norms.github.workflow_permissions_test

import data.nomos.norms.github.workflow_permissions

test_conforms if {
	count(workflow_permissions.deviation) == 0 with input as {"item": {"attrs": {"declares_permissions": true}}}
}

test_deviates if {
	count(workflow_permissions.deviation) == 1 with input as {"item": {"attrs": {"declares_permissions": false}}}
}
