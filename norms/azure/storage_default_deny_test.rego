package nomos.norms.azure.storage_default_deny_test

import data.nomos.norms.azure.storage_default_deny

test_allow if {
	count(storage_default_deny.deviation) == 1 with input as {"item": {"attrs": {"default_action": "Allow"}}}
}

test_deny if {
	count(storage_default_deny.deviation) == 0 with input as {"item": {"attrs": {"default_action": "Deny"}}}
}
