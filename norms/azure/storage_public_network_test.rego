package nomos.norms.azure.storage_public_network_test

import data.nomos.norms.azure.storage_public_network

test_enabled if {
	count(storage_public_network.deviation) == 1 with input as {"item": {"attrs": {"public_network_access": "Enabled"}}}
}

test_disabled if {
	count(storage_public_network.deviation) == 0 with input as {"item": {"attrs": {"public_network_access": "Disabled"}}}
}
