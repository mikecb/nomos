package nomos.norms.inventory.owned_test

import data.nomos.norms.inventory.owned

test_conforms if {
	count(owned.deviation) == 0 with input as {"needs": {"owner": {"item": {"key": "per_0001"}}}}
}

test_deviates if {
	count(owned.deviation) == 1 with input as {"needs": {"owner": null}}
}
