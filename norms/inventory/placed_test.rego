package nomos.norms.inventory.placed_test

import data.nomos.norms.inventory.placed

test_conforms if {
	count(placed.deviation) == 0 with input as {"needs": {"systems": [{"id": 1, "name": "shop"}]}}
}

test_deviates if {
	count(placed.deviation) == 1 with input as {"needs": {"systems": []}}
}
