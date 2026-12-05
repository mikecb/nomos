package nomos.norms.unifi.firmware_current_test

import data.nomos.norms.unifi.firmware_current

device(attrs, auto) := {
	"item": {"attrs": object.union({"name": "switch", "firmware": "7.1.1", "upgradable": false, "end_of_life": false}, attrs)},
	"needs": {"site": [{"attrs": {"auto_upgrade": auto}}]},
}

test_current if {
	count(firmware_current.deviation) == 0 with input as device({}, false)
}

test_behind_without_auto_upgrade if {
	some d in firmware_current.deviation with input as device({"upgradable": true, "upgrade_to": "7.2.0"}, false)
	d.reason == "runs 7.1.1, which can be upgraded to 7.2.0, and the site does not upgrade devices by itself"
}

test_behind_with_auto_upgrade if {
	count(firmware_current.deviation) == 0 with input as device({"upgradable": true, "upgrade_to": "7.2.0"}, true)
}

test_end_of_life if {
	some d in firmware_current.deviation with input as device({"end_of_life": true}, true)
	d.reason == "its model is at end of life and gets no more firmware"
}
