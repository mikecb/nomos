package nomos.norms.unifi.port_forward_owned_test

import data.nomos.norms.unifi.port_forward_owned

forward := {"name": "media", "external_port": "32400", "destination_ip": "192.0.2.10", "destination_port": "32400"}

test_owned if {
	count(port_forward_owned.deviation) == 0 with input as {"item": {"attrs": forward}, "needs": {"owner": {"item": {"key": "per_0001"}}}}
}

test_nobody_owns_it if {
	some d in port_forward_owned.deviation with input as {"item": {"attrs": forward}, "needs": {"owner": null}}
	d.reason == "forwards port 32400 to 192.0.2.10:32400, and nobody owns it"
}
