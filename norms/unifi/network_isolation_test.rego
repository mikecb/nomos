package nomos.norms.unifi.network_isolation_test

import data.nomos.norms.unifi.network_isolation

policy(attrs) := {"attrs": object.union(
	{"name": "Allow All Traffic", "enabled": true, "action": "ALLOW", "connection_state": "ALL", "connection_states": [], "destination_zone": "internal", "destination_matching": "ANY"},
	attrs,
)}

network(attrs, into) := {
	"item": {"attrs": object.union({"name": "lan", "purpose": "corporate", "zone": "internal", "isolated": false}, attrs)},
	"needs": {"into": into},
}

test_the_main_network_is_not_asked if {
	count(network_isolation.deviation) == 0 with input as network({}, [policy({})])
	count(network_isolation.deviation) == 0 with input as network({"purpose": "wan", "zone": "external"}, [])
}

test_a_guest_network_in_internal if {
	some d in network_isolation.deviation with input as network({"purpose": "guest"}, [])
	d.reason == "a guest network in the Internal zone, and not isolated from the networks beside it"
	count(network_isolation.deviation) == 0 with input as network({"purpose": "guest", "isolated": true}, [])
}

test_a_zone_apart_with_an_allow_into_internal if {
	some d in network_isolation.deviation with input as network({"name": "iot", "zone": "IoT"}, [policy({"name": "printer", "destination_matching": "IP"})])
	d.reason == "policy \"printer\" allows new connections from its zone (IoT) into Internal, to ip"
	some e in network_isolation.deviation with input as network({"purpose": "guest", "zone": "hotspot"}, [policy({"connection_state": "CUSTOM", "connection_states": ["NEW", "ESTABLISHED"]})])
	contains(e.reason, "(hotspot)")
}

test_blocks_return_traffic_and_other_zones_do_not_count if {
	into := [
		policy({"action": "BLOCK"}),
		policy({"connection_state": "RESPOND_ONLY"}),
		policy({"connection_state": "CUSTOM", "connection_states": ["INVALID"]}),
		policy({"destination_zone": "external"}),
		policy({"enabled": false}),
	]
	count(network_isolation.deviation) == 0 with input as network({"purpose": "guest", "zone": "hotspot"}, into)
}
