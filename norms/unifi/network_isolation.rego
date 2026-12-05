# METADATA
# title: Guest networks, and networks kept out of the Internal zone, cannot reach it
# description: >-
#   A guest network, or one its owner has put in a firewall zone apart from
#   Internal (Hotspot, DMZ, or a zone of the site's own, as an IoT network
#   usually is), is there to keep what is on it away from the main network.
#   A guest network in the Internal zone deviates unless it is isolated. A
#   network in a zone apart deviates where a firewall policy that is on
#   allows new connections from its zone into Internal; return traffic
#   alone does not count. Whether a network is for IoT devices is not
#   something UniFi records: it is checked here only by the zone it is in.
# custom:
#   nomos:
#     select: {class: Network, type: unifi_network}
#     reads:
#       name: one
#       purpose: one
#       zone: one
#       isolated: one
#     needs:
#       into:
#         steps:
#           - {follow: [part_of], class: Network}
#           - {follow: [from_zone], direction: in, class: NetworkRule}
#         reads:
#           name: one
#           enabled: one
#           action: one
#           connection_state: one
#           connection_states: many
#           destination_zone: one
#           destination_matching: one
#     severity: high
package nomos.norms.unifi.network_isolation

# Zones a network is not put in to keep it apart: the main network's, the
# internet's, the gateway's own and remote users'.
not_apart := {"internal", "external", "gateway", "vpn"}

kept_apart if input.item.attrs.purpose == "guest"

kept_apart if {
	input.item.attrs.purpose != "wan"
	not input.item.attrs.zone in not_apart
}

deviation contains d if {
	input.item.attrs.purpose == "guest"
	input.item.attrs.zone == "internal"
	input.item.attrs.isolated != true
	d := {
		"reason": "a guest network in the Internal zone, and not isolated from the networks beside it",
		"cites": ["purpose", "zone", "isolated"],
	}
}

opens(p) if p.attrs.connection_state == "ALL"

opens(p) if {
	p.attrs.connection_state == "CUSTOM"
	"NEW" in p.attrs.connection_states
}

deviation contains d if {
	kept_apart
	input.item.attrs.zone != "internal"
	some p in input.needs.into
	p.attrs.enabled == true
	p.attrs.action == "ALLOW"
	p.attrs.destination_zone == "internal"
	opens(p)
	d := {
		"reason": sprintf("policy %q allows new connections from its zone (%v) into Internal, to %v", [p.attrs.name, input.item.attrs.zone, lower(p.attrs.destination_matching)]),
		"cites": ["zone", "needs.into"],
	}
}
