# METADATA
# title: Network devices run current firmware, or upgrade themselves
# description: >-
#   A gateway, switch or access point with firmware the console knows can be
#   upgraded is behind on fixes. That is expected for a day where the site
#   upgrades devices by itself on a schedule, and not otherwise. A device
#   whose model is at end of life gets no more firmware at all.
# custom:
#   nomos:
#     select: {class: Host, type: unifi_device}
#     reads:
#       name: one
#       firmware: one
#       upgradable: one
#       upgrade_to: one
#       end_of_life: one
#     needs:
#       site:
#         follow: [part_of]
#         class: Account
#         reads: {auto_upgrade: one}
#     severity: medium
package nomos.norms.unifi.firmware_current

auto_upgrade if {
	some s in input.needs.site
	s.attrs.auto_upgrade == true
}

deviation contains d if {
	input.item.attrs.upgradable == true
	not auto_upgrade
	a := input.item.attrs
	d := {
		"reason": sprintf("runs %v, which can be upgraded to %v, and the site does not upgrade devices by itself", [a.firmware, object.get(a, "upgrade_to", null)]),
		"cites": ["upgradable", "needs.site"],
	}
}

deviation contains d if {
	input.item.attrs.end_of_life == true
	d := {"reason": "its model is at end of life and gets no more firmware", "cites": ["end_of_life"]}
}
