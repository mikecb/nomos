# METADATA
# title: Every port forward has an owner
# description: >-
#   A port forward opens a host inside to the internet. Each one that is on
#   has someone who answers for it: an owner of its own, or the owner of the
#   site it is part of, as a system confirmed with an owner gives one. The
#   owner explains it by answering the finding, or by owning it. UniFi
#   records no owner for a forward, so one is never read from the console.
# custom:
#   nomos:
#     select: {class: NetworkRule, type: unifi_port_forward, where: {enabled: true}}
#     reads:
#       name: one
#       external_port: one
#       destination_ip: one
#       destination_port: one
#     needs:
#       owner: {owner: true}
#     severity: high
#     kind: unowned
package nomos.norms.unifi.port_forward_owned

deviation contains d if {
	input.needs.owner == null
	a := input.item.attrs
	d := {
		"reason": sprintf("forwards port %v to %v:%v, and nobody owns it", [a.external_port, a.destination_ip, a.destination_port]),
		"cites": ["needs.owner"],
	}
}
