# METADATA
# title: Every domain of the company has an owner
# description: >-
#   A finding about a domain goes to whoever owns it. A name on the list of
#   the company's domains with nobody beside it, and in no system that has
#   an owner, has nobody to answer for its DNS, its mail or its site, or to
#   say it can be let go.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true}}
#     reads:
#       fqdn: one
#     needs:
#       owner: {owner: true}
#     severity: medium
#     kind: unowned
#     persist: 0s
package nomos.norms.domains.owned

deviation contains d if {
	input.needs.owner == null
	d := {"reason": "no owner, on the domain or on anything it is part of", "cites": ["needs.owner"]}
}
