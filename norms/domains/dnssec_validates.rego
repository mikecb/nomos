# METADATA
# title: A signed zone validates
# description: >-
#   A zone whose parent publishes a DS record is refused by every validating
#   resolver when its keys or signatures do not match: the domain is down
#   for whoever uses one. A zone that is not signed is not asked here.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, registrable: true, dns_applies: true}}
#     reads:
#       fqdn: one
#       dns_finding: many
#     severity: high
package nomos.norms.domains.dnssec_validates

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"dnssec-chain": {"failure": "the chain of trust from the parent to the zone is broken"},
	"dnssec-signature": {"failure": "the zone's signatures do not validate"},
}

deviation contains d if {
	some [check, level] in input.item.attrs.dns_finding
	d := {"reason": reasons[check][level], "cites": ["dns_finding"]}
}
