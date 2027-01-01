# METADATA
# title: No alias points at a name that does not exist
# description: >-
#   A CNAME left pointing at a name that is gone hands the alias to whoever
#   next takes that name: where the target is on a service anyone can sign
#   up to, or under a domain nobody has registered, they then serve the
#   company's name. As robertparker found it among the names it tries: the
#   host names a domain commonly has, and the name it was given. It does not
#   see every name in a zone, and it says which alias only in words, so the
#   finding is on the name it was given and may be a neighbour's. An alias
#   whose missing target is under the domain itself can be claimed by nobody
#   else, and is left to the domain's owner.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, dns_applies: true}}
#     reads:
#       fqdn: one
#       dns_finding: many
#     severity: high
package nomos.norms.domains.alias_target_exists

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"dns-dangling": {
		"failure": "an alias points at a name that does not exist, where anyone can claim it",
		"warning": "an alias points at a name that does not exist",
	},
}

deviation contains d if {
	some [check, level] in input.item.attrs.dns_finding
	d := {"reason": reasons[check][level], "cites": ["dns_finding"]}
}
