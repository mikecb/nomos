# METADATA
# title: A domain's DMARC policy is quarantine or reject
# description: >-
#   Every registrable domain publishes a DMARC record whose policy is
#   quarantine or reject, whether or not it sends mail. With none, or with
#   p=none, receivers deliver mail that fails authentication, so SPF and
#   DKIM stop nobody from writing the domain as the sender.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, email_applies: true}}
#     reads:
#       fqdn: one
#       email_finding: many
#     severity: medium
package nomos.norms.domains.dmarc_enforced

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"dmarc-record": {"failure": "no DMARC record, or more than one"},
	"dmarc-policy": {
		"failure": "the DMARC record has no valid policy, and receivers ignore it",
		"warning": "the DMARC policy is none, or missing, which only monitors",
	},
}

deviation contains d if {
	some [check, level] in input.item.attrs.email_finding
	d := {"reason": reasons[check][level], "cites": ["email_finding"]}
}
